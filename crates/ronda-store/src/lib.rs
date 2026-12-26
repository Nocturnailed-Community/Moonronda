//! Penyimpanan SQLite. Event dirantai dengan hash agar perubahan terdeteksi.
//! Rantai ini tidak menahan penyerang berhak root yang menulis ulang seluruhnya,
//! dan penghapusan event paling akhir juga tidak terdeteksi.

use anyhow::Result;
use ronda_core::{snapshot::hash, Event};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{de::DeserializeOwned, Serialize};
use std::path::Path;

pub struct Store {
    db: Connection,
}

fn chain(prev: &str, e: &Event) -> String {
    // JSON memisahkan field dengan jelas, jadi tidak bisa digeser antar-field.
    let data = serde_json::json!([prev, e.ts, e.kind, e.source, e.message, e.attack]);
    hash(data.to_string().as_bytes())
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let db = Connection::open(dir.join("moonronda.db"))?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS events(
               id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL,
               source TEXT NOT NULL, message TEXT NOT NULL, attack TEXT,
               uniq TEXT UNIQUE, prev TEXT NOT NULL, hash TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )?;
        Ok(Store { db })
    }

    /// `dedup` dipakai untuk log yang dibaca ulang. Mengembalikan false jika sudah ada.
    pub fn append(&mut self, e: &Event, dedup: bool) -> Result<bool> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prev: String = tx
            .query_row(
                "SELECT hash FROM events ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();
        // Galat yang berulang cukup dicatat sekali, kapan pun terjadinya.
        let uniq = dedup.then(|| {
            let mut key = e.clone();
            if key.kind == "error" {
                key.ts = 0;
            }
            chain("", &key)
        });
        let n = tx.execute(
            "INSERT OR IGNORE INTO events(ts,kind,source,message,attack,uniq,prev,hash) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![e.ts as i64, e.kind, e.source, e.message, e.attack, uniq, prev, chain(&prev, e)],
        )?;
        tx.commit()?;
        Ok(n == 1)
    }

    fn rows(&self, sql: &str, limit: i64) -> Result<Vec<(Event, String, String)>> {
        let mut q = self.db.prepare(sql)?;
        let rows = q.query_map([limit], |r| {
            Ok((
                Event {
                    ts: r.get::<_, i64>(0)? as u64,
                    kind: r.get(1)?,
                    source: r.get(2)?,
                    message: r.get(3)?,
                    attack: r.get(4)?,
                },
                r.get(5)?,
                r.get(6)?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn recent(&self, limit: u32) -> Result<Vec<Event>> {
        let sql =
            "SELECT ts,kind,source,message,attack,prev,hash FROM events ORDER BY id DESC LIMIT ?1";
        Ok(self
            .rows(sql, limit.into())?
            .into_iter()
            .map(|r| r.0)
            .collect())
    }

    /// Jumlah event jika rantai utuh, atau nomor urut event pertama yang rusak.
    pub fn verify(&self) -> Result<std::result::Result<usize, usize>> {
        let sql = "SELECT ts,kind,source,message,attack,prev,hash FROM events ORDER BY id LIMIT ?1";
        let rows = self.rows(sql, -1)?;
        let mut last = String::new();
        for (i, (e, prev, h)) in rows.iter().enumerate() {
            if *prev != last || chain(prev, e) != *h {
                return Ok(Err(i + 1));
            }
            last.clone_from(h);
        }
        Ok(Ok(rows.len()))
    }

    pub fn put<T: Serialize>(&self, key: &str, value: &T) -> Result<()> {
        self.db.execute(
            "INSERT INTO kv(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2",
            params![key, serde_json::to_string(value)?],
        )?;
        Ok(())
    }

    pub fn get<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let v: Option<String> = self
            .db
            .query_row("SELECT value FROM kv WHERE key=?1", [key], |r| r.get(0))
            .optional()?;
        Ok(v.map(|s| serde_json::from_str(&s)).transpose()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_detects_edit_and_dedups() {
        let dir = std::env::temp_dir().join(format!("ronda-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = Store::open(&dir).unwrap();
        let a = Event::new("added", "t", "satu", None);
        assert!(s.append(&a, true).unwrap());
        assert!(!s.append(&a, true).unwrap());
        assert!(s
            .append(&Event::new("added", "t", "dua", None), false)
            .unwrap());
        assert_eq!(s.verify().unwrap(), Ok(2));
        s.db.execute("UPDATE events SET message='x' WHERE id=1", [])
            .unwrap();
        assert_eq!(s.verify().unwrap(), Err(1));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
