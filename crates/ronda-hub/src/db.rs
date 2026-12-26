//! Penyimpanan Hub: perangkat, laporan terakhir, event, dan cache data kerentanan.

use crate::vuln::{DeviceVuln, VulnData};
use anyhow::{Context, Result};
use ronda_core::report::Report;
use ronda_core::{now, Event};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Serialize};
use std::path::Path;

/// Event yang disimpan per perangkat.
const KEEP_EVENTS: u32 = 5000;

pub struct Db {
    db: Connection,
}

pub struct Device {
    pub id: i64,
    pub name: String,
    pub label: String,
    pub last_seen: Option<u64>,
    pub report: Option<Report>,
    pub vulns: Vec<DeviceVuln>,
    /// Waktu pengecekan kerentanan terakhir yang selesai.
    pub vuln_ts: Option<u64>,
    /// Kosong jika berhasil, selain itu alasan daftar kerentanan tidak lengkap.
    pub vuln_note: String,
    pub vuln_input: String,
}

impl Db {
    pub fn open(dir: &Path) -> Result<Self> {
        let db = Connection::open(dir.join("hub.db"))?;
        db.busy_timeout(std::time::Duration::from_secs(10))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS devices(
               id INTEGER PRIMARY KEY, name TEXT NOT NULL, label TEXT NOT NULL,
               fingerprint TEXT NOT NULL UNIQUE, revoked INTEGER NOT NULL DEFAULT 0,
               last_seen INTEGER, report TEXT, vulns TEXT, vuln_ts INTEGER,
               vuln_note TEXT NOT NULL DEFAULT '', vuln_input TEXT NOT NULL DEFAULT '');
             CREATE TABLE IF NOT EXISTS events(
               device INTEGER NOT NULL, ts INTEGER NOT NULL, kind TEXT NOT NULL,
               source TEXT NOT NULL, message TEXT NOT NULL, attack TEXT,
               UNIQUE(device, ts, kind, source, message));
             CREATE TABLE IF NOT EXISTS vuln_cache(id TEXT PRIMARY KEY, data TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )?;
        Ok(Db { db })
    }

    /// Daftarkan perangkat. Pendaftaran lama dengan nama sama dicabut.
    pub fn enroll(&self, name: &str, label: &str, fingerprint: &str) -> Result<()> {
        self.revoke(name)?;
        self.db.execute(
            "INSERT INTO devices(name,label,fingerprint) VALUES(?1,?2,?3)",
            params![name, label, fingerprint],
        )?;
        Ok(())
    }

    pub fn revoke(&self, name: &str) -> Result<bool> {
        Ok(self.db.execute(
            "UPDATE devices SET revoked=1 WHERE name=?1 AND revoked=0",
            [name],
        )? > 0)
    }

    /// Perangkat aktif pemilik sertifikat ini.
    pub fn authorize(&self, fingerprint: &str) -> Result<Option<i64>> {
        Ok(self
            .db
            .query_row(
                "SELECT id FROM devices WHERE fingerprint=?1 AND revoked=0",
                [fingerprint],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn save_report(&mut self, device: i64, mut report: Report) -> Result<()> {
        let events = std::mem::take(&mut report.events);
        // Satu perangkat yang diretas tidak boleh membengkakkan Hub dan dashboard.
        report.packages.truncate(30_000);
        report.inventory.truncate(5_000);
        report.tools.findings.truncate(2_000);
        if let Some(f) = &mut report.findings {
            f.truncate(500);
        }
        let tx = self.db.transaction()?;
        tx.execute(
            "UPDATE devices SET report=?2, last_seen=?3 WHERE id=?1",
            params![device, serde_json::to_string(&report)?, now() as i64],
        )?;
        for e in events.iter().take(1000) {
            tx.execute(
                "INSERT OR IGNORE INTO events VALUES(?1,?2,?3,?4,?5,?6)",
                params![device, e.ts as i64, e.kind, e.source, e.message, e.attack],
            )?;
        }
        tx.execute(
            "DELETE FROM events WHERE device=?1 AND rowid NOT IN
               (SELECT rowid FROM events WHERE device=?1 ORDER BY ts DESC, rowid DESC LIMIT ?2)",
            params![device, KEEP_EVENTS],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn devices(&self) -> Result<Vec<Device>> {
        let mut q = self.db.prepare(
            "SELECT id,name,label,last_seen,report,vulns,vuln_ts,vuln_note,vuln_input
             FROM devices WHERE revoked=0 ORDER BY name",
        )?;
        let rows = q.query_map([], |r| {
            Ok((
                Device {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    label: r.get(2)?,
                    last_seen: r.get::<_, Option<i64>>(3)?.map(|t| t as u64),
                    report: None,
                    vulns: Vec::new(),
                    vuln_ts: r.get::<_, Option<i64>>(6)?.map(|t| t as u64),
                    vuln_note: r.get(7)?,
                    vuln_input: r.get(8)?,
                },
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
            ))
        })?;
        rows.map(|row| {
            let (mut d, report, vulns) = row?;
            d.report = report.map(|s| serde_json::from_str(&s)).transpose()?;
            if let Some(s) = vulns {
                d.vulns = serde_json::from_str(&s).context("vulnerability data is corrupt")?;
            }
            Ok(d)
        })
        .collect()
    }

    pub fn events(&self, device: i64, limit: u32) -> Result<Vec<Event>> {
        let mut q = self.db.prepare(
            "SELECT ts,kind,source,message,attack FROM events
             WHERE device=?1 ORDER BY ts DESC, rowid DESC LIMIT ?2",
        )?;
        let rows = q.query_map(params![device, limit], |r| {
            Ok(Event {
                ts: r.get::<_, i64>(0)? as u64,
                kind: r.get(1)?,
                source: r.get(2)?,
                message: r.get(3)?,
                attack: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// `vulns` kosong (`None`) mempertahankan hasil sebelumnya, misalnya saat OSV tidak terjangkau.
    pub fn save_vulns(
        &self,
        device: i64,
        vulns: Option<&[DeviceVuln]>,
        note: &str,
        input: &str,
    ) -> Result<()> {
        match vulns {
            Some(v) => self.db.execute(
                "UPDATE devices SET vulns=?2, vuln_ts=?3, vuln_note=?4, vuln_input=?5 WHERE id=?1",
                params![device, serde_json::to_string(v)?, now() as i64, note, input],
            )?,
            None => self.db.execute(
                "UPDATE devices SET vuln_note=?2 WHERE id=?1",
                params![device, note],
            )?,
        };
        Ok(())
    }

    pub fn cached_vuln(&self, id: &str) -> Result<Option<VulnData>> {
        self.get_json("SELECT data FROM vuln_cache WHERE id=?1", id)
    }

    pub fn cache_vuln(&self, id: &str, data: &VulnData) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO vuln_cache VALUES(?1,?2)",
            params![id, serde_json::to_string(data)?],
        )?;
        Ok(())
    }

    pub fn put<T: Serialize>(&self, key: &str, value: &T) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO kv VALUES(?1,?2)",
            params![key, serde_json::to_string(value)?],
        )?;
        Ok(())
    }

    pub fn get<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        self.get_json("SELECT value FROM kv WHERE key=?1", key)
    }

    fn get_json<T: DeserializeOwned>(&self, sql: &str, key: &str) -> Result<Option<T>> {
        let v: Option<String> = self.db.query_row(sql, [key], |r| r.get(0)).optional()?;
        Ok(v.map(|s| serde_json::from_str(&s)).transpose()?)
    }
}
