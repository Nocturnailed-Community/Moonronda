//! The second brain: Markdown notes, meeting notes, message drafts, and a follow-up list, all as
//! plain files in one folder the user can open, back up, or delete. Nothing here sends anything.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub const FOLDERS: [&str; 3] = ["notes", "meetings", "drafts"];
const MAX_BYTES: u64 = 1 << 20;

#[derive(Debug, Serialize)]
pub struct Note {
    /// `folder/name.md`
    pub path: String,
    pub title: String,
    pub updated: u64,
}

#[derive(Debug, Serialize)]
pub struct Hit {
    pub path: String,
    pub line: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Something you promised.
    Owe,
    /// Something you are waiting for.
    Waiting,
    /// A decision that is still open.
    Decision,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Followup {
    pub id: u64,
    pub kind: Kind,
    pub text: String,
    #[serde(default)]
    pub who: String,
    /// `YYYY-MM-DD`, or empty.
    #[serde(default)]
    pub due: String,
    #[serde(default)]
    pub done: bool,
}

pub struct Brain {
    root: PathBuf,
}

fn one_line(s: &str, max: usize) -> String {
    let s: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max)
        .collect();
    s.trim().to_string()
}

fn is_date(s: &str) -> bool {
    s.len() == 10
        && s.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        })
}

impl Brain {
    pub fn new(root: impl Into<PathBuf>) -> Brain {
        Brain { root: root.into() }
    }

    /// `MOONRONDA_BRAIN`, or "Moonronda Brain" in the home folder.
    pub fn home() -> Brain {
        if let Some(root) = std::env::var_os("MOONRONDA_BRAIN") {
            return Brain::new(PathBuf::from(root));
        }
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .map_or_else(std::env::temp_dir, PathBuf::from);
        Brain::new(home.join("Moonronda Brain"))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Only `folder/name.md` inside the brain; never a link pointing elsewhere.
    fn file(&self, path: &str) -> Result<PathBuf> {
        let valid = path.split_once('/').is_some_and(|(folder, name)| {
            FOLDERS.contains(&folder)
                && name.len() > 3
                && name.ends_with(".md")
                && !name.starts_with('.')
                && !name
                    .chars()
                    .any(|c| c.is_control() || "/\\:*?\"<>|".contains(c))
        });
        if !valid {
            bail!("a note path looks like notes/name.md, meetings/name.md, or drafts/name.md");
        }
        let file = self.root.join(path);
        if file.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
            bail!("{path} is a link");
        }
        Ok(file)
    }

    /// Newest first.
    pub fn list(&self) -> Vec<Note> {
        let mut notes = Vec::new();
        for folder in FOLDERS {
            let Ok(entries) = std::fs::read_dir(self.root.join(folder)) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let path = format!("{folder}/{name}");
                if self.file(&path).is_err() {
                    continue;
                }
                let updated = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_secs());
                notes.push(Note {
                    title: name.trim_end_matches(".md").to_string(),
                    path,
                    updated,
                });
            }
        }
        notes.sort_by(|a, b| b.updated.cmp(&a.updated).then_with(|| a.path.cmp(&b.path)));
        notes
    }

    pub fn read(&self, path: &str) -> Result<String> {
        let file = self.file(path)?;
        let size = std::fs::metadata(&file)
            .with_context(|| format!("there is no note {path}"))?
            .len();
        if size > MAX_BYTES {
            bail!("{path} is larger than 1 MB");
        }
        std::fs::read_to_string(file).with_context(|| path.to_string())
    }

    /// Replace the text of a note.
    pub fn save(&self, path: &str, text: &str) -> Result<()> {
        let file = self.file(path)?;
        if text.len() as u64 > MAX_BYTES {
            bail!("a note can be at most 1 MB");
        }
        std::fs::create_dir_all(file.parent().context("no folder")?)?;
        std::fs::write(file, text).with_context(|| path.to_string())
    }

    /// A new note named after `title`. An existing note is never overwritten.
    pub fn create(&self, folder: &str, title: &str, text: &str) -> Result<String> {
        if !FOLDERS.contains(&folder) {
            bail!("folder must be notes, meetings, or drafts");
        }
        let name: String = one_line(title, 60)
            .chars()
            .map(|c| if "/\\:*?\"<>|".contains(c) { ' ' } else { c })
            .collect();
        let name = name.trim().trim_start_matches('.').trim();
        let name = if name.is_empty() { "untitled" } else { name };
        for n in 1..1000 {
            let path = match n {
                1 => format!("{folder}/{name}.md"),
                _ => format!("{folder}/{name} {n}.md"),
            };
            if !self.file(&path)?.exists() {
                self.save(&path, text)?;
                return Ok(path);
            }
        }
        bail!("too many notes with that title")
    }

    /// Lines containing `query`, ignoring case; a matching title counts too.
    pub fn search(&self, query: &str) -> Vec<Hit> {
        let query = query.trim().to_lowercase();
        if query.is_empty() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        for note in self.list() {
            let text = self.read(&note.path).unwrap_or_default();
            let line = text
                .lines()
                .find(|l| l.to_lowercase().contains(&query))
                .or_else(|| {
                    note.title
                        .to_lowercase()
                        .contains(&query)
                        .then_some(note.title.as_str())
                });
            if let Some(line) = line {
                hits.push(Hit {
                    line: one_line(line, 200),
                    path: note.path.clone(),
                });
            }
            if hits.len() >= 50 {
                break;
            }
        }
        hits
    }

    pub fn followups(&self) -> Result<Vec<Followup>> {
        let file = self.root.join("follow-ups.json");
        match std::fs::read_to_string(&file) {
            Ok(s) => serde_json::from_str(&s).with_context(|| file.display().to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e).with_context(|| file.display().to_string()),
        }
    }

    fn write_followups(&self, all: &[Followup]) -> Result<()> {
        std::fs::create_dir_all(&self.root)?;
        // Replaced in one step, so a crash cannot leave half a list.
        let new = self.root.join("follow-ups.json.new");
        std::fs::write(&new, serde_json::to_string_pretty(all)?)?;
        std::fs::rename(new, self.root.join("follow-ups.json"))?;
        Ok(())
    }

    pub fn add_followup(&self, kind: Kind, text: &str, who: &str, due: &str) -> Result<Followup> {
        let text = one_line(text, 500);
        if text.is_empty() {
            bail!("write what the follow-up is about");
        }
        if !due.is_empty() && !is_date(due) {
            bail!("the due date must look like 2027-01-31");
        }
        let mut all = self.followups()?;
        let item = Followup {
            id: all.iter().map(|f| f.id).max().unwrap_or(0) + 1,
            kind,
            text,
            who: one_line(who, 100),
            due: due.to_string(),
            done: false,
        };
        all.push(item.clone());
        self.write_followups(&all)?;
        Ok(item)
    }

    pub fn set_done(&self, id: u64, done: bool) -> Result<()> {
        let mut all = self.followups()?;
        all.iter_mut()
            .find(|f| f.id == id)
            .context("there is no follow-up with that id")?
            .done = done;
        self.write_followups(&all)
    }

    pub fn remove_followup(&self, id: u64) -> Result<()> {
        let mut all = self.followups()?;
        all.retain(|f| f.id != id);
        self.write_followups(&all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary(name: &str) -> Brain {
        let root = std::env::temp_dir().join(format!("ronda-brain-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        Brain::new(root)
    }

    #[test]
    fn notes_stay_inside_the_brain() {
        let brain = temporary("notes");
        let first = brain
            .create("notes", "../Server: VPS?", "Port 22 closed\n")
            .unwrap();
        let second = brain.create("notes", "../Server: VPS?", "other\n").unwrap();
        assert_eq!(first, "notes/Server  VPS.md");
        assert_ne!(first, second);
        assert_eq!(brain.read(&first).unwrap(), "Port 22 closed\n");
        assert_eq!(brain.search("port 22")[0].path, first);
        assert_eq!(brain.list().len(), 2);
        for bad in [
            "../x.md",
            "notes/../x.md",
            "notes/.x.md",
            "secret/x.md",
            "notes/x.txt",
            "notes/c:x.md",
        ] {
            assert!(brain.save(bad, "x").is_err(), "{bad}");
        }
        assert!(brain.create("..", "x", "x").is_err());
        std::fs::remove_dir_all(brain.root()).unwrap();
    }

    #[test]
    fn follow_ups() {
        let brain = temporary("follow");
        let a = brain
            .add_followup(Kind::Owe, "Send report\x1b", "Budi", "2027-01-31")
            .unwrap();
        let b = brain
            .add_followup(Kind::Waiting, "Invoice", "", "")
            .unwrap();
        assert_eq!((a.text.as_str(), b.id), ("Send report", 2));
        assert!(brain.add_followup(Kind::Owe, " ", "", "").is_err());
        assert!(brain.add_followup(Kind::Owe, "x", "", "tomorrow").is_err());
        brain.set_done(a.id, true).unwrap();
        brain.remove_followup(b.id).unwrap();
        let all = brain.followups().unwrap();
        assert!(all.len() == 1 && all[0].done);
        std::fs::remove_dir_all(brain.root()).unwrap();
    }
}
