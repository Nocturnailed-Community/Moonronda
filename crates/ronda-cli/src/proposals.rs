//! Fixes an AI agent proposed, waiting for a person. A proposal is only the ID of a built-in check
//! and the agent's reason: it never carries a command, and nothing runs without `ronda fix --proposed`
//! asking first.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const MAX: usize = 50;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Proposal {
    pub id: String,
    pub reason: String,
    pub ts: u64,
}

/// The proposals of the person at this computer. Under `sudo` this is still their file, not root's.
/// Root only reads it: writing into a folder another user controls is not safe.
pub fn path() -> PathBuf {
    if let Some(p) = std::env::var_os("MOONRONDA_PROPOSALS") {
        return p.into();
    }
    if cfg!(windows) {
        let base = std::env::var_os("LOCALAPPDATA").map_or_else(std::env::temp_dir, PathBuf::from);
        return base.join("Moonronda").join("proposals.json");
    }
    let sudo_home = std::env::var("SUDO_USER").ok().and_then(|user| {
        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        let line = passwd
            .lines()
            .find(|l| l.split(':').next() == Some(user.as_str()))?;
        line.split(':').nth(5).map(PathBuf::from)
    });
    let home = sudo_home
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    home.join(".local/share/moonronda/proposals.json")
}

pub fn load(path: &Path) -> Result<Vec<Proposal>> {
    match std::fs::read_to_string(path) {
        Ok(s) => serde_json::from_str(&s).with_context(|| path.display().to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| path.display().to_string()),
    }
}

/// Record a proposal for a check that has a built-in fix; a second one replaces the first.
pub fn add(path: &Path, id: &str, reason: &str) -> Result<()> {
    let check = ronda_checks::find(id).with_context(|| format!("there is no check '{id}'"))?;
    if check.fix.is_none() {
        bail!("'{id}' has no built-in fix; describe the manual steps to the user instead");
    }
    let mut all = load(path)?;
    all.retain(|p| p.id != id);
    if all.len() >= MAX {
        bail!("too many proposals are waiting");
    }
    all.push(Proposal {
        id: id.into(),
        // Shown in a terminal later: no control characters.
        reason: reason
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(500)
            .collect(),
        ts: ronda_core::now(),
    });
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, serde_json::to_string_pretty(&all)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_only_checks_that_have_a_fix() {
        let path = std::env::temp_dir().join(format!("ronda-prop-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let catalog = ronda_checks::catalog();
        let fixable = catalog.iter().find(|c| c.fix.is_some()).unwrap().id;
        let manual = catalog.iter().find(|c| c.fix.is_none()).unwrap().id;

        add(&path, fixable, "first").unwrap();
        add(&path, fixable, "second\x1b[2J").unwrap();
        assert!(add(&path, manual, "x").is_err());
        assert!(add(&path, "rm -rf /", "x").is_err());
        let all = load(&path).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(
            (all[0].id.as_str(), all[0].reason.as_str()),
            (fixable, "second [2J")
        );
        std::fs::remove_file(path).unwrap();
    }
}
