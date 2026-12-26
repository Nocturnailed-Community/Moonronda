//! Pengaturan peringatan Telegram, Discord, dan email untuk aplikasi desktop.
//!
//! Disimpan di brankas kredensial OS; rahasia tidak pernah dikembalikan ke tampilan.

use ronda_checks::alerts::{self, Config};
use ronda_core::Severity;
use serde::{Deserialize, Serialize};

fn entry() -> Result<keyring::Entry, String> {
    keyring::Entry::new("id.moonronda.desktop", "alerts")
        .map_err(|e| format!("credential store: {e}"))
}

fn load() -> Result<Config, String> {
    match entry()?.get_password() {
        Ok(json) => serde_json::from_str(&json).map_err(|_| "settings are corrupted".into()),
        Err(keyring::Error::NoEntry) => Ok(Config::default()),
        Err(e) => Err(format!("credential store: {e}")),
    }
}

/// Isian kosong berarti tidak diubah. Sandi lama tidak ikut pindah ke server email lain.
fn merge(mut old: Config, new: Config) -> Config {
    let keep = |old: &mut String, new: &str| {
        if !new.trim().is_empty() {
            *old = new.trim().to_string();
        }
    };
    if !new.email.server.trim().is_empty() && new.email.server.trim() != old.email.server {
        old.email.password.clear();
    }
    old.min_severity = new.min_severity;
    keep(&mut old.telegram.token, &new.telegram.token);
    keep(&mut old.telegram.chat_id, &new.telegram.chat_id);
    keep(&mut old.discord_webhook, &new.discord_webhook);
    keep(&mut old.email.server, &new.email.server);
    keep(&mut old.email.user, &new.email.user);
    keep(&mut old.email.password, &new.email.password);
    keep(&mut old.email.from, &new.email.from);
    keep(&mut old.email.to, &new.email.to);
    if new.email.port != 0 {
        old.email.port = new.email.port;
    }
    old
}

#[derive(Serialize)]
pub struct State {
    telegram: bool,
    discord: bool,
    email: bool,
    min_severity: Severity,
}

pub fn state() -> Result<State, String> {
    let c = load()?;
    Ok(State {
        telegram: c.has_telegram(),
        discord: c.has_discord(),
        email: c.has_email(),
        min_severity: c.min_severity,
    })
}

pub fn save(new: Config) -> Result<(), String> {
    let json = serde_json::to_string(&merge(load()?, new)).map_err(|e| e.to_string())?;
    entry()?
        .set_password(&json)
        .map_err(|e| format!("credential store: {e}"))
}

pub fn clear() -> Result<(), String> {
    match entry()?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(format!("credential store: {e}")),
    }
}

fn deliver(config: &Config, lines: &[String]) -> Result<String, String> {
    let results = config.send(&alerts::message(lines));
    let text: Vec<String> = results
        .iter()
        .map(|(name, r)| match r {
            Ok(()) => format!("{name}: sent"),
            Err(e) => format!("{name}: {e}"),
        })
        .collect();
    if results.iter().any(|(_, r)| r.is_err()) {
        Err(text.join("; "))
    } else {
        Ok(text.join("; "))
    }
}

pub fn test() -> Result<String, String> {
    let config = load()?;
    if !config.is_configured() {
        return Err("No channel has been filled in yet.".into());
    }
    deliver(
        &config,
        &["Test message: Moonronda notifications are connected.".into()],
    )
}

#[derive(Deserialize)]
pub struct Alert {
    level: Severity,
    text: String,
}

/// Teruskan temuan baru yang cukup parah. Tanpa pengaturan, tidak melakukan apa-apa.
pub fn forward(items: Vec<Alert>) -> Result<(), String> {
    let config = load()?;
    let lines: Vec<String> = items
        .iter()
        .filter(|a| a.level >= config.min_severity)
        .map(|a| alerts::line(a.level, &a.text))
        .collect();
    if lines.is_empty() || !config.is_configured() {
        return Ok(());
    }
    deliver(&config, &lines).map(|_| ())
}
