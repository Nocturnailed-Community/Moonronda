//! A DNS blocklist kept in the system hosts file, between two marker lines. Only the marked section
//! is ever changed, and only domain names are taken from a list: every name points to 0.0.0.0, so a
//! tampered list can block names but cannot redirect them.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Malware domains from URLhaus, as republished by the malware-filter project.
pub const DEFAULT_SOURCE: &str =
    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt";

/// Ad and tracking servers, Peter Lowe's list. Small enough not to slow name lookups.
pub const AD_SOURCE: &str =
    "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext";

const BEGIN: &str = "# >>> moonronda blocklist >>>";
const END: &str = "# <<< moonronda blocklist <<<";
/// A very large hosts file slows down name lookups.
const MAX_DOMAINS: usize = 200_000;
const MAX_BYTES: u64 = 32 << 20;

pub fn hosts_path() -> PathBuf {
    if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        Path::new(&root).join("System32\\drivers\\etc\\hosts")
    } else {
        "/etc/hosts".into()
    }
}

fn is_domain(name: &str) -> bool {
    let labels = || name.split('.');
    name.len() <= 253
        && labels().count() > 1
        && labels().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        // An IP address is not a name; local names must keep working.
        && labels().next_back().is_some_and(|l| l.chars().any(|c| c.is_ascii_alphabetic()))
        && !["local", "localhost", "localdomain"]
            .iter()
            .any(|s| name.ends_with(&format!(".{s}")))
}

/// Domains from a hosts-style or one-name-per-line list.
pub fn parse(list: &str) -> BTreeSet<String> {
    list.lines()
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or_default();
            let mut fields = line.split_whitespace();
            let first = fields.next()?;
            let name = match fields.next() {
                Some(name) if first.parse::<std::net::IpAddr>().is_ok() => name,
                Some(_) => return None,
                None => first,
            };
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            is_domain(&name).then_some(name)
        })
        .collect()
}

/// Download a list over HTTPS, or read it from a file.
pub fn fetch(source: &str) -> Result<BTreeSet<String>, String> {
    let text = if source.starts_with("https://") {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .https_only(true)
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .into();
        let fail = |e: ureq::Error| format!("could not download the list: {e}");
        let mut response = agent.get(source).call().map_err(fail)?;
        let body = response.body_mut().with_config().limit(MAX_BYTES);
        body.read_to_string().map_err(fail)?
    } else if source.contains("://") {
        return Err("the list must be an https:// address or a file".into());
    } else {
        std::fs::read_to_string(source).map_err(|e| format!("{source}: {e}"))?
    };
    let domains = parse(&text);
    match domains.len() {
        0 => Err("the list holds no domain names".into()),
        n if n > MAX_DOMAINS => Err(format!("the list is too large ({n} names)")),
        _ => Ok(domains),
    }
}

/// `source` plus the ad list.
pub fn fetch_with_ads(source: &str) -> Result<BTreeSet<String>, String> {
    let mut domains = fetch(source)?;
    domains.extend(fetch(AD_SOURCE)?);
    Ok(domains)
}

/// The hosts file without our section, and the names that section blocked.
fn split(hosts: &str) -> Result<(String, Vec<&str>), String> {
    let mut rest = String::new();
    let mut blocked = Vec::new();
    let mut inside = false;
    for line in hosts.split_inclusive('\n') {
        match line.trim() {
            BEGIN => inside = true,
            END if inside => inside = false,
            entry if inside => blocked.extend(entry.split_whitespace().nth(1)),
            _ => rest.push_str(line),
        }
    }
    // Without the end marker we cannot tell which lines are ours: change nothing.
    if inside {
        return Err(format!(
            "the line \"{END}\" is missing from the hosts file; fix it by hand"
        ));
    }
    Ok((rest, blocked))
}

/// The hosts file with our section replaced by `domains` (removed if empty).
pub fn render(hosts: &str, domains: &BTreeSet<String>) -> Result<String, String> {
    let (mut out, _) = split(hosts)?;
    if domains.is_empty() {
        return Ok(out);
    }
    let nl = if hosts.contains("\r\n") { "\r\n" } else { "\n" };
    if !out.is_empty() && !out.ends_with('\n') {
        out.push_str(nl);
    }
    out.push_str(BEGIN);
    out.push_str(nl);
    for domain in domains {
        out.push_str("0.0.0.0 ");
        out.push_str(domain);
        out.push_str(nl);
    }
    out.push_str(END);
    out.push_str(nl);
    Ok(out)
}

/// How many names the hosts file blocks through our section.
pub fn blocked(path: &Path) -> Result<usize, String> {
    Ok(split(&read(path)?)?.1.len())
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Write the new section, after copying the current file to `backup`.
pub fn apply(path: &Path, backup: &Path, domains: &BTreeSet<String>) -> Result<(), String> {
    let current = read(path)?;
    let new = render(&current, domains)?;
    if new == current {
        return Ok(());
    }
    if let Some(dir) = backup.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(backup, &current).map_err(|e| format!("{}: {e}", backup.display()))?;
    // Written in place, so the owner and permissions of the hosts file stay as they are.
    std::fs::write(path, new).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_only_domain_names() {
        let list = "# comment\n0.0.0.0 Bad.Example\n127.0.0.1 evil.example # why\nplain.example.\n\
                    6.6.6.6 bank.example\n0.0.0.0 localhost\n0.0.0.0 printer.local\n\
                    1.2.3.4\nnot a domain\n0.0.0.0 -x.example\n";
        let got: Vec<_> = parse(list).into_iter().collect();
        assert_eq!(
            got,
            [
                "bad.example",
                "bank.example",
                "evil.example",
                "plain.example"
            ]
        );
    }

    #[test]
    fn changes_only_its_own_section() {
        let original = "127.0.0.1 localhost\r\n10.0.0.2 nas\r\n";
        let domains = parse("bad.example");
        let blocked = render(original, &domains).unwrap();
        assert!(blocked.contains("0.0.0.0 bad.example\r\n"));
        assert_eq!(split(&blocked).unwrap().1, ["bad.example"]);
        // Applying again does not add a second section; removing restores the file.
        assert_eq!(render(&blocked, &domains).unwrap(), blocked);
        assert_eq!(render(&blocked, &BTreeSet::new()).unwrap(), original);
        // A damaged section is left alone.
        assert!(render(&format!("{BEGIN}\n0.0.0.0 a.example\n"), &domains).is_err());
    }

    #[test]
    fn backs_up_before_writing() {
        let dir = std::env::temp_dir().join(format!("ronda-dns-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (hosts, backup) = (dir.join("hosts"), dir.join("hosts.backup"));
        std::fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();
        apply(&hosts, &backup, &parse("bad.example")).unwrap();
        assert_eq!(blocked(&hosts).unwrap(), 1);
        assert_eq!(
            std::fs::read_to_string(&backup).unwrap(),
            "127.0.0.1 localhost\n"
        );
        assert!(fetch("http://insecure.example/list").is_err());
    }
}
