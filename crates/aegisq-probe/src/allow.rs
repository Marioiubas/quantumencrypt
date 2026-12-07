//! The allow-list: the only endpoints `aegisq probe` will connect to.
//!
//! ```toml
//! [[target]]
//! host = "online.bank.example"
//! port = 443
//! protocol = "tls"
//!
//! [[target]]
//! host = "10.20.0.5"
//! port = 22
//! protocol = "ssh"
//! ```
//!
//! Entries are exact: one host and one port each. Wildcards, CIDR ranges,
//! URLs and ports of 0 are rejected, so an allow-list can only ever name
//! specific endpoints that someone deliberately wrote down.

use serde::Deserialize;
use std::fmt;
use std::net::IpAddr;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tls,
    Ssh,
}

impl Protocol {
    pub fn scheme(self) -> &'static str {
        match self {
            Protocol::Tls => "tls",
            Protocol::Ssh => "ssh",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Target {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
}

impl Target {
    /// `host:port`, with IPv6 addresses in brackets.
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.protocol.scheme(), self.authority())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AllowListError {
    #[error("reading allow-list {0}: {1}")]
    Io(String, std::io::Error),
    #[error("allow-list: {0}")]
    Parse(String),
    #[error("allow-list entry {0}: {1}")]
    Invalid(usize, String),
    #[error("{0} is not in the allow-list; refusing to probe it")]
    NotAllowed(String),
    #[error("allow-list has no targets")]
    Empty,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    target: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    host: String,
    port: u16,
    protocol: Protocol,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowList {
    pub targets: Vec<Target>,
}

fn validate_host(host: &str) -> Result<String, String> {
    let h = host.trim();
    let bare = h.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<IpAddr>().is_ok() {
        // Lower case, like host names, so `select` (which compares in lower
        // case) finds IPv6 entries written with upper-case hex. The address
        // is the same; nothing else is normalised.
        return Ok(bare.to_ascii_lowercase());
    }
    if h.is_empty() || h.len() > 253 {
        return Err("host must be 1 to 253 characters".into());
    }
    if h.contains("://") || h.contains('/') {
        return Err(format!("'{h}' looks like a URL or a CIDR range; give one host name or IP address"));
    }
    if h.contains('*') {
        return Err(format!("'{h}' contains a wildcard; list each host explicitly"));
    }
    let ok = h.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    });
    if !ok {
        return Err(format!("'{h}' is not a valid host name"));
    }
    Ok(h.to_ascii_lowercase())
}

impl AllowList {
    pub fn from_toml(s: &str) -> Result<Self, AllowListError> {
        let file: File = toml::from_str(s).map_err(|e| AllowListError::Parse(e.to_string()))?;
        let mut targets = Vec::new();
        for (i, e) in file.target.into_iter().enumerate() {
            if e.port == 0 {
                return Err(AllowListError::Invalid(i + 1, "port 0 is not a valid target".into()));
            }
            let host = validate_host(&e.host).map_err(|m| AllowListError::Invalid(i + 1, m))?;
            let t = Target { protocol: e.protocol, host, port: e.port };
            if !targets.contains(&t) {
                targets.push(t);
            }
        }
        if targets.is_empty() {
            return Err(AllowListError::Empty);
        }
        Ok(AllowList { targets })
    }

    pub fn from_file(path: &Path) -> Result<Self, AllowListError> {
        let s = std::fs::read_to_string(path).map_err(|e| AllowListError::Io(path.display().to_string(), e))?;
        Self::from_toml(&s)
    }

    /// The targets to probe: all of them, or the requested ones, each of
    /// which must be in the allow-list exactly. Requests are written as
    /// `tls://host:port`, `ssh://host:port` or `host:port` (matching any
    /// protocol allowed for that endpoint).
    pub fn select(&self, requested: &[String]) -> Result<Vec<Target>, AllowListError> {
        if requested.is_empty() {
            return Ok(self.targets.clone());
        }
        let mut out = Vec::new();
        for r in requested {
            let lower = r.trim().to_ascii_lowercase();
            let matches: Vec<&Target> = self.targets.iter().filter(|t| t.to_string() == lower || t.authority() == lower).collect();
            if matches.is_empty() {
                return Err(AllowListError::NotAllowed(r.clone()));
            }
            for t in matches {
                if !out.contains(t) {
                    out.push(t.clone());
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "[[target]]\nhost = \"Online.Bank.example\"\nport = 443\nprotocol = \"tls\"\n\n[[target]]\nhost = \"10.0.0.5\"\nport = 22\nprotocol = \"ssh\"\n\n[[target]]\nhost = \"::1\"\nport = 8443\nprotocol = \"tls\"\n";

    #[test]
    fn parses_and_selects_exact_entries() {
        let a = AllowList::from_toml(LIST).unwrap();
        assert_eq!(a.targets.len(), 3);
        assert_eq!(a.targets[0].to_string(), "tls://online.bank.example:443");
        assert_eq!(a.targets[2].to_string(), "tls://[::1]:8443");
        assert_eq!(a.select(&[]).unwrap().len(), 3);
        assert_eq!(a.select(&["10.0.0.5:22".into()]).unwrap()[0].protocol, Protocol::Ssh);
        assert_eq!(a.select(&["tls://online.bank.example:443".into()]).unwrap().len(), 1);
    }

    /// Found by the allow_list fuzz target: an IPv6 entry written with
    /// upper-case hex could not be selected, because requests are compared
    /// in lower case. Lower-casing the stored literal names the same address.
    #[test]
    fn ipv6_entries_in_upper_case_can_be_selected() {
        let a = AllowList::from_toml("[[target]]\nhost = \"2001:DB8::A\"\nport = 22\nprotocol = \"ssh\"\n").unwrap();
        assert_eq!(a.targets[0].to_string(), "ssh://[2001:db8::a]:22");
        for r in ["ssh://[2001:db8::a]:22", "SSH://[2001:DB8::A]:22", "[2001:db8::a]:22"] {
            assert_eq!(a.select(&[r.into()]).unwrap(), a.targets, "{r}");
        }
        // Still exact: another address, or the same one in another spelling, is refused.
        for r in ["ssh://[2001:db8::b]:22", "ssh://[2001:db8:0::a]:22", "ssh://[2001:db8::a]:2222"] {
            assert!(matches!(a.select(&[r.into()]), Err(AllowListError::NotAllowed(_))), "{r}");
        }
    }

    #[test]
    fn refuses_anything_not_listed() {
        let a = AllowList::from_toml(LIST).unwrap();
        for r in ["online.bank.example:8443", "ssh://online.bank.example:443", "10.0.0.6:22", "evil.example:443"] {
            assert!(matches!(a.select(&[r.into()]), Err(AllowListError::NotAllowed(_))), "{r}");
        }
    }

    #[test]
    fn rejects_wildcards_ranges_urls_and_empty_lists() {
        for host in ["*.bank.example", "10.0.0.0/24", "https://bank.example", "bad host", ""] {
            let t = format!("[[target]]\nhost = \"{host}\"\nport = 443\nprotocol = \"tls\"\n");
            assert!(AllowList::from_toml(&t).is_err(), "{host}");
        }
        assert!(matches!(AllowList::from_toml(""), Err(AllowListError::Empty)));
        assert!(AllowList::from_toml("[[target]]\nhost = \"a.example\"\nport = 0\nprotocol = \"tls\"\n").is_err());
        assert!(AllowList::from_toml("[[target]]\nhost = \"a.example\"\nport = 22\nprotocol = \"telnet\"\n").is_err());
        assert!(AllowList::from_toml("[[target]]\nhost = \"a.example\"\nport = 22\nprotocol = \"ssh\"\nrange = 1\n").is_err());
    }
}
