//! The allow-list: the only endpoints `aegisq probe` will contact.
//!
//! ```toml
//! [[target]]
//! host = "online.bank.example"
//! port = 443
//! protocol = "tls"
//! address = "203.0.113.10"   # optional pin: the one address to contact
//!
//! [[target]]
//! host = "10.20.0.5"
//! port = 22
//! protocol = "ssh"
//! proxy = "dmz"              # optional: a [[proxy]] entry of this file
//!
//! [[proxy]]
//! name = "dmz"
//! protocol = "socks5"
//! host = "10.20.0.9"
//! port = 1080
//! ```
//!
//! Entries are exact: one host and one port each. Wildcards, CIDR ranges,
//! URLs and ports of 0 are rejected, so an allow-list can only ever name
//! specific endpoints that someone deliberately wrote down. A proxy is
//! usable only when it is itself an entry of the file. The full
//! specification, including the single-address rule the probe follows, is
//! docs/ALLOWLIST.md.

use aegisq_core::untrusted::safe_identifier;
use serde::de::IgnoredAny;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::path::Path;

/// Allow-list files larger than this are refused unparsed (AQ-13).
pub const MAX_ALLOW_LIST_BYTES: usize = 1024 * 1024;
/// At most this many `[[target]]` entries (AQ-13).
pub const MAX_TARGETS: usize = 4096;
/// At most this many `[[proxy]]` entries (AQ-13).
pub const MAX_PROXIES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Tls,
    Ssh,
    /// SMTP `STARTTLS`, then TLS ([`crate::starttls::smtp`]). Since 0.8.
    SmtpStarttls,
    /// LDAP StartTLS extended operation, then TLS ([`crate::starttls::ldap`]). Since 0.8.
    LdapStarttls,
    /// PostgreSQL `SSLRequest`, then TLS ([`crate::starttls::postgres`]). Since 0.8.
    PostgresStarttls,
}

impl Protocol {
    pub fn scheme(self) -> &'static str {
        match self {
            Protocol::Tls => "tls",
            Protocol::Ssh => "ssh",
            Protocol::SmtpStarttls => "smtp-starttls",
            Protocol::LdapStarttls => "ldap-starttls",
            Protocol::PostgresStarttls => "postgres-starttls",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    /// RFC 1928, with no authentication or RFC 1929 username and password.
    Socks5,
}

/// A `[[proxy]]` entry. It holds the *names* of the environment variables
/// with its credentials, never the credentials.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Proxy {
    pub name: String,
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    /// The one address to contact for the proxy, when pinned.
    pub address: Option<IpAddr>,
    pub username_env: Option<String>,
    pub password_env: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Target {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    /// The one address to contact, when pinned; otherwise the host itself if
    /// it is an address, or the first address it resolves to.
    pub address: Option<IpAddr>,
    /// The proxy to connect through, resolved from the file's `[[proxy]]` entries.
    pub proxy: Option<Proxy>,
}

impl Target {
    /// A direct, unpinned target.
    pub fn new(protocol: Protocol, host: impl Into<String>, port: u16) -> Self {
        Target { protocol, host: host.into(), port, address: None, proxy: None }
    }

    /// `host:port`, with IPv6 addresses in brackets.
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// `protocol://host:port` without pin or proxy: entries that share it
    /// must be identical.
    fn endpoint(&self) -> String {
        self.to_string()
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
    #[error("allow-list proxy entry {0}: {1}")]
    InvalidProxy(usize, String),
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
    #[serde(default)]
    proxy: Vec<ProxyEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    host: String,
    port: u16,
    protocol: Protocol,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    proxy: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyEntry {
    name: String,
    protocol: ProxyProtocol,
    host: String,
    port: u16,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    username_env: Option<String>,
    #[serde(default)]
    password_env: Option<String>,
    // Credentials written into the file are recognised only to refuse them
    // with a message that does not repeat their value.
    #[serde(default)]
    username: Option<IgnoredAny>,
    #[serde(default)]
    password: Option<IgnoredAny>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowList {
    pub targets: Vec<Target>,
    pub proxies: Vec<Proxy>,
}

/// `ip` in the form the probe connects to, or `None` when it does not name
/// one host: unspecified, multicast and broadcast addresses, also written as
/// IPv4-mapped IPv6 (`::ffff:0.0.0.0`), which the system connects to as the
/// IPv4 address. The one rule for hosts, pins and DNS answers (U6-F7).
pub(crate) fn one_host(ip: IpAddr) -> Option<IpAddr> {
    let ip = ip.to_canonical();
    let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    (!ip.is_unspecified() && !ip.is_multicast() && !broadcast).then_some(ip)
}

/// Checks a host and gives it in the spelling endpoints are compared in. The
/// errors here and in [`validate_pin`] do not repeat the value: a credential
/// written on the wrong line is a likely mistake, and the entry's number says
/// where to look (U6-F8).
fn validate_host(host: &str) -> Result<String, String> {
    let h = host.trim();
    let bare = h.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        // The canonical spelling (RFC 5952 for IPv6: lower case, shortest
        // form; IPv4 for an IPv4-mapped address), so one address written two
        // ways is one endpoint, and `select` finds it however the request
        // spells it.
        return match one_host(ip) {
            Some(ip) => Ok(ip.to_string()),
            None => Err("host is an unspecified, multicast or broadcast address, which does not name one host".into()),
        };
    }
    if h.is_empty() || h.len() > 253 {
        return Err("host must be 1 to 253 characters".into());
    }
    if h.contains("://") || h.contains('/') {
        return Err("host looks like a URL or a CIDR range; give one host name or IP address".into());
    }
    if h.contains('*') {
        return Err("host contains a wildcard; list each host explicitly".into());
    }
    // `getaddrinfo` reads numeric shorthand the way `inet_aton` does
    // (`010.0.0.1` is 8.0.0.1, `127.1` and `2130706433` are 127.0.0.1), so
    // a host that is not a standard IP address but looks numeric would be
    // contacted at an address the operator did not write (T34). An IPv4
    // address must be four decimal octets; a host name's last label is
    // never all digits.
    let numeric = |l: &str| {
        let hex = l.strip_prefix("0x").or_else(|| l.strip_prefix("0X"));
        match hex {
            Some(x) => x.chars().all(|c| c.is_ascii_hexdigit()),
            None => !l.is_empty() && l.chars().all(|c| c.is_ascii_digit()),
        }
    };
    let last = h.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    if numeric(last) || h.split('.').filter(|l| !l.is_empty()).all(numeric) {
        return Err("host is neither a standard IP address nor a host name; write an IPv4 address as four decimal octets".into());
    }
    let ok = h.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    });
    if !ok {
        return Err("host is not a valid host name".into());
    }
    Ok(h.to_ascii_lowercase())
}

/// An address pin: one IP address that can be connected to. Brackets around
/// an IPv6 address are accepted. Unspecified, multicast and broadcast
/// addresses are refused (connecting to them reaches no single host).
fn validate_pin(addr: &str, host: &str) -> Result<IpAddr, String> {
    let a = addr.trim();
    let bare = a.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(a);
    let ip: IpAddr = bare.parse().map_err(|_| "address is not one IPv4 or IPv6 address")?;
    let ip = one_host(ip).ok_or("address does not name one host")?;
    if let Ok(literal) = host.parse::<IpAddr>() {
        if literal != ip {
            return Err(format!("address {ip} differs from host {literal}, which is itself an address"));
        }
    }
    Ok(ip)
}

/// A proxy name: 1 to 64 letters, digits, `.`, `_` or `-`, starting with a
/// letter or digit.
fn valid_proxy_name(n: &str) -> bool {
    (1..=64).contains(&n.len())
        && n.starts_with(|c: char| c.is_ascii_alphanumeric())
        && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// An environment variable name: letters, digits and `_`, not starting with
/// a digit, at most 128 characters.
fn valid_env_name(n: &str) -> bool {
    (1..=128).contains(&n.len()) && !n.starts_with(|c: char| c.is_ascii_digit()) && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn proxy_from(e: ProxyEntry) -> Result<Proxy, String> {
    if e.username.is_some() || e.password.is_some() {
        return Err("credentials must not be written in the allow-list; name the environment variables \
                    that hold them with username_env and password_env"
            .into());
    }
    if !valid_proxy_name(&e.name) {
        return Err("name must be 1 to 64 letters, digits, '.', '_' or '-', starting with a letter or digit".into());
    }
    if e.port == 0 {
        return Err("port 0 is not a valid proxy".into());
    }
    let host = validate_host(&e.host)?;
    let address = e.address.as_deref().map(|a| validate_pin(a, &host)).transpose()?;
    match (&e.username_env, &e.password_env) {
        (Some(_), None) | (None, Some(_)) => return Err("give both username_env and password_env, or neither".into()),
        _ => {}
    }
    // The value is not shown: the likeliest mistake is a credential written
    // where its variable's name belongs.
    for (key, v) in [("username_env", &e.username_env), ("password_env", &e.password_env)] {
        if v.as_deref().is_some_and(|v| !valid_env_name(v)) {
            return Err(format!(
                "{key} must name an environment variable (letters, digits and '_', not starting with a digit); its value is not shown"
            ));
        }
    }
    // Credentials go to whatever answers at the proxy's address in clear
    // text, so that address must not be decided by a DNS answer.
    if e.username_env.is_some() && address.is_none() && host.parse::<IpAddr>().is_err() {
        return Err("a proxy with credentials needs an address pin or an IP address as its host: \
                    the credentials must not go wherever a DNS answer points"
            .into());
    }
    Ok(Proxy {
        name: e.name,
        protocol: e.protocol,
        host,
        port: e.port,
        address,
        username_env: e.username_env,
        password_env: e.password_env,
    })
}

/// A TOML error as `line L, column C: message`, without the source excerpt
/// the toml crate's own rendering quotes (it could hold a credential someone
/// wrote by mistake), and without any value or unexpected name that the
/// message itself quotes ([`without_values`]).
fn parse_error(text: &str, e: &toml::de::Error) -> String {
    let msg = without_values(e.message());
    match e.span() {
        Some(span) => {
            let before = &text.as_bytes()[..span.start.min(text.len())];
            let line = before.iter().filter(|&&b| b == b'\n').count() + 1;
            let col = before.iter().rev().take_while(|&&b| b != b'\n').count() + 1;
            format!("line {line}, column {col}: {msg}")
        }
        None => msg,
    }
}

/// A message of the toml crate without what it quotes from the file. A syntax
/// error quotes nothing but a repeated key: it names the kind of token and
/// what was expected. The others start with one of the words below. An unknown key is shown when
/// it looks like one, since a misspelt key is the usual cause.
fn without_values(msg: &str) -> String {
    let msg = msg.trim();
    // The part after the value is serde's own text, so the last match is it.
    let expected = |what: &str| match msg.rsplit_once(", expected ") {
        Some((_, e)) => format!("{what}, expected {e}"),
        None => what.to_string(),
    };
    for what in ["invalid type", "invalid value", "invalid length", "unknown variant"] {
        if msg.starts_with(what) {
            return expected(what);
        }
    }
    if let Some(rest) = msg.strip_prefix("unknown field `") {
        let key_like = |k: &&str| (1..=24).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_lowercase() || matches!(b, b'_' | b'-'));
        return match rest.split('`').next().filter(key_like) {
            Some(key) => expected(&format!("unknown field `{key}`")),
            None => expected("unknown field"),
        };
    }
    // Two syntax errors end with a key of the file, which may hold anything.
    let (msg, end) = match (msg.find("duplicate key `"), msg.find("dotted key `")) {
        (Some(at), _) => (&msg[..at], "duplicate key"),
        (None, Some(at)) => (&msg[..at], "a dotted key extends something that is not a table"),
        (None, None) => (msg, ""),
    };
    msg.lines().chain((!end.is_empty()).then_some(end)).collect::<Vec<_>>().join("; ")
}

impl AllowList {
    pub fn from_toml(s: &str) -> Result<Self, AllowListError> {
        if s.len() > MAX_ALLOW_LIST_BYTES {
            return Err(AllowListError::Parse(format!("larger than {MAX_ALLOW_LIST_BYTES} bytes; not read")));
        }
        let file: File = toml::from_str(s).map_err(|e| AllowListError::Parse(parse_error(s, &e)))?;
        if file.target.len() > MAX_TARGETS {
            return Err(AllowListError::Parse(format!("more than {MAX_TARGETS} targets")));
        }
        if file.proxy.len() > MAX_PROXIES {
            return Err(AllowListError::Parse(format!("more than {MAX_PROXIES} proxies")));
        }
        let mut proxies: Vec<Proxy> = Vec::new();
        let mut proxy_at: HashMap<String, usize> = HashMap::new();
        for (i, e) in file.proxy.into_iter().enumerate() {
            let p = proxy_from(e).map_err(|m| AllowListError::InvalidProxy(i + 1, m))?;
            if proxy_at.insert(p.name.clone(), proxies.len()).is_some() {
                return Err(AllowListError::InvalidProxy(i + 1, format!("proxy '{}' is defined twice", p.name)));
            }
            proxies.push(p);
        }
        let mut targets: Vec<Target> = Vec::new();
        // Each endpoint once, keyed on its text, so duplicates are found in
        // linear time (AQ-13).
        let mut target_at: HashMap<String, usize> = HashMap::new();
        for (i, e) in file.target.into_iter().enumerate() {
            let invalid = |m: String| AllowListError::Invalid(i + 1, m);
            if e.port == 0 {
                return Err(invalid("port 0 is not a valid target".into()));
            }
            let host = validate_host(&e.host).map_err(invalid)?;
            let address = e.address.as_deref().map(|a| validate_pin(a, &host)).transpose().map_err(invalid)?;
            let proxy = match e.proxy {
                None => None,
                Some(name) => match proxy_at.get(&name) {
                    Some(&at) => Some(proxies[at].clone()),
                    None => {
                        // Shown only when it could be a proxy's name.
                        let shown = if valid_proxy_name(&name) { format!("proxy '{name}'") } else { "its proxy".into() };
                        return Err(invalid(format!(
                            "{shown} is not a [[proxy]] entry of this allow-list; a proxy must itself be allow-listed"
                        )));
                    }
                },
            };
            let t = Target { protocol: e.protocol, host, port: e.port, address, proxy };
            match target_at.get(&t.endpoint()) {
                Some(&at) if targets[at] == t => {} // an exact repeat, counted once
                Some(_) => return Err(invalid(format!("{} is listed twice with a different address or proxy", t.endpoint()))),
                None => {
                    target_at.insert(t.endpoint(), targets.len());
                    targets.push(t);
                }
            }
        }
        if targets.is_empty() {
            return Err(AllowListError::Empty);
        }
        Ok(AllowList { targets, proxies })
    }

    /// Read and parse an allow-list file of at most [`MAX_ALLOW_LIST_BYTES`].
    pub fn from_file(path: &Path) -> Result<Self, AllowListError> {
        use std::io::Read;
        let io = |e| AllowListError::Io(path.display().to_string(), e);
        let mut bytes = Vec::new();
        std::fs::File::open(path).and_then(|f| f.take(MAX_ALLOW_LIST_BYTES as u64 + 1).read_to_end(&mut bytes)).map_err(io)?;
        if bytes.len() > MAX_ALLOW_LIST_BYTES {
            return Err(AllowListError::Parse(format!("{} is larger than {MAX_ALLOW_LIST_BYTES} bytes; not read", path.display())));
        }
        let s = String::from_utf8(bytes).map_err(|_| io(std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8")))?;
        Self::from_toml(&s)
    }

    /// The targets to probe: all of them, or the requested ones, each of
    /// which must be in the allow-list exactly. Requests are written as
    /// `protocol://host:port` (`tls://`, `ssh://`, `smtp-starttls://`...) or
    /// `host:port` (matching every protocol allowed for that endpoint).
    pub fn select(&self, requested: &[String]) -> Result<Vec<Target>, AllowListError> {
        if requested.is_empty() {
            return Ok(self.targets.clone());
        }
        let index = self.index();
        let mut out = Vec::new();
        let mut taken = HashSet::new();
        for r in requested {
            let matches = index.matching(r);
            if matches.is_empty() {
                return Err(AllowListError::NotAllowed(safe_identifier(r, 256)));
            }
            for &at in matches {
                if taken.insert(at) {
                    out.push(self.targets[at].clone());
                }
            }
        }
        Ok(out)
    }

    /// The requests that match no entry, in the order given, so every
    /// refused request can be recorded, not only the first.
    pub fn unlisted(&self, requested: &[String]) -> Vec<String> {
        let index = self.index();
        requested.iter().filter(|r| index.matching(r).is_empty()).cloned().collect()
    }

    /// The entries by `protocol://host:port` and by `host:port`, built once
    /// per call so that each request is a lookup, not a pass over every
    /// entry (AQ-13).
    fn index(&self) -> Index {
        let mut by: HashMap<String, Vec<usize>> = HashMap::new();
        for (at, t) in self.targets.iter().enumerate() {
            by.entry(t.to_string()).or_default().push(at);
            by.entry(t.authority()).or_default().push(at);
        }
        Index { by }
    }
}

/// Entry positions by the two spellings a request can use.
struct Index {
    by: HashMap<String, Vec<usize>>,
}

impl Index {
    /// The positions of the entries a request names, in file order.
    fn matching(&self, request: &str) -> &[usize] {
        self.by.get(&canonical_request(request)).map(Vec::as_slice).unwrap_or(&[])
    }
}

/// A request in lower case, with a bracketed IPv6 address in its canonical
/// spelling (an IPv4-mapped one as IPv4), to compare with entries, whose IP
/// hosts are canonical.
fn canonical_request(request: &str) -> String {
    let lower = request.trim().to_ascii_lowercase();
    if let (Some(open), Some(close)) = (lower.find('['), lower.find(']')) {
        if open < close {
            if let Ok(ip) = lower[open + 1..close].parse::<std::net::Ipv6Addr>() {
                return match ip.to_canonical() {
                    IpAddr::V4(ip) => format!("{}{ip}{}", &lower[..open], &lower[close + 1..]),
                    IpAddr::V6(ip) => format!("{}{ip}{}", &lower[..=open], &lower[close..]),
                };
            }
        }
    }
    lower
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "[[target]]\nhost = \"Online.Bank.example\"\nport = 443\nprotocol = \"tls\"\n\n[[target]]\nhost = \"10.0.0.5\"\nport = 22\nprotocol = \"ssh\"\n\n[[target]]\nhost = \"::1\"\nport = 8443\nprotocol = \"tls\"\n";

    #[test]
    fn one_ipv6_address_written_two_ways_is_one_endpoint() {
        let long = "[[target]]\nhost = \"2001:DB8:0:0:0:0:0:A\"\nport = 443\nprotocol = \"tls\"\n";
        let a = AllowList::from_toml(long).unwrap();
        assert_eq!(a.targets[0].host, "2001:db8::a");
        assert_eq!(a.select(&["tls://[2001:db8::a]:443".into()]).unwrap().len(), 1);
        assert_eq!(a.select(&["[2001:0db8:0000::000a]:443".into()]).unwrap().len(), 1);
        // The same endpoint twice with different pins is refused however it is spelled.
        let twice = format!("{long}address = \"2001:db8::a\"\n\n[[target]]\nhost = \"2001:db8::a\"\nport = 443\nprotocol = \"tls\"\naddress = \"2001:db8::b\"\n");
        assert!(AllowList::from_toml(&twice).is_err());
    }

    #[test]
    fn every_unlisted_request_is_named() {
        let a = AllowList::from_toml(LIST).unwrap();
        let asked: Vec<String> = ["10.0.0.5:22", "a.example:443", "tls://[::1]:8443", "10.0.0.5:23"].map(String::from).into();
        assert_eq!(a.unlisted(&asked), ["a.example:443", "10.0.0.5:23"]);
    }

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
        // The same address in any spelling names the entry (since 0.8).
        for r in ["ssh://[2001:db8::a]:22", "SSH://[2001:DB8::A]:22", "[2001:db8::a]:22", "ssh://[2001:db8:0::a]:22"] {
            assert_eq!(a.select(&[r.into()]).unwrap(), a.targets, "{r}");
        }
        // Still exact: another address or port is refused.
        for r in ["ssh://[2001:db8::b]:22", "ssh://[2001:db8::a]:2222"] {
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
        // A file of proxies alone has no targets.
        let only_proxy = "[[proxy]]\nname = \"p\"\nprotocol = \"socks5\"\nhost = \"10.0.0.1\"\nport = 1080\n";
        assert!(matches!(AllowList::from_toml(only_proxy), Err(AllowListError::Empty)));
    }

    #[test]
    fn protocol_values_are_kebab_case() {
        for (text, p) in [
            ("tls", Protocol::Tls),
            ("ssh", Protocol::Ssh),
            ("smtp-starttls", Protocol::SmtpStarttls),
            ("ldap-starttls", Protocol::LdapStarttls),
            ("postgres-starttls", Protocol::PostgresStarttls),
        ] {
            let a = AllowList::from_toml(&format!("[[target]]\nhost = \"a.example\"\nport = 1\nprotocol = \"{text}\"\n")).unwrap();
            assert_eq!(a.targets[0].protocol, p);
            assert_eq!(p.scheme(), text);
        }
        for bad in ["TLS", "smtp_starttls", "smtpstarttls", "starttls", "socks5"] {
            let t = format!("[[target]]\nhost = \"a.example\"\nport = 1\nprotocol = \"{bad}\"\n");
            assert!(AllowList::from_toml(&t).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_errors_name_a_position_and_not_the_source_line() {
        let text = "[[proxy]]\nname = \"p\"\nprotocol = \"socks5\"\nhost = \"10.0.0.1\"\nport = 1080\ntoken = \"Zm9vYmFyLXNlY3JldA\"\n";
        let e = AllowList::from_toml(text).unwrap_err().to_string();
        assert!(e.contains("line 6, column 1"), "{e}");
        assert!(e.contains("unknown field `token`"), "{e}");
        assert!(!e.contains("Zm9vYmFyLXNlY3JldA"), "{e}");
    }

    fn target(host: &str, more: &str) -> String {
        format!("[[target]]\nhost = \"{host}\"\nport = 443\nprotocol = \"tls\"\n{more}")
    }

    /// U6-F7: `::ffff:0.0.0.0` passed as a pin and reached the local host,
    /// and a host was not checked at all.
    #[test]
    fn an_address_that_names_no_single_host_is_refused_in_every_spelling() {
        for ip in [
            "0.0.0.0",
            "::",
            "255.255.255.255",
            "224.0.0.1",
            "ff02::1",
            "::ffff:0.0.0.0",
            "::ffff:0:0",
            "::ffff:255.255.255.255",
            "::ffff:239.1.2.3",
        ] {
            for text in [target(ip, ""), target(&format!("[{ip}]"), ""), target("a.example", &format!("address = \"{ip}\"\n"))] {
                let e = AllowList::from_toml(&text).expect_err(ip).to_string();
                assert!(e.contains("does not name one host"), "{ip}: {e}");
            }
            let proxy = format!("[[proxy]]\nname = \"p\"\nprotocol = \"socks5\"\nhost = \"{ip}\"\nport = 1080\n");
            assert!(AllowList::from_toml(&(target("a.example", "") + &proxy)).is_err(), "{ip}");
        }
    }

    #[test]
    fn an_ipv4_mapped_address_is_the_ipv4_address() {
        let a = AllowList::from_toml(&target("::ffff:10.0.0.5", "address = \"10.0.0.5\"\n")).unwrap();
        assert_eq!(a.targets[0].to_string(), "tls://10.0.0.5:443");
        assert_eq!(a.targets[0].address, Some("10.0.0.5".parse().unwrap()));
        for r in ["10.0.0.5:443", "tls://10.0.0.5:443", "tls://[::ffff:10.0.0.5]:443", "[::FFFF:a00:5]:443"] {
            assert_eq!(a.select(&[r.into()]).unwrap(), a.targets, "{r}");
        }
        assert!(a.select(&["[::ffff:10.0.0.6]:443".into()]).is_err());
        // One endpoint, so a second pin for it is a contradiction.
        let twice = target("::ffff:10.0.0.5", "proxy = \"p\"\n") + &target("10.0.0.5", "");
        let proxy = "[[proxy]]\nname = \"p\"\nprotocol = \"socks5\"\nhost = \"10.0.0.1\"\nport = 1080\n";
        assert!(AllowList::from_toml(&(twice + proxy)).unwrap_err().to_string().contains("twice"));
    }

    /// U6-F8: whatever is written in the wrong place, the error does not
    /// repeat it.
    #[test]
    fn no_error_repeats_a_value_of_the_file() {
        let secret = "Hunter2-tr0ub4dor";
        let odd = "Hunter2 tr0ub4dor*/";
        let entry = |host: &str, port: &str, protocol: &str| format!("[[target]]\nhost = {host}\nport = {port}\nprotocol = {protocol}\n");
        let q = |s: &str| format!("\"{s}\"");
        let proxy = |name: &str, host: &str, more: &str| {
            format!("[[proxy]]\nname = {name}\nprotocol = \"socks5\"\nhost = {host}\nport = 1080\n{more}")
        };
        let good = entry("\"a.example\"", "443", "\"tls\"");
        let mut files = vec![
            entry("\"a.example\"", &q(secret), "\"tls\""),
            entry("\"a.example\"", "443", &q(secret)),
            entry("\"a.example\"", "443", &q(&format!("{secret}, expected {secret}"))),
            entry(&q(&format!("{secret}_")), "443", "\"tls\""),
            entry(&q(odd), "443", "\"tls\""),
            entry(&q(&format!("https://{secret}")), "443", "\"tls\""),
            entry(&q(&format!("{secret}.1")), "443", "\"tls\""),
            entry(secret, "443", "\"tls\""),
            format!("{good}address = {}\n", q(secret)),
            format!("{good}proxy = {}\n", q(odd)),
            format!("{good}{secret} = 1\n"),
            format!("{good}{secret} = 1\n{secret} = 2\n"),
            format!("{good}host.{secret} = 1\n"),
            format!("{good}\"{secret}\n"),
            format!("[{secret}]\n[{secret}]\n"),
            format!("[\"a\\n{secret}\"]\n[\"a\\n{secret}\"]\n"),
            format!("target = {}\n", q(secret)),
        ];
        files.push(good.clone() + &proxy(&q(odd), "\"10.0.0.1\"", ""));
        files.push(good.clone() + &proxy("\"p\"", &q(odd), ""));
        files.push(good.clone() + &proxy("\"p\"", "\"10.0.0.1\"", &format!("password = {}\n", q(secret))));
        files.push(good.clone() + &proxy("\"p\"", "\"10.0.0.1\"", &format!("username_env = {}\npassword_env = \"P\"\n", q(secret))));
        // Numbers, too: a password can be one.
        files.push(good.clone() + &proxy("\"p\"", "\"10.0.0.1\"", "username_env = \"U\"\npassword_env = 4142434445\n"));
        files.push(entry("\"a.example\"", "4142434445", "\"tls\""));
        for f in files {
            let e = AllowList::from_toml(&f).expect_err(&f).to_string();
            for part in ["Hunter2", "tr0ub4dor", "41424344", "\n"] {
                assert!(!e.contains(part), "{f}\n{e}");
            }
        }
        // The kind, the position and what was expected are still there.
        let e = AllowList::from_toml(&entry("\"a.example\"", "443", &q(secret))).unwrap_err().to_string();
        assert!(e.contains("line 4, column 12: unknown variant, expected one of `tls`"), "{e}");
        let e = AllowList::from_toml(&entry("\"a.example\"", "99999", "\"tls\"")).unwrap_err().to_string();
        assert!(e.contains("invalid value, expected u16"), "{e}");
    }

    #[test]
    fn a_refused_request_is_shown_without_control_characters() {
        let a = AllowList::from_toml(LIST).unwrap();
        let e = a.select(&["evil\u{1b}[31m\u{202e}.example:443".into()]).unwrap_err().to_string();
        assert!(e.contains("evil") && !e.contains(aegisq_core::untrusted::is_unsafe_char), "{e:?}");
    }
}
