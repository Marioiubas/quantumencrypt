//! AegisQ Probe: authorised, allow-listed live probing of TLS and SSH key
//! exchange. For discovery only: it validates no certificate, so nothing of
//! it may be used to protect a connection.
//!
//! Configuration files say what a server *offers*; a probe shows what it
//! *negotiates*. The probe connects only to targets listed in an allow-list
//! file ([`allow`]), contacts exactly one IP address per target (the pin,
//! the host itself, or the first address its name resolves to; never a
//! second one), sends no application data, never authenticates, and never
//! completes an SSH key exchange or a TLS 1.0/1.1 handshake ([`legacy`] and
//! the TLS 1.2 checks in [`tls12`] read only the ServerHello and the
//! certificates after it). For STARTTLS
//! targets it sends only the fixed plaintext commands [`starttls`] documents
//! before each handshake.
//! A target with a `proxy` is reached through that allow-listed SOCKS5
//! proxy ([`socks`]), contacted at its own one address, and its name is then
//! resolved by the proxy unless it is pinned.
//! Findings use the same data model as file discovery, so every report
//! format, the risk engine and `aegisq diff` work on them unchanged; each
//! also records the address contacted. The allow-list and these rules are
//! specified in docs/ALLOWLIST.md.
//!
//! Locations are `protocol://host:port` (`tls://`, `ssh://`,
//! `smtp-starttls://`, `ldap-starttls://`, `postgres-starttls://`), with no
//! line.

#![forbid(unsafe_code)]

pub mod allow;
#[doc(hidden)]
pub mod fuzz;
pub mod legacy;
mod mask;
pub mod socks;
pub mod ssh;
pub mod starttls;
pub mod tls;
pub mod tls12;

use aegisq_core::algorithm::{self as alg, Algorithm, Primitive};
use aegisq_core::untrusted::{safe_identifier, safe_message};
use aegisq_core::{AssetKind, CertificateInfo, Confidence, Finding, Location, ProtocolInfo, QuantumStatus, Usage};
use allow::{Protocol, Proxy, Target};
use legacy::{Older, Verdict};
use mask::Credential;
use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use time::OffsetDateTime;

/// Longest per-connection timeout accepted.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(60);

/// A target's whole probe (resolving its name, every connection, SOCKS and
/// STARTTLS exchange and handshake) must finish within this many timeouts
/// (AQ-07). A TLS target takes nine to eleven connections ([`tls`]); a server
/// that answers each just inside the timeout is stopped here instead of
/// holding the probe for nine or more timeouts.
pub const TARGET_BUDGET_TIMEOUTS: u32 = 4;

/// Name lookups that may be left waiting for an answer in one run. The
/// operating system's resolver cannot be interrupted, so a lookup that
/// outlives its target's budget keeps its thread until it returns.
pub const MAX_WAITING_LOOKUPS: usize = 64;

/// Different names read from one name-list of an SSH server. The lists in use
/// have a few dozen; a KEXINIT has room for thousands of short names, each of
/// which would become a finding (U6-adv-5). The rest is counted as not read.
pub const MAX_SSH_NAMES: usize = 256;

/// Certificates read from one chain. Chains in use have at most about ten; a
/// handshake message has room for thousands, each of which would become a
/// finding and a gap (V10-2). The rest is counted as not read.
pub const MAX_CHAIN_CERTIFICATES: usize = 32;

/// The time left for one target's probe ([`TARGET_BUDGET_TIMEOUTS`]).
struct Clock {
    until: Instant,
    budget: Duration,
    /// A connection to the target itself was opened.
    reached: Cell<bool>,
}

impl Clock {
    fn new(timeout: Duration) -> Clock {
        let budget = timeout * TARGET_BUDGET_TIMEOUTS;
        Clock { until: Instant::now() + budget, budget, reached: Cell::new(false) }
    }

    /// `timeout`, or less if less is left of the target's budget; an error
    /// once it is spent.
    fn limit(&self, timeout: Duration) -> std::io::Result<Duration> {
        let left = self.left();
        if left.is_zero() {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, self.why()));
        }
        Ok(timeout.min(left))
    }

    fn left(&self) -> Duration {
        self.until.saturating_duration_since(Instant::now())
    }

    /// Whether the budget is spent. A read that was cut short to end with it
    /// may return a little early.
    fn over(&self) -> bool {
        self.left() < Duration::from_millis(5)
    }

    fn why(&self) -> String {
        format!("stopped: the target's time budget ({} s, {TARGET_BUDGET_TIMEOUTS} timeouts) was spent", self.budget.as_secs_f32())
    }
}

/// A connection during the plaintext exchange with a proxy or a STARTTLS
/// server: each read and write ends with the target's budget at the latest,
/// however many replies the exchange has (U6-F4).
struct Bounded<'a> {
    s: &'a mut TcpStream,
    clock: &'a Clock,
    timeout: Duration,
}

impl Read for Bounded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.s.read(buf)
    }
}

impl Write for Bounded<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.s.set_write_timeout(Some(self.clock.limit(self.timeout)?))?;
        self.s.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.s.flush()
    }
}

impl starttls::Plaintext for Bounded<'_> {
    fn limit_read(&mut self, d: Duration) -> io::Result<()> {
        self.s.set_read_timeout(Some(self.clock.limit(d)?))
    }
}

/// Resolves a host name and port to socket addresses, in preference order.
/// The probe contacts only the first address returned, and only its IP. Runs
/// on a thread of its own, so that a lookup without an answer ends with the
/// target's time budget.
pub type Resolver = Arc<dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + Sync>;

#[derive(Clone)]
pub struct ProbeOptions {
    /// Connect, read and write timeout for every connection.
    pub timeout: Duration,
    /// Reference time for certificate validity.
    pub now: OffsetDateTime,
    /// Name resolution for targets that are neither pinned nor IP addresses.
    /// `None` (the default, and what the CLI uses) is the operating system's
    /// resolver. A hook for tests and embedders: whatever it returns, only
    /// the first address is contacted.
    pub resolver: Option<Resolver>,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        ProbeOptions { timeout: Duration::from_secs(5), now: OffsetDateTime::now_utc(), resolver: None }
    }
}

impl std::fmt::Debug for ProbeOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeOptions")
            .field("timeout", &self.timeout)
            .field("now", &self.now)
            .field("resolver", &self.resolver.as_ref().map(|_| "custom"))
            .finish()
    }
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct ProbeStats {
    pub targets: usize,
    pub reachable: usize,
    pub tls_handshakes: usize,
    pub ssh_kexinits: usize,
}

/// How the one address contacted for a target was chosen (docs/ALLOWLIST.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ResolvedBy {
    /// The entry's `address` pin; no DNS query was made.
    Pin,
    /// The entry's host is itself an IP address.
    Literal,
    /// The first address the resolver returned for the host name.
    Dns,
    /// The proxy resolved the host name (SOCKS5 ATYP domain).
    Proxy,
}

/// What happened to one target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// About to contact the address: written ahead of any connection, so a
    /// run that is interrupted, or whose audit log fails, never leaves a
    /// contact unrecorded. A final line for the same target follows.
    Attempt,
    /// At least one TLS handshake or SSH KEXINIT succeeded.
    Ok,
    /// The address accepted a connection but no handshake succeeded. What it
    /// showed before that (a TLS 1.2 ServerHello, a certificate) is reported.
    Failed,
    /// The TCP connection to the address failed, or the proxy did not
    /// connect to the target.
    Unreachable,
    /// The host name (the target's, or its proxy's) resolved to no address
    /// that can be contacted, or not in time.
    Unresolved,
    /// The target was not contacted: its proxy's credentials could not be
    /// read.
    Skipped,
    /// A command-line request the allow-list refused; nothing was contacted.
    Refused,
}

/// One target as the probe handled it: a line of the audit log
/// (`aegisq probe --audit-log`), less the time and the user, which the
/// writer adds. Holds no credentials.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Contact {
    /// `protocol://host:port`, as in reports.
    pub target: String,
    /// The IP address contacted, if any: through a proxy, the address the
    /// proxy was asked to connect to (the pin or IP host), or none when the
    /// proxy resolved the name.
    pub address: Option<IpAddr>,
    pub resolved_by: Option<ResolvedBy>,
    /// The name of the proxy entry used, if any.
    pub proxy: Option<String>,
    /// The one IP address of that proxy the probe connected to.
    pub proxy_address: Option<IpAddr>,
    pub outcome: Outcome,
    /// Why the outcome is not `ok`, redacted.
    pub detail: Option<String>,
}

impl Contact {
    /// A command-line request the allow-list refused before anything was contacted.
    pub fn refused(request: &str) -> Self {
        Contact {
            target: safe_identifier(request, 256),
            address: None,
            resolved_by: None,
            proxy: None,
            proxy_address: None,
            outcome: Outcome::Refused,
            detail: Some("not in the allow-list".into()),
        }
    }
}

/// What a [`Gap`] is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GapKind {
    /// Nothing about the target could be told.
    Target,
    /// The answer to one of the questions the probe asks.
    Check,
    /// A certificate the server presented, or should have.
    Certificate,
    /// Names of an SSH server's lists.
    Names,
}

/// Something that the probe set out to learn about a target and could not.
/// What it would have shown is in no finding, so a result with gaps never
/// means that there is nothing to report. Each is a warning, too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gap {
    pub kind: GapKind,
    /// `protocol://host:port`, as in reports.
    pub target: String,
    /// What was not learned and why, redacted.
    pub detail: String,
}

#[derive(Debug, Default)]
pub struct ProbeResult {
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
    /// What could not be determined. Empty: every question the probe asks
    /// got an answer from every target.
    pub gaps: Vec<Gap>,
    pub stats: ProbeStats,
    /// One entry per target, in order.
    pub contacts: Vec<Contact>,
}

fn location(t: &Target) -> Location {
    Location { path: t.to_string(), line: None }
}

/// What choosing an address needs: the run's resolver and its lookups still
/// without an answer, and the target's clock.
struct Lookup<'a> {
    resolver: Option<&'a Resolver>,
    waiting: &'a Arc<AtomicUsize>,
    clock: &'a Clock,
}

impl Lookup<'_> {
    /// Resolve `host`, waiting at most for what is left of the target's
    /// budget (U6-F3).
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        if self.waiting.load(Ordering::Relaxed) >= MAX_WAITING_LOOKUPS {
            return Err(format!("the name was not looked up: {MAX_WAITING_LOOKUPS} earlier lookups are still without an answer"));
        }
        let left = self.clock.limit(self.clock.budget).map_err(|e| e.to_string())?;
        let (resolver, name, waiting) = (self.resolver.cloned(), host.to_string(), self.waiting.clone());
        let (tx, rx) = mpsc::channel();
        waiting.fetch_add(1, Ordering::Relaxed);
        let thread = std::thread::Builder::new().name("aegisq-resolve".into()).spawn(move || {
            /// Counts the lookup as answered, also when the resolver panics.
            struct Done(Arc<AtomicUsize>);
            impl Drop for Done {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::Relaxed);
                }
            }
            let _done = Done(waiting);
            let found = match resolver {
                Some(r) => r(&name, port),
                None => (absolute(name, &hosts_file()).as_str(), port).to_socket_addrs().map(Iterator::collect),
            };
            // Nobody waits for a late answer.
            let _ = tx.send(found);
        });
        if let Err(e) = thread {
            self.waiting.fetch_sub(1, Ordering::Relaxed);
            return Err(format!("could not start a name lookup: {e}"));
        }
        match rx.recv_timeout(left) {
            Ok(Ok(addrs)) => Ok(addrs),
            Ok(Err(e)) => Err(format!("could not resolve the name: {e}")),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(format!("could not resolve the name: {}", self.clock.why())),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err("could not resolve the name: the resolver failed".into()),
        }
    }
}

/// The names the operating system resolves without DNS, or nothing.
fn hosts_file() -> String {
    std::fs::read_to_string("/etc/hosts").unwrap_or_default()
}

/// `name` as the operating system's resolver should be asked for it. If a
/// name with a dot does not exist, the resolver goes on with the search list
/// of its configuration, and `gw.bank.example` could lead to the host
/// `gw.bank.example.corp.example`, which is not on the allow-list (U6-r1-3).
/// The final dot prevents that. Entries of the hosts file do not match with
/// it, and need no search list; a name without a dot is meant for one.
fn absolute(name: String, hosts: &str) -> String {
    let local = |line: &str| {
        let entry = line.split('#').next().unwrap_or_default();
        entry.split_whitespace().skip(1).any(|n| n.eq_ignore_ascii_case(&name))
    };
    if !name.contains('.') || hosts.lines().any(local) {
        return name;
    }
    name + "."
}

/// The one address to contact for an allow-list entry (a direct target or a
/// proxy): the pin, the host itself when it is an IP address, or the first
/// address its name resolves to. The name is resolved here, once, and never
/// again for this target. An answer that names no single host is refused
/// like such a pin, and no second address is tried.
fn route_entry(host: &str, port: u16, pin: Option<IpAddr>, lookup: &Lookup<'_>) -> Result<(SocketAddr, ResolvedBy), String> {
    if let Some(ip) = pin {
        return Ok((SocketAddr::new(ip, port), ResolvedBy::Pin));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok((SocketAddr::new(ip, port), ResolvedBy::Literal));
    }
    match lookup.resolve(host, port)?.first() {
        Some(a) => match allow::one_host(a.ip()) {
            Some(ip) => Ok((SocketAddr::new(ip, port), ResolvedBy::Dns)),
            None => Err(format!("the name resolved to {}, which does not name one host", a.ip())),
        },
        None => Err("the name resolved to no address".into()),
    }
}

/// How every connection for one target is made, decided once per target.
struct Route<'a> {
    /// The one address every TCP connection goes to: the target's, or its
    /// proxy's.
    connect: SocketAddr,
    /// The target's address, when known: the address connected to, or for a
    /// proxied target its pin or IP host. `None` when the proxy resolves the
    /// name.
    target: Option<IpAddr>,
    resolved_by: ResolvedBy,
    via: Option<Via<'a>>,
}

/// The SOCKS5 leg of a proxied target.
struct Via<'a> {
    proxy: &'a Proxy,
    dest: socks::Destination,
    /// Read from the environment for this target only; dropped with it.
    creds: Option<socks::Credentials>,
}

/// Why a target has no route.
enum NoRoute {
    /// A name (the target's or its proxy's) did not resolve.
    Unresolved(String),
    /// The proxy's credentials could not be read; nothing was contacted.
    Credentials(String),
}

/// The route for `t`: straight to its one address ([`route_entry`]), or to
/// its proxy's one address and from there, by SOCKS5 CONNECT, to its pin or
/// IP host (ATYP IPv4/IPv6), or else to its name, which only the proxy
/// resolves (docs/ALLOWLIST.md). The proxy is always the allow-list's own
/// entry for this target. Credentials are read from the environment here,
/// just before the target is contacted.
fn route<'a>(t: &'a Target, lookup: &Lookup<'_>) -> Result<Route<'a>, NoRoute> {
    let Some(proxy) = &t.proxy else {
        let (addr, how) = route_entry(&t.host, t.port, t.address, lookup).map_err(NoRoute::Unresolved)?;
        return Ok(Route { connect: addr, target: Some(addr.ip()), resolved_by: how, via: None });
    };
    let (dest, target, resolved_by) = match (t.address, t.host.parse::<IpAddr>()) {
        (Some(ip), _) => (socks::Destination::Ip(ip), Some(ip), ResolvedBy::Pin),
        (None, Ok(ip)) => (socks::Destination::Ip(ip), Some(ip), ResolvedBy::Literal),
        (None, Err(_)) => (socks::Destination::Domain(t.host.clone()), None, ResolvedBy::Proxy),
    };
    let creds = socks::Credentials::from_env(proxy).map_err(|e| NoRoute::Credentials(e.to_string()))?;
    let (connect, _) = route_entry(&proxy.host, proxy.port, proxy.address, lookup)
        .map_err(|e| NoRoute::Unresolved(format!("proxy '{}': {e}", proxy.name)))?;
    Ok(Route { connect, target, resolved_by, via: Some(Via { proxy, dest, creds }) })
}

impl Route<'_> {
    /// Open one connection for the target: a TCP connection to exactly
    /// [`Route::connect`] ([`connect_to`]), then, through a proxy, the SOCKS5
    /// exchange to the target.
    /// Each step gets the timeout, or what is left of the target's
    /// [`Clock`] if that is less, so the stream's timeouts never reach past
    /// the target's budget.
    fn open(&self, port: u16, timeout: Duration, clock: &Clock) -> std::io::Result<TcpStream> {
        let mut s = connect_to(self.connect, clock.limit(timeout)?)?;
        if let Some(v) = &self.via {
            let t = clock.limit(timeout)?;
            let mut b = Bounded { s: &mut s, clock, timeout };
            socks::connect(&mut b, &v.dest, port, v.creds.as_ref(), t).map_err(|e| std::io::Error::other(e.to_string()))?;
        }
        clock.reached.set(true);
        rearm(&s, clock.limit(timeout)?)?;
        Ok(s)
    }

    /// How warnings name where the target was reached.
    fn label(&self) -> String {
        match (&self.via, self.target) {
            (None, _) => self.connect.ip().to_string(),
            (Some(v), Some(ip)) => format!("{ip} via proxy '{}' at {}", v.proxy.name, self.connect.ip()),
            (Some(v), None) => format!("resolved by proxy '{}' at {}", v.proxy.name, self.connect.ip()),
        }
    }

    /// The note every finding from a proxied target carries.
    fn note(&self) -> Option<String> {
        let v = self.via.as_ref()?;
        let at = self.connect.ip();
        Some(match self.target {
            Some(ip) => format!("reached through SOCKS5 proxy '{}' at {at}, which was asked to connect to {ip}", v.proxy.name),
            None => format!(
                "reached through SOCKS5 proxy '{}' at {at}; the name was resolved by the proxy, so the target's address is not known",
                v.proxy.name
            ),
        })
    }
}

/// Set the read and write timeouts of `s` for the next exchange.
fn rearm(s: &TcpStream, timeout: Duration) -> std::io::Result<()> {
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))
}

/// Open a TCP connection to exactly `addr`. There is no fallback to any
/// other address.
fn connect_to(addr: SocketAddr, timeout: Duration) -> std::io::Result<TcpStream> {
    let s = TcpStream::connect_timeout(&addr, timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    s.set_nodelay(true)?;
    Ok(s)
}

/// Probe every target in order. Targets must already have been checked
/// against the allow-list.
pub fn probe(targets: &[Target], opts: &ProbeOptions) -> ProbeResult {
    probe_with(targets, opts, &mut |_| Ok(())).expect("the no-op audit callback never fails")
}

/// [`probe`], calling `on_contact` (the audit log) for each target: with an
/// [`Outcome::Attempt`] record after its address is chosen and before any
/// connection is opened, and again with the final record once it is
/// finished, before the next target is started. An error from `on_contact`
/// stops the run at once: an attempt that cannot be recorded is not made,
/// and no further target is contacted. Only final records are kept in
/// [`ProbeResult::contacts`].
pub fn probe_with(
    targets: &[Target],
    opts: &ProbeOptions,
    on_contact: &mut dyn FnMut(&Contact) -> std::io::Result<()>,
) -> std::io::Result<ProbeResult> {
    let timeout = opts.timeout.min(MAX_TIMEOUT);
    let mut r = ProbeResult { stats: ProbeStats { targets: targets.len(), ..Default::default() }, ..Default::default() };
    let waiting = Arc::default();
    for t in targets {
        let c = probe_one(t, opts, timeout, &waiting, &mut r, on_contact)?;
        on_contact(&c)?;
        r.contacts.push(c);
    }
    Ok(r)
}

/// Record that something about `t` could not be told, as a [`Gap`] and as a
/// warning. `detail` is already cleaned ([`Said`]).
fn gap(r: &mut ProbeResult, t: &Target, at: &str, kind: GapKind, detail: String) {
    r.warnings.push(format!("{t} ({at}): {detail}"));
    r.gaps.push(Gap { kind, target: t.to_string(), detail });
}

/// Record a failed contact: a warning naming the target and where it was
/// reached (`at`: the address, and the proxy if any), and the outcome with
/// the reason (`why`, already cleaned: [`Said`]).
fn fail(r: &mut ProbeResult, c: &mut Contact, t: &Target, at: &str, outcome: Outcome, why: String) {
    r.warnings.push(match outcome {
        Outcome::Unreachable => format!("{t} ({at}): could not connect: {why}"),
        _ => format!("{t} ({at}): {why}"),
    });
    c.outcome = outcome;
    c.detail = Some(why);
}

/// Whether every number in the name of an algorithm is one that such names
/// have (`SHA-256`, `RSA-4096`, `X25519`). A key size out of a server's text
/// can be any number.
fn usual_numbers(name: &str) -> bool {
    name.split(|c: char| !c.is_ascii_digit())
        .filter(|n| !n.is_empty())
        .all(|n| n.parse().is_ok_and(|n: u32| n < 1000 || (n <= 16384 && n.is_multiple_of(64)) || matches!(n, 1305 | 25519)))
}

/// Cleans text that a server, a proxy or a library may have had a part in,
/// for warnings, notes and the audit log: the proxy's credentials masked,
/// then the shared rules for untrusted text ([`aegisq_core::untrusted`]).
struct Said(Credential);

impl Said {
    fn clean(&self, s: &str) -> String {
        safe_message(&self.0.hide(s))
    }

    /// Mask the credentials in all the text of a finding. Its algorithm was
    /// identified before, from the text as sent, and keeps its status. Its
    /// name is AegisQ's own except for a key size: `rsa31415926` is
    /// `RSA-31415926` (U6-adv-7). A usual size stays, so that a rule about
    /// `RSA-1024` finds it whatever the password is.
    fn clean_finding(&self, f: &mut Finding) {
        if self.0.is_empty() {
            return;
        }
        for text in std::iter::once(&mut f.evidence).chain(&mut f.notes) {
            *text = self.0.hide(text);
        }
        let names: Vec<&mut String> = match &mut f.asset {
            AssetKind::Protocol(p) => p.offered.iter_mut().collect(),
            AssetKind::Certificate(c) => vec![&mut c.subject, &mut c.issuer],
            _ => vec![],
        };
        for text in names {
            *text = self.0.hide(text);
        }
        if let Some(a) = &mut f.algorithm {
            for text in std::iter::once(&mut a.name).chain(&mut a.parameter_set) {
                if !usual_numbers(text) {
                    *text = self.0.hide(text);
                }
            }
        }
    }
}

fn probe_one(
    t: &Target,
    opts: &ProbeOptions,
    timeout: Duration,
    waiting: &Arc<AtomicUsize>,
    r: &mut ProbeResult,
    on_contact: &mut dyn FnMut(&Contact) -> std::io::Result<()>,
) -> std::io::Result<Contact> {
    let mut c = Contact {
        target: t.to_string(),
        address: None,
        resolved_by: None,
        proxy: t.proxy.as_ref().map(|p| p.name.clone()),
        proxy_address: None,
        outcome: Outcome::Skipped,
        detail: None,
    };
    // Before the name is resolved, which takes from the budget, too.
    let clock = Clock::new(timeout);
    let path = match route(t, &Lookup { resolver: opts.resolver.as_ref(), waiting, clock: &clock }) {
        Ok(x) => x,
        Err(NoRoute::Unresolved(e)) => {
            let e = safe_message(&e);
            r.warnings.push(format!("{t}: {e}"));
            r.gaps.push(Gap { kind: GapKind::Target, target: t.to_string(), detail: e.clone() });
            c.outcome = Outcome::Unresolved;
            c.detail = Some(e);
            return Ok(c);
        }
        Err(NoRoute::Credentials(e)) => {
            let e = format!("{}; nothing was sent to the proxy or the target", safe_message(&e));
            r.warnings.push(format!("{t}: not probed: {e}"));
            r.gaps.push(Gap { kind: GapKind::Target, target: t.to_string(), detail: format!("not probed: {e}") });
            c.detail = Some(e);
            return Ok(c);
        }
    };
    let at = path.label();
    c.address = path.target;
    c.resolved_by = Some(path.resolved_by);
    c.proxy_address = path.via.as_ref().map(|_| path.connect.ip());
    on_contact(&Contact { outcome: Outcome::Attempt, ..c.clone() })?;
    let said = Said(Credential::of(path.via.as_ref().and_then(|v| v.creds.as_ref())));
    // The reason for a failure: once the budget is spent, that, whatever the
    // exchange it ended in made of it.
    let reason = |e: &str| if clock.over() { clock.why() } else { said.clean(e) };
    let mut found = Vec::new();
    let gaps_before = r.gaps.len();
    match t.protocol {
        Protocol::Tls | Protocol::SmtpStarttls | Protocol::LdapStarttls | Protocol::PostgresStarttls => {
            match probe_tls(t, &path, timeout, &clock) {
                Ok(mut obs) => {
                    r.stats.reachable += 1;
                    r.stats.tls_handshakes += obs.successes();
                    // Plain TLS targets only: two more connections by the same
                    // route, TLS 1.0 then TLS 1.1 (STARTTLS targets are not
                    // checked for legacy versions; their summary says so).
                    let old = match t.protocol {
                        Protocol::Tls => legacy::probe(&t.host, &mut || path.open(t.port, timeout, &clock)),
                        _ => legacy::LegacyObservation::default(),
                    };
                    tls::other_key(&t.host, &mut || open_tls(t, &path, timeout, &clock, &mut None), &mut obs, &old);
                    for (v, chain) in &old.certificates {
                        obs.read_in_the_clear(v.label(), chain.clone());
                    }
                    let (fs, mut open) = tls_report(t, &obs, opts.now);
                    found = fs;
                    if let Some(at) = found.iter().position(|f| f.detector == "probe.tls").filter(|_| t.protocol == Protocol::Tls) {
                        let f = found.remove(at);
                        found.insert(at, with_legacy(f, &old));
                    }
                    found.extend(legacy_findings(t, &obs, &old));
                    for (v, verdict) in &old.results {
                        if let Verdict::Unknown(why) = verdict {
                            open.push((GapKind::Check, format!("{} acceptance not determined: {why}", v.label())));
                        }
                    }
                    if obs.successes() > 0 {
                        c.outcome = Outcome::Ok;
                    } else {
                        let why = format!("no TLS 1.2 or 1.3 handshake succeeded ({})", obs.failure_reason());
                        fail(r, &mut c, t, &at, Outcome::Failed, if clock.over() { clock.why() } else { said.clean(&why) });
                        if !found.is_empty() && obs.presented.is_empty() && obs.unread.is_empty() {
                            let why = "no certificate of the server was read: no handshake got as far as its signature";
                            open.push((GapKind::Certificate, why.into()));
                        }
                    }
                    if let Some(Err(f)) = &obs.modern {
                        let why = said.clean(&format!("the handshake as a PQ-capable client failed: {}", f.why));
                        // `fail` has said it already.
                        if obs.successes() > 0 {
                            r.warnings.push(format!("{t} ({at}): {why}"));
                        }
                        if !f.is_answer() {
                            r.gaps.push(Gap { kind: GapKind::Check, target: t.to_string(), detail: why });
                        }
                    }
                    for (kind, why) in open {
                        gap(r, t, &at, kind, said.clean(&why));
                    }
                }
                Err(TlsFailure::Unreachable(_)) if clock.over() && clock.reached.get() => {
                    r.stats.reachable += 1;
                    fail(r, &mut c, t, &at, Outcome::Failed, clock.why());
                }
                Err(TlsFailure::Unreachable(e)) => fail(r, &mut c, t, &at, Outcome::Unreachable, reason(&e)),
                Err(TlsFailure::Starttls(e)) => {
                    r.stats.reachable += 1;
                    fail(r, &mut c, t, &at, Outcome::Failed, reason(&e));
                }
            }
        }
        Protocol::Ssh => match path.open(t.port, timeout, &clock) {
            Ok(s) => {
                r.stats.reachable += 1;
                match ssh::probe_stream(s) {
                    Ok(k) => {
                        r.stats.ssh_kexinits += 1;
                        c.outcome = Outcome::Ok;
                        let (fs, open) = ssh_report(t, &k);
                        found = fs;
                        for (kind, why) in open {
                            gap(r, t, &at, kind, said.clean(&why));
                        }
                    }
                    Err(e) => {
                        let e = ssh_reason(&e);
                        fail(r, &mut c, t, &at, Outcome::Failed, reason(&e));
                        found.extend(ssh_1_only(&e).map(|banner| ssh_1_finding(t, banner)));
                        if !found.is_empty() {
                            let detail = format!("the algorithms of the server were not read: {}", said.clean(&e));
                            r.gaps.push(Gap { kind: GapKind::Check, target: t.to_string(), detail });
                        }
                    }
                }
            }
            Err(e) => fail(r, &mut c, t, &at, Outcome::Unreachable, reason(&e.to_string())),
        },
    }
    if found.is_empty() {
        // Nothing was learned: one gap, whatever each question ended in.
        r.gaps.truncate(gaps_before);
        let detail = c.detail.clone().unwrap_or_else(|| "nothing was observed".into());
        r.gaps.push(Gap { kind: GapKind::Target, target: t.to_string(), detail });
    }
    let note = path.note();
    for mut f in found {
        said.clean_finding(&mut f);
        f.address = path.target.map(|ip| ip.to_string());
        f.notes.extend(note.clone());
        r.findings.push(f);
    }
    Ok(c)
}

/// Why the TLS handshakes of a target could not run.
enum TlsFailure {
    /// A TCP connection to the address failed.
    Unreachable(String),
    /// The server was reached but its STARTTLS exchange failed or was refused.
    Starttls(String),
}

/// One connection to a TLS target by `path`, upgraded first by the target's
/// STARTTLS exchange if it has one. The error of that exchange is left in
/// `starttls_error`.
fn open_tls(
    t: &Target,
    path: &Route<'_>,
    timeout: Duration,
    clock: &Clock,
    starttls_error: &mut Option<String>,
) -> std::io::Result<TcpStream> {
    let mut s = path.open(t.port, timeout, clock)?;
    if t.protocol == Protocol::Tls {
        return Ok(s);
    }
    let limit = clock.limit(timeout)?;
    starttls::upgrade(t.protocol, &mut Bounded { s: &mut s, clock, timeout }, limit).map_err(|e| {
        let why = e.to_string();
        *starttls_error = Some(why.clone());
        std::io::Error::other(why)
    })?;
    // The handshake that follows gets what is left, too.
    rearm(&s, clock.limit(timeout)?)?;
    Ok(s)
}

/// The TLS handshakes of [`tls::probe`], each over a fresh connection.
fn probe_tls(t: &Target, path: &Route<'_>, timeout: Duration, clock: &Clock) -> Result<tls::TlsObservation, TlsFailure> {
    let mut starttls_error = None;
    let result = tls::probe(&t.host, &mut || open_tls(t, path, timeout, clock, &mut starttls_error));
    result.map_err(|e| match starttls_error {
        Some(why) => TlsFailure::Starttls(why),
        None => TlsFailure::Unreachable(e.0.to_string()),
    })
}

impl tls::TlsObservation {
    /// Number of handshakes that completed. The TLS 1.2 check completes none.
    pub fn successes(&self) -> usize {
        self.groups.iter().filter(|(_, v)| v.is_accepted()).count() + usize::from(matches!(self.modern, Some(Ok(_))))
    }

    /// The versions older than TLS 1.2 that the server chose although only
    /// newer ones were offered, with what was offered.
    fn older(&self) -> impl Iterator<Item = (&'static str, &Older)> {
        let groups = self.groups.iter().map(|(_, v)| ("TLS 1.3", v)).chain(self.tls12.iter().map(|v| ("TLS 1.2", v)));
        let groups = groups.filter_map(|(offered, v)| match v {
            Verdict::Older(o) => Some((offered, o)),
            _ => None,
        });
        let modern = self.modern.iter().filter_map(|m| m.as_ref().err()?.older.as_ref()).map(|o| ("TLS 1.3 and 1.2", o));
        groups.chain(modern).filter(|(_, o)| o.weak_name().is_some())
    }

    /// The cipher suite of a ServerHello for TLS 1.2: the answer to that
    /// check, or to a ClientHello that offered TLS 1.3 only.
    fn tls12_cipher(&self) -> Option<&str> {
        if let Some(Verdict::Accepted { cipher }) = &self.tls12 {
            return Some(cipher);
        }
        self.groups.iter().find_map(|(_, v)| match v {
            Verdict::Older(o) if o.weak_name().is_none() => Some(o.cipher.as_str()),
            _ => None,
        })
    }

    /// Whether the server refused `group`, rather than not answering.
    fn refused(&self, group: &str) -> bool {
        self.groups.iter().any(|(g, v)| g == group && matches!(v, Verdict::NotAccepted(_) | Verdict::Older(_)))
    }

    /// What this observation could not tell, by reason: the names of the
    /// groups and TLS 1.2, joined, and why.
    pub fn undetermined(&self) -> Vec<(String, String)> {
        let checks = self.groups.iter().map(|(g, v)| (g.as_str(), v)).chain(self.tls12.iter().map(|v| ("TLS 1.2", v)));
        let mut out: Vec<(String, String)> = Vec::new();
        for (name, verdict) in checks {
            let Verdict::Unknown(why) = verdict else { continue };
            match out.iter_mut().find(|(_, w)| w == why) {
                Some((names, _)) => *names = format!("{names}, {name}"),
                None => out.push((name.to_string(), why.clone())),
            }
        }
        out
    }

    fn failure_reason(&self) -> &str {
        match &self.modern {
            Some(Err(f)) => &f.why,
            _ => "no reason recorded",
        }
    }
}

fn is_pq(name: &str) -> bool {
    alg::identify_all(name).iter().any(|a| a.status.is_pq_safe())
}

/// Turn one TLS observation into findings. Pure, so it can be tested
/// without a network.
pub fn tls_findings(t: &Target, obs: &tls::TlsObservation, now: OffsetDateTime) -> Vec<Finding> {
    tls_report(t, obs, now).0
}

/// The findings of one TLS observation, and what it could not tell.
fn tls_report(t: &Target, obs: &tls::TlsObservation, now: OffsetDateTime) -> (Vec<Finding>, Vec<(GapKind, String)>) {
    let mut out = Vec::new();
    let mut open: Vec<_> =
        obs.undetermined().iter().map(|(what, why)| (GapKind::Check, format!("acceptance of {what} not determined: {why}"))).collect();
    open.extend(obs.unread.iter().map(|why| (GapKind::Certificate, why.clone())));
    let tls12 = obs.tls12_cipher();
    // Without a completed handshake, a TLS 1.2 ServerHello or a certificate
    // still shows something.
    if obs.successes() == 0 && tls12.is_none() && obs.presented.is_empty() {
        return (out, open);
    }
    let modern = match &obs.modern {
        Some(Ok(hs)) => Some(hs),
        _ => None,
    };
    let negotiated = modern.and_then(|hs| hs.group.clone());
    let negotiated_pq = negotiated.as_deref().map(is_pq).unwrap_or(false);

    // Groups the server accepted: from the single-group TLS 1.3 handshakes,
    // plus whatever the PQ-capable client negotiated (which may be over
    // TLS 1.2, where the single-group handshakes cannot succeed).
    let mut accepted: Vec<(String, String)> = obs
        .groups
        .iter()
        .filter(|(_, v)| v.is_accepted())
        .map(|(g, _)| (g.clone(), format!("server completed a TLS 1.3 handshake offering only {g}")))
        .collect();
    if let (Some(g), Some(hs)) = (&negotiated, modern) {
        if !accepted.iter().any(|(a, _)| a == g) {
            let version = hs.version.as_deref().unwrap_or("unknown version");
            accepted.push((g.clone(), format!("PQ-capable client negotiated {g} over {version}")));
        }
    }
    let hybrid_accepted: Vec<&str> = accepted.iter().map(|(g, _)| g.as_str()).filter(|g| is_pq(g)).collect();

    // Per-group algorithm findings.
    for (g, why) in &accepted {
        for a in alg::identify_all(g) {
            if !matches!(a.primitive, Primitive::KeyAgree | Primitive::Kem) {
                continue;
            }
            let safe = a.status.is_pq_safe();
            let mut f =
                Finding::new(AssetKind::Algorithm, Some(a), Usage::KeyEstablishment, location(t), "probe.tls.group").with_evidence(why);
            f.fallback = !safe && !hybrid_accepted.is_empty();
            out.push(f);
        }
    }

    // The live key-exchange summary. `pq_offered` means what a mainstream
    // PQ-capable client actually gets, not what some client could get.
    let mut notes = Vec::new();
    let pq_offered = negotiated_pq;
    let client_offer = tls::modern_client_group_names();
    let offer_text = client_offer.join(", ");
    match &obs.modern {
        Some(Ok(_)) if !negotiated_pq => {
            let mutual: Vec<&str> = hybrid_accepted.iter().copied().filter(|g| client_offer.iter().any(|c| c == g)).collect();
            let other: Vec<&str> = hybrid_accepted.iter().copied().filter(|g| !client_offer.iter().any(|c| c == g)).collect();
            if !mutual.is_empty() {
                notes.push(format!(
                    "silent downgrade: the server accepts {} but negotiated {} with a client that offered {offer_text}; \
                     check the server's group preference order and any TLS-terminating middlebox",
                    mutual.join(", "),
                    negotiated.as_deref().unwrap_or("no group"),
                ));
            } else if !other.is_empty() && obs.refused(&client_offer[0]) {
                notes.push(format!(
                    "the server accepts {} but not {}, which current browsers and OpenSSL 3.5 offer by default; \
                     those clients negotiate a classical group. Enable X25519MLKEM768 on the server",
                    other.join(", "),
                    client_offer[0],
                ));
            }
        }
        // A large ClientHello is a cause only if a small one got through.
        Some(Err(f)) => notes.push(if accepted.iter().any(|(g, _)| !is_pq(g)) {
            format!(
                "a handshake offering {offer_text} together failed ({}) although other handshakes succeeded; \
                 a large ClientHello carrying an ML-KEM key share is a known trigger for middlebox and server bugs, \
                 and clients that hit it may retry without post-quantum key exchange or fail outright",
                safe_message(&f.why),
            )
        } else if obs.successes() == 0 {
            format!("no handshake was completed; the one offering {offer_text} together failed: {}", safe_message(&f.why))
        } else {
            format!("a handshake offering {offer_text} together failed: {}", safe_message(&f.why))
        }),
        _ => {}
    }
    if let Some(cipher) = tls12 {
        notes.push(format!(
            "TLS 1.2 is accepted (ServerHello choosing {cipher}); TLS 1.2 has no standardised post-quantum key exchange, \
             so clients that cannot do TLS 1.3 get a quantum-vulnerable exchange",
        ));
    }
    let mut older: Vec<String> = Vec::new();
    for (offered, o) in obs.older() {
        let n = format!("offered {offered}, the server chose {} (see the probe.tls.version finding)", o.label());
        if !older.contains(&n) {
            older.push(n);
        }
    }
    for (what, why) in obs.undetermined() {
        notes.push(format!("acceptance of {what} not determined: {}", safe_message(&why)));
    }
    // Unknown is not "no": a classical exchange that could not be ruled out
    // counts as offered, so the finding never reads as fully migrated.
    let mut classical_offered = tls12.is_some() || !older.is_empty() || accepted.iter().any(|(g, _)| !is_pq(g));
    notes.append(&mut older);
    if obs.presented.len() > 1 {
        notes.push(format!(
            "the server presented {} different certificate chains to this probe, all reported: it has one for each kind of key, more \
             than one server answers at this address, or a certificate is being replaced, so another client can meet any of them",
            obs.presented.len()
        ));
    }
    if !classical_offered {
        let open: Vec<&str> = obs
            .groups
            .iter()
            .filter(|(g, v)| matches!(v, Verdict::Unknown(_)) && !is_pq(g))
            .map(|(g, _)| g.as_str())
            .chain(matches!(obs.tls12, Some(Verdict::Unknown(_))).then_some("TLS 1.2"))
            .collect();
        if !open.is_empty() {
            classical_offered = true;
            notes.push(counted_as_classical(&format!("acceptance of {} was not determined", open.join(", "))));
        } else if t.protocol != Protocol::Tls {
            classical_offered = true;
            notes.push(counted_as_classical("TLS 1.0 and 1.1 are not tested after STARTTLS"));
        }
    }
    let evidence = match &obs.modern {
        Some(Ok(hs)) => format!(
            "PQ-capable client negotiated {} over {}",
            hs.group.as_deref().unwrap_or("no group"),
            hs.version.as_deref().unwrap_or("unknown version")
        ),
        Some(Err(_)) => "handshake as a PQ-capable client failed".to_string(),
        None => "live probe".to_string(),
    };
    let mut f = Finding::new(
        AssetKind::Protocol(ProtocolInfo {
            protocol: "tls".into(),
            directive: "live key exchange".into(),
            offered: accepted.iter().map(|(g, _)| g.clone()).collect(),
            pq_offered,
            classical_offered,
            weak_versions: vec![],
        }),
        None,
        Usage::KeyEstablishment,
        location(t),
        "probe.tls",
    )
    .with_evidence(&evidence)
    .with_note("observed live; groups outside the probed set were not tested")
    .with_note("the probe does not validate the server's certificate, so this does not show who answered");
    if let Some(how) = starttls::description(t.protocol) {
        f = f.with_note(format!("TLS reached through {how} on every connection; TLS 1.0/1.1 acceptance was not tested"));
    }
    for n in &notes {
        f = f.with_note(n);
    }
    out.push(f);

    if let Some(hs) = modern {
        if let Some(suite) = &hs.suite {
            for a in alg::identify_all(suite) {
                if matches!(a.primitive, Primitive::KeyAgree | Primitive::Kem) {
                    continue; // already reported from the group
                }
                out.push(
                    Finding::new(AssetKind::Algorithm, Some(a.clone()), suite_usage(&a), location(t), "probe.tls.suite")
                        .with_evidence(&format!("negotiated cipher suite {suite}")),
                );
            }
        }
    }
    certificate_findings(t, obs, now, &mut out, &mut open);
    // A suite of a number the probe does not know has no name to read.
    if let Some(cipher) = tls12.filter(|c| c.starts_with("TLS_")) {
        let static_rsa = cipher.starts_with("TLS_RSA_");
        for a in alg::identify_all(cipher) {
            let exchange = matches!(a.primitive, Primitive::KeyAgree | Primitive::Kem) || (static_rsa && a.family == alg::Family::Rsa);
            let usage = if exchange { Usage::KeyEstablishment } else { suite_usage(&a) };
            // The groups say which curve, the certificate which key; the
            // suite says it only when nothing else did.
            let known = |f: &Finding| {
                f.algorithm.as_ref().is_some_and(|b| match usage {
                    Usage::KeyEstablishment => f.usage == usage && b.family == a.family,
                    Usage::Authentication => f.usage != Usage::KeyEstablishment && b.family == a.family,
                    _ => b.name == a.name,
                })
            };
            if out.iter().any(known) {
                continue;
            }
            let mut f = Finding::new(AssetKind::Algorithm, Some(a), usage, location(t), "probe.tls.suite")
                .with_evidence(&format!("TLS 1.2 ServerHello choosing {cipher}"));
            f.fallback = exchange && !hybrid_accepted.is_empty();
            out.push(f);
        }
    }
    (out, open)
}

/// The findings of every certificate in the chains presented. A certificate
/// that several chains share is reported once for each place it has in them
/// (leaf or not).
fn certificate_findings(
    t: &Target,
    obs: &tls::TlsObservation,
    now: OffsetDateTime,
    out: &mut Vec<Finding>,
    open: &mut Vec<(GapKind, String)>,
) {
    let mut seen = HashSet::new();
    let chains = obs.presented.len();
    for (n, p) in obs.presented.iter().enumerate() {
        let of_chain = if chains > 1 { format!(" in chain {} of {chains}", n + 1) } else { String::new() };
        if let Some(more) = p.chain.len().checked_sub(MAX_CHAIN_CERTIFICATES).filter(|n| *n > 0) {
            let why = format!(
                "{more} of the {} certificates presented by the server{of_chain} were not read: more than {MAX_CHAIN_CERTIFICATES}",
                p.chain.len()
            );
            let name = unknown_algorithm("Certificates not read");
            out.push(
                Finding::new(AssetKind::Algorithm, Some(name), Usage::Authentication, location(t), "probe.tls.certificate")
                    .with_evidence(&why),
            );
            open.push((GapKind::Certificate, why));
        }
        for (i, der) in p.chain.iter().take(MAX_CHAIN_CERTIFICATES).enumerate() {
            if !seen.insert((der, i == 0)) {
                continue;
            }
            let mut read = aegisq_discovery::material::scan_der(&t.to_string(), der, now);
            let which = format!("certificate {i} of {} presented by the server{of_chain}", p.chain.len());
            // One that does not decode gives no finding at all, and one with a
            // key of an unknown kind says little (U6b-3).
            match read.iter().find_map(|f| if let AssetKind::Certificate(c) = &f.asset { Some(c) } else { None }) {
                None => {
                    open.push((GapKind::Certificate, format!("{which} could not be read: its key and signature are not known")));
                    read = vec![unread_certificate(t)];
                }
                Some(c) if !key_is_known(c) => {
                    open.push((GapKind::Certificate, format!("{which} could not be read in full: its key or signature is not known")));
                }
                Some(_) => {}
            }
            for mut f in read {
                f.location = location(t);
                f.detector = "probe.tls.certificate".into();
                f.evidence.clone_from(&which);
                f = f
                    .with_note(if i == 0 { "leaf certificate" } else { "chain certificate" })
                    .with_note("recorded as presented; the probe does not validate trust");
                if let Some(why) = &p.unverified {
                    f = f.with_note(format!(
                        "no handshake with it was completed, so nothing shows that the server holds its private key: {}",
                        safe_message(why)
                    ));
                }
                out.push(f);
            }
        }
    }
}

/// An algorithm that could not be told, under a `name` that says why.
fn unknown_algorithm(name: &str) -> Algorithm {
    Algorithm { name: name.into(), ..alg::unrecognised_name() }
}

/// The finding for a certificate that does not decode.
fn unread_certificate(t: &Target) -> Finding {
    Finding::new(
        AssetKind::Algorithm,
        Some(unknown_algorithm("Unreadable certificate")),
        Usage::Authentication,
        location(t),
        "probe.tls.certificate",
    )
    .with_note("the certificate does not decode as X.509, so nothing is known about its key and its signature")
}

/// Whether the key and the signature of `c` were both recognised, with the
/// size or curve of the key where its kind has one.
fn key_is_known(c: &CertificateInfo) -> bool {
    let sized = |a: &Algorithm| match a.family {
        alg::Family::Rsa => c.public_key_bits.is_some(),
        alg::Family::Ecdsa | alg::Family::Ecdh => a.curve.is_some(),
        _ => true,
    };
    c.signature_algorithm.is_some() && c.public_key_algorithm.as_ref().is_some_and(sized)
}

/// What an algorithm of a cipher suite is for, key exchange apart.
fn suite_usage(a: &Algorithm) -> Usage {
    match a.primitive {
        Primitive::Signature | Primitive::Pke => Usage::Authentication,
        Primitive::Hash | Primitive::Mac | Primitive::Xof => Usage::Integrity,
        _ => Usage::DataEncryption,
    }
}

fn counted_as_classical(why: &str) -> String {
    format!("a classical key exchange is counted as offered, because {why}")
}

/// The live key-exchange summary `f` with the TLS 1.0/1.1 result: a note, and
/// a classical key exchange unless both versions were refused.
fn with_legacy(mut f: Finding, old: &legacy::LegacyObservation) -> Finding {
    f = f.with_note(legacy_note(old));
    let mut open = None;
    if let AssetKind::Protocol(p) = &mut f.asset {
        if !p.classical_offered {
            p.classical_offered = old.results.iter().any(|(_, v)| !matches!(v, Verdict::NotAccepted(_)));
            if p.classical_offered && old.accepted().next().is_none() && old.older().next().is_none() {
                open = Some(counted_as_classical("acceptance of TLS 1.0 or 1.1 was not determined"));
            }
        }
    }
    match open {
        Some(n) => f.with_note(&n),
        None => f,
    }
}

/// The TLS 1.0/1.1 result, as a note on the live key-exchange summary.
fn legacy_note(obs: &legacy::LegacyObservation) -> String {
    if !obs.results.is_empty() && obs.results.iter().all(|(_, v)| matches!(v, Verdict::NotAccepted(_))) {
        let names: Vec<&str> = obs.results.iter().map(|(v, _)| v.label()).collect();
        return format!("{} are not accepted", names.join(" and "));
    }
    obs.results
        .iter()
        .map(|(v, verdict)| match verdict {
            Verdict::Accepted { .. } => format!("{} is accepted (see the probe.tls.version finding)", v.label()),
            Verdict::NotAccepted(_) => format!("{} is not accepted", v.label()),
            Verdict::Older(o) => {
                format!("offered {}, the server chose {} (see the probe.tls.version finding)", v.label(), o.label())
            }
            Verdict::Unknown(why) => format!("{} acceptance not determined ({})", v.label(), safe_message(why)),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// One protocol finding that names the versions older than TLS 1.2 the server
/// has shown it uses, which the risk engine rates classically broken, or
/// none: from the TLS 1.0/1.1 check `old`, and from any other ClientHello
/// that the server answered with such a version (U6b-2). Pure, so it can be
/// tested without a network.
pub fn legacy_findings(t: &Target, obs: &tls::TlsObservation, old: &legacy::LegacyObservation) -> Vec<Finding> {
    // By version, with the plainest evidence for each: it was offered and
    // accepted, or it was chosen although something newer was offered.
    let mut seen: BTreeMap<&str, String> = BTreeMap::new();
    for (v, cipher) in old.accepted() {
        seen.insert(v.weak_name(), format!("{} ServerHello choosing {cipher}", v.label()));
    }
    let accepted = !seen.is_empty();
    let mut unasked = Vec::new();
    for (offered, o) in old.older().map(|(v, o)| (v.label(), o)).chain(obs.older()) {
        let Some(name) = o.weak_name() else { continue };
        seen.entry(name).or_insert_with(|| {
            unasked.push(o.label());
            format!("{} ServerHello choosing {}, when offered {offered}", o.label(), o.cipher)
        });
    }
    if seen.is_empty() {
        return vec![];
    }
    let weak: Vec<String> = seen.keys().map(|n| n.to_string()).collect();
    let evidence = seen.into_values().collect::<Vec<_>>().join("; ");
    let mut f = Finding::new(
        AssetKind::Protocol(ProtocolInfo {
            protocol: "tls".into(),
            directive: "live legacy version check".into(),
            offered: weak.clone(),
            pq_offered: false,
            classical_offered: true,
            weak_versions: weak,
        }),
        None,
        Usage::KeyEstablishment,
        location(t),
        "probe.tls.version",
    )
    .with_evidence(&evidence);
    if accepted {
        f = f.with_note(
            "observed live: the server answered a fixed TLS 1.0/1.1 ClientHello with a ServerHello for that version; \
             the probe read only its version, its cipher suite and the certificates after it, and closed the connection without \
             completing the handshake",
        );
    }
    if !unasked.is_empty() {
        f = f.with_note(format!(
            "observed live: the server chose {} although the probe did not offer it; no handshake was completed",
            unasked.join(" and ")
        ));
    }
    vec![f.with_note("SSL 3.0 (RFC 7568) and TLS 1.0 and 1.1 (RFC 8996) are deprecated and have no post-quantum key exchange")]
}

/// Why an SSH server's lists were not read, for text.
fn ssh_reason(e: &ssh::SshError) -> String {
    match e {
        ssh::SshError::Io(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
            "the server did not finish within the probe timeout".into()
        }
        ssh::SshError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
            "the server closed the connection before the end of its KEXINIT".into()
        }
        e => e.to_string(),
    }
}

/// The start of a version banner that names SSH 1 beside SSH 2 (RFC 4253
/// section 5.1).
const SSH_1_TOO: &str = "SSH-1.99-";

/// The banner of a server that only speaks SSH 1, out of the reason why
/// [`ssh`] refused it.
fn ssh_1_only(why: &str) -> Option<&str> {
    let (_, banner) = why.split_once("unsupported protocol version '")?;
    let banner = banner.strip_suffix('\'').unwrap_or(banner);
    banner.starts_with("SSH-1.").then_some(banner)
}

/// The finding for a server whose version `banner` says that it takes SSH 1
/// (U6b-4).
fn ssh_1_finding(t: &Target, banner: &str) -> Finding {
    let says = if banner.starts_with(SSH_1_TOO) {
        "a server that names version 1.99 takes clients of SSH 1 as well as of SSH 2 (RFC 4253 section 5.1)"
    } else {
        "the server speaks SSH 1 only"
    };
    Finding::new(
        AssetKind::Protocol(ProtocolInfo {
            protocol: "ssh".into(),
            directive: "live version banner".into(),
            offered: vec!["SSHv1".into()],
            pq_offered: false,
            classical_offered: true,
            weak_versions: vec!["SSHv1".into()],
        }),
        None,
        Usage::KeyEstablishment,
        location(t),
        "probe.ssh.version",
    )
    .with_evidence(&format!("version banner {}", safe_message(banner)))
    .with_note(says)
    .with_note("SSH 1 has no post-quantum key exchange, and its integrity check is broken; the probe sent only its own version banner")
}

/// Turn one SSH KEXINIT into findings.
pub fn ssh_findings(t: &Target, k: &ssh::KexInit) -> Vec<Finding> {
    ssh_report(t, k).0
}

/// The findings of one SSH KEXINIT and its banner, and what was not read.
fn ssh_report(t: &Target, k: &ssh::KexInit) -> (Vec<Finding>, Vec<(GapKind, String)>) {
    // Both directions: what the server offers either way is offered (AQ-10).
    // Server to client first, then names offered only client to server.
    let mut lists = [
        ("KexAlgorithms", k.kex.clone()),
        ("HostKeyAlgorithms", k.host_keys.clone()),
        ("Ciphers", [&k.ciphers_s2c[..], &k.ciphers_c2s].concat()),
        ("MACs", [&k.macs_s2c[..], &k.macs_c2s].concat()),
    ];
    let mut open = Vec::new();
    for (list, names) in &mut lists {
        let mut seen = HashSet::new();
        names.retain(|n| !ssh::is_pseudo_algorithm(n) && seen.insert(n.clone()));
        if let Some(more) = names.len().checked_sub(MAX_SSH_NAMES).filter(|n| *n > 0) {
            names.truncate(MAX_SSH_NAMES);
            open.push((GapKind::Names, format!("{more} of the names in the server's {list} were not read: more than {MAX_SSH_NAMES}")));
        }
    }
    // Not an algorithm for `scan_ssh_offer`, which reads configuration names.
    let no_mac = lists[3].1.iter().any(|n| n == "none");
    lists[3].1.retain(|n| n != "none");
    let from = format!("observed live from the server's KEXINIT ({})", safe_message(&k.banner));
    let mut out: Vec<Finding> = aegisq_discovery::protocols::scan_ssh_offer(&t.to_string(), &lists)
        .into_iter()
        .map(|mut f| {
            f.location = location(t);
            f.detector = format!("probe.{}", f.detector.trim_start_matches("config."));
            f.confidence = Confidence::High;
            if let AssetKind::Protocol(p) = &mut f.asset {
                p.directive = "live KEXINIT".into();
            }
            f.with_note(from.as_str())
        })
        .collect();
    let extra = |a: Algorithm, usage, evidence: &str| {
        Finding::new(AssetKind::Algorithm, Some(a), usage, location(t), "probe.ssh").with_evidence(evidence).with_note(from.as_str())
    };
    if no_mac {
        let a = Algorithm {
            primitive: Primitive::Mac,
            status: QuantumStatus::ClassicallyBroken,
            ..unknown_algorithm("No integrity protection")
        };
        out.push(extra(a, Usage::Integrity, "MACs none"));
    }
    for (_, why) in &open {
        out.push(extra(unknown_algorithm("Algorithm names not read"), Usage::Unknown, why));
    }
    if k.banner.starts_with(SSH_1_TOO) {
        out.push(ssh_1_finding(t, &k.banner));
    }
    (out, open)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tls::{Handshake, TlsObservation};

    fn target(p: Protocol) -> Target {
        Target::new(p, "gw.example.test", 443)
    }

    fn protocol(fs: &[Finding]) -> &ProtocolInfo {
        fs.iter()
            .find_map(|f| match &f.asset {
                AssetKind::Protocol(p) => Some(p),
                _ => None,
            })
            .expect("a protocol finding")
    }

    fn verdict(ok: bool) -> Verdict {
        if ok {
            Verdict::Accepted { cipher: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into() }
        } else {
            Verdict::NotAccepted("received fatal alert: HandshakeFailure".into())
        }
    }

    fn obs(groups: &[(&str, bool)], negotiated: &str, tls12: bool) -> TlsObservation {
        TlsObservation {
            groups: groups.iter().map(|(g, ok)| (g.to_string(), verdict(*ok))).collect(),
            modern: Some(Ok(Handshake {
                group: Some(negotiated.into()),
                version: Some("TLS 1.3".into()),
                suite: Some("TLS_AES_256_GCM_SHA384".into()),
                chain: vec![],
            })),
            tls12: Some(verdict(tls12)),
            presented: vec![],
            ..Default::default()
        }
    }

    #[test]
    fn hybrid_server_is_pq() {
        let o = obs(&[("X25519MLKEM768", true), ("X25519", true)], "X25519MLKEM768", false);
        let fs = tls_findings(&target(Protocol::Tls), &o, OffsetDateTime::now_utc());
        let p = protocol(&fs);
        assert!(p.pq_offered && p.classical_offered);
        assert!(fs.iter().any(|f| f.detector == "probe.tls.group" && f.fallback), "X25519 is a fallback");
        assert!(fs.iter().all(|f| f.location.path == "tls://gw.example.test:443" && f.location.line.is_none()));
        assert!(fs.iter().any(|f| f.detector == "probe.tls.suite"));
    }

    #[test]
    fn silent_downgrade_is_flagged() {
        let o = obs(&[("X25519MLKEM768", true), ("X25519", true)], "X25519", true);
        let fs = tls_findings(&target(Protocol::Tls), &o, OffsetDateTime::now_utc());
        let p = protocol(&fs);
        assert!(!p.pq_offered && p.classical_offered);
        let f = fs.iter().find(|f| f.detector == "probe.tls").unwrap();
        assert!(f.notes.iter().any(|n| n.starts_with("silent downgrade")), "{:?}", f.notes);
        assert!(f.notes.iter().any(|n| n.contains("TLS 1.2 is accepted")));
    }

    #[test]
    fn failed_combined_handshake_is_not_called_a_downgrade() {
        // Regression: single-group handshakes succeeded but the PQ-capable
        // client's failed, and the report said "silent downgrade ...
        // negotiated no group".
        let o = TlsObservation {
            groups: vec![("X25519MLKEM768".into(), verdict(true)), ("X25519".into(), verdict(true))],
            modern: Some(Err("connection reset by peer".into())),
            tls12: Some(verdict(false)),
            presented: vec![],
            ..Default::default()
        };
        let fs = tls_findings(&target(Protocol::Tls), &o, OffsetDateTime::now_utc());
        let p = protocol(&fs);
        assert!(!p.pq_offered);
        let s = fs.iter().find(|f| f.detector == "probe.tls").unwrap();
        assert_eq!(s.evidence, "handshake as a PQ-capable client failed");
        assert!(!s.notes.iter().any(|n| n.starts_with("silent downgrade")), "{:?}", s.notes);
        assert!(s.notes.iter().any(|n| n.contains("together failed (connection reset by peer)")), "{:?}", s.notes);
    }

    #[test]
    fn unreachable_handshakes_produce_nothing() {
        let o = TlsObservation {
            groups: vec![("X25519".into(), verdict(false))],
            modern: Some(Err("alert".into())),
            tls12: Some(verdict(false)),
            presented: vec![],
            ..Default::default()
        };
        assert!(tls_findings(&target(Protocol::Tls), &o, OffsetDateTime::now_utc()).is_empty());
    }

    /// AQ-10: a weak cipher or MAC offered only from client to server is
    /// still offered, and must be reported. The probe used to read the
    /// server-to-client lists only, so this server got a clean report.
    #[test]
    fn aq_10_a_weak_algorithm_offered_one_way_is_reported() {
        let k = ssh::KexInit {
            banner: "SSH-2.0-OpenSSH_9.9".into(),
            kex: vec!["curve25519-sha256".into()],
            host_keys: vec!["ssh-ed25519".into()],
            ciphers_c2s: vec!["aes256-gcm@openssh.com".into(), "3des-cbc".into()],
            ciphers_s2c: vec!["aes256-gcm@openssh.com".into()],
            macs_c2s: vec!["hmac-sha2-256".into(), "hmac-md5".into()],
            macs_s2c: vec!["hmac-sha2-256".into()],
        };
        let mut t = target(Protocol::Ssh);
        t.port = 22;
        let fs = ssh_findings(&t, &k);
        let shown = format!("{fs:?}");
        assert!(shown.contains("3des-cbc"), "{shown}");
        assert!(shown.contains("hmac-md5"), "{shown}");
    }

    /// U6-F5: the lists were written out as `sshd_config` text, where a
    /// leading `-` means "remove these from the defaults", so a server that
    /// put such a name first got a report without its weak algorithms.
    #[test]
    fn a_name_from_the_peer_is_not_read_as_configuration() {
        for first in ["-x", "+x", "^x", "#x", "x y", "\"", "x\nMatch all"] {
            let list = |weak: &str| vec![first.to_string(), weak.to_string()];
            let k = ssh::KexInit {
                banner: "SSH-2.0-x".into(),
                kex: list("diffie-hellman-group1-sha1"),
                host_keys: list("ssh-dss"),
                ciphers_c2s: list("3des-cbc"),
                ciphers_s2c: list("3des-cbc"),
                macs_c2s: list("hmac-md5"),
                macs_s2c: list("hmac-md5"),
            };
            let fs = ssh_findings(&target(Protocol::Ssh), &k);
            assert!(protocol(&fs).classical_offered, "{first:?}");
            for name in ["FFDH-1024", "DSA", "3DES", "HMAC-MD5"] {
                assert!(fs.iter().any(|f| f.algorithm.as_ref().is_some_and(|a| a.name == name)), "{first:?} hides {name}");
            }
        }
    }

    #[test]
    fn ssh_kexinit_maps_to_findings() {
        let k = ssh::KexInit {
            banner: "SSH-2.0-OpenSSH_9.9".into(),
            kex: vec!["mlkem768x25519-sha256".into(), "curve25519-sha256".into(), "kex-strict-s-v00@openssh.com".into()],
            host_keys: vec!["ssh-ed25519".into()],
            ciphers_c2s: vec!["aes256-gcm@openssh.com".into()],
            ciphers_s2c: vec!["aes256-gcm@openssh.com".into()],
            macs_c2s: vec!["hmac-sha2-256".into()],
            macs_s2c: vec!["hmac-sha2-256".into()],
        };
        let mut t = target(Protocol::Ssh);
        t.port = 22;
        let fs = ssh_findings(&t, &k);
        let p = protocol(&fs);
        assert!(p.pq_offered && p.classical_offered);
        assert_eq!(p.directive, "live KEXINIT");
        assert!(!p.offered.iter().any(|o| o.starts_with("kex-strict")));
        assert!(fs.iter().all(|f| f.location.path == "ssh://gw.example.test:22" && f.detector.starts_with("probe.ssh")));
        assert!(fs.iter().all(|f| f.notes.iter().any(|n| n.contains("OpenSSH_9.9"))));
    }

    #[test]
    fn accepted_legacy_versions_are_one_classically_broken_protocol_finding() {
        use legacy::{LegacyObservation, Verdict, Version};
        let cipher = |c: &str| Verdict::Accepted { cipher: c.into() };
        let obs = LegacyObservation {
            results: vec![
                (Version::Tls10, cipher("TLS_RSA_WITH_AES_128_CBC_SHA")),
                (Version::Tls11, cipher("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA")),
            ],
            ..Default::default()
        };
        let fs = legacy_findings(&target(Protocol::Tls), &TlsObservation::default(), &obs);
        assert_eq!(fs.len(), 1);
        let p = protocol(&fs);
        assert_eq!(p.weak_versions, ["TLSv1.0", "TLSv1.1"]);
        assert!(!p.pq_offered && p.classical_offered);
        assert_eq!(fs[0].detector, "probe.tls.version");
        assert_eq!(fs[0].location.path, "tls://gw.example.test:443");
        assert_eq!(
            fs[0].evidence,
            "TLS 1.0 ServerHello choosing TLS_RSA_WITH_AES_128_CBC_SHA; TLS 1.1 ServerHello choosing TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"
        );
        assert_eq!(
            legacy_note(&obs),
            "TLS 1.0 is accepted (see the probe.tls.version finding); TLS 1.1 is accepted (see the probe.tls.version finding)"
        );
    }

    #[test]
    fn no_accepted_legacy_version_is_no_finding() {
        use legacy::{LegacyObservation, Verdict, Version};
        let obs = LegacyObservation {
            results: vec![(Version::Tls10, Verdict::NotAccepted("x".into())), (Version::Tls11, Verdict::NotAccepted("y".into()))],
            ..Default::default()
        };
        assert!(legacy_findings(&target(Protocol::Tls), &TlsObservation::default(), &obs).is_empty());
        assert_eq!(legacy_note(&obs), "TLS 1.0 and TLS 1.1 are not accepted");
        let obs = LegacyObservation {
            results: vec![
                (Version::Tls10, Verdict::Unknown("no reply within the timeout".into())),
                (Version::Tls11, Verdict::NotAccepted("y".into())),
            ],
            ..Default::default()
        };
        assert!(legacy_findings(&target(Protocol::Tls), &TlsObservation::default(), &obs).is_empty());
        assert_eq!(legacy_note(&obs), "TLS 1.0 acceptance not determined (no reply within the timeout); TLS 1.1 is not accepted");
    }

    #[test]
    fn the_summary_no_longer_says_tls_1_0_was_not_tested() {
        let o = obs(&[("X25519MLKEM768", true)], "X25519MLKEM768", false);
        let fs = tls_findings(&target(Protocol::Tls), &o, OffsetDateTime::now_utc());
        let s = fs.iter().find(|f| f.detector == "probe.tls").unwrap();
        assert!(!s.notes.iter().any(|n| n.contains("TLS 1.0/1.1")), "{:?}", s.notes);
    }

    #[test]
    fn a_starttls_summary_says_how_tls_was_reached_and_that_tls_1_0_was_not_tested() {
        let o = obs(&[("X25519MLKEM768", true)], "X25519MLKEM768", false);
        for (p, how) in [
            (Protocol::SmtpStarttls, "SMTP STARTTLS"),
            (Protocol::LdapStarttls, "the LDAP StartTLS extended operation"),
            (Protocol::PostgresStarttls, "a PostgreSQL SSLRequest"),
        ] {
            let fs = tls_findings(&target(p), &o, OffsetDateTime::now_utc());
            let s = fs.iter().find(|f| f.detector == "probe.tls").unwrap();
            let note = format!("TLS reached through {how} on every connection; TLS 1.0/1.1 acceptance was not tested");
            assert!(s.notes.contains(&note), "{:?}", s.notes);
        }
    }

    /// U6-r1-3: a name with a dot could be completed from the resolver's
    /// search list to a name that is not on the allow-list.
    #[test]
    fn a_full_name_is_looked_up_as_it_is() {
        let hosts = "127.0.0.1 localhost\n10.0.0.7\tgw.bank.example  gw # old.bank.example\n";
        let asked = |name: &str| absolute(name.into(), hosts);
        assert_eq!(asked("online.bank.example"), "online.bank.example.");
        assert_eq!(asked("old.bank.example"), "old.bank.example.", "a comment");
        // The hosts file does not know the spelling with a final dot, and a
        // name without a dot is meant for the search list.
        for name in ["GW.bank.example", "gw", "intranet", "localhost"] {
            assert_eq!(asked(name), name);
        }
    }

    /// A fake SSH server: reads the client banner, sends its own and a
    /// KEXINIT, and records what the client sent afterwards.
    #[test]
    fn probes_a_live_ssh_server_without_key_exchange() {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut w = s.try_clone().unwrap();
            w.write_all(b"SSH-2.0-OpenSSH_10.0 fake\r\n").unwrap();
            w.write_all(&ssh::tests::kexinit_packet(
                "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ext-info-s",
                "ssh-ed25519,rsa-sha2-512",
                "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
                "hmac-sha2-256-etm@openssh.com",
            ))
            .unwrap();
            let mut r = BufReader::new(s);
            let mut banner = String::new();
            r.read_line(&mut banner).unwrap();
            let mut rest = Vec::new();
            let _ = r.read_to_end(&mut rest);
            (banner, rest)
        });
        let t = Target::new(Protocol::Ssh, "127.0.0.1", port);
        let r = probe(&[t], &ProbeOptions::default());
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert_eq!(r.stats.ssh_kexinits, 1);
        let p = protocol(&r.findings);
        assert!(p.pq_offered && p.classical_offered);
        assert_eq!(p.offered, ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"]);
        assert!(r.findings.iter().any(|f| f.algorithm.as_ref().is_some_and(|a| a.name.contains("RSA"))));
        let (banner, rest) = server.join().unwrap();
        assert_eq!(banner.trim_end(), ssh::CLIENT_BANNER);
        assert!(rest.is_empty(), "the probe must send nothing after its banner, got {} bytes", rest.len());
    }
}
