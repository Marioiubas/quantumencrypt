//! AegisQ Probe: authorised, allow-listed live probing of TLS and SSH key
//! exchange.
//!
//! Configuration files say what a server *offers*; a probe shows what it
//! *negotiates*. The probe connects only to targets listed in an allow-list
//! file ([`allow`]), contacts exactly one IP address per target (the pin,
//! the host itself, or the first address its name resolves to; never a
//! second one), sends no application data, never authenticates, and never
//! completes an SSH key exchange or a TLS 1.0/1.1 handshake ([`legacy`]
//! reads only the ServerHello). For STARTTLS targets it sends only the
//! fixed plaintext commands [`starttls`] documents before each handshake.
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
pub mod socks;
pub mod ssh;
pub mod starttls;
pub mod tls;

use aegisq_core::algorithm::{self as alg, Primitive};
use aegisq_core::finding::redact;
use aegisq_core::{AssetKind, Confidence, Finding, Location, ProtocolInfo, Usage};
use allow::{Protocol, Proxy, Target};
use std::cell::Cell;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::OffsetDateTime;

/// Longest per-connection timeout accepted.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(60);

/// A target's whole probe (every connection, SOCKS and STARTTLS exchange
/// and handshake) must finish within this many timeouts (AQ-07). A TLS
/// target takes nine connections; a server that answers each just inside
/// the timeout is stopped here instead of holding the probe for nine or
/// more timeouts.
pub const TARGET_BUDGET_TIMEOUTS: u32 = 4;

/// The time left for one target's probe ([`TARGET_BUDGET_TIMEOUTS`]).
struct Clock {
    until: Instant,
    budget: Duration,
    spent: Cell<bool>,
}

impl Clock {
    fn new(timeout: Duration) -> Clock {
        let budget = timeout * TARGET_BUDGET_TIMEOUTS;
        Clock { until: Instant::now() + budget, budget, spent: Cell::new(false) }
    }

    /// `timeout`, or less if less is left of the target's budget; an error
    /// once it is spent.
    fn limit(&self, timeout: Duration) -> std::io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            self.spent.set(true);
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, self.why()));
        }
        Ok(timeout.min(left))
    }

    fn why(&self) -> String {
        format!("stopped: the target's time budget ({} s, {TARGET_BUDGET_TIMEOUTS} timeouts) was spent", self.budget.as_secs_f32())
    }
}

/// Resolves a host name and port to socket addresses, in preference order.
/// The probe contacts only the first address returned, and only its IP.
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
    /// The address accepted a connection but no handshake succeeded.
    Failed,
    /// The TCP connection to the address failed, or the proxy did not
    /// connect to the target.
    Unreachable,
    /// The host name (the target's, or its proxy's) resolved to no address.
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
            target: redact(request),
            address: None,
            resolved_by: None,
            proxy: None,
            proxy_address: None,
            outcome: Outcome::Refused,
            detail: Some("not in the allow-list".into()),
        }
    }
}

#[derive(Debug, Default)]
pub struct ProbeResult {
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
    pub stats: ProbeStats,
    /// One entry per target, in order.
    pub contacts: Vec<Contact>,
}

fn location(t: &Target) -> Location {
    Location { path: t.to_string(), line: None }
}

/// The one address to contact for an allow-list entry (a direct target or a
/// proxy): the pin, the host itself when it is an IP address, or the first
/// address its name resolves to. The name is resolved here, once, and never
/// again for this target.
fn route_entry(host: &str, port: u16, pin: Option<IpAddr>, resolver: Option<&Resolver>) -> Result<(SocketAddr, ResolvedBy), String> {
    if let Some(ip) = pin {
        return Ok((SocketAddr::new(ip, port), ResolvedBy::Pin));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok((SocketAddr::new(ip, port), ResolvedBy::Literal));
    }
    let resolved = match resolver {
        Some(r) => r(host, port),
        None => (host, port).to_socket_addrs().map(Iterator::collect),
    };
    match resolved {
        Ok(addrs) => match addrs.first() {
            Some(a) => Ok((SocketAddr::new(a.ip(), port), ResolvedBy::Dns)),
            None => Err("the name resolved to no address".into()),
        },
        Err(e) => Err(format!("could not resolve the name: {e}")),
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
fn route<'a>(t: &'a Target, resolver: Option<&Resolver>) -> Result<Route<'a>, NoRoute> {
    let Some(proxy) = &t.proxy else {
        let (addr, how) = route_entry(&t.host, t.port, t.address, resolver).map_err(NoRoute::Unresolved)?;
        return Ok(Route { connect: addr, target: Some(addr.ip()), resolved_by: how, via: None });
    };
    let (dest, target, resolved_by) = match (t.address, t.host.parse::<IpAddr>()) {
        (Some(ip), _) => (socks::Destination::Ip(ip), Some(ip), ResolvedBy::Pin),
        (None, Ok(ip)) => (socks::Destination::Ip(ip), Some(ip), ResolvedBy::Literal),
        (None, Err(_)) => (socks::Destination::Domain(t.host.clone()), None, ResolvedBy::Proxy),
    };
    let creds = socks::Credentials::from_env(proxy).map_err(|e| NoRoute::Credentials(e.to_string()))?;
    let (connect, _) = route_entry(&proxy.host, proxy.port, proxy.address, resolver)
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
            socks::connect(&mut s, &v.dest, port, v.creds.as_ref(), t).map_err(|e| std::io::Error::other(e.to_string()))?;
        }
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
    for t in targets {
        let c = probe_one(t, opts, timeout, &mut r, on_contact)?;
        on_contact(&c)?;
        r.contacts.push(c);
    }
    Ok(r)
}

/// Record a failed contact: a warning naming the target and where it was
/// reached (`at`: the address, and the proxy if any), and the outcome with a
/// redacted reason.
fn fail(r: &mut ProbeResult, c: &mut Contact, t: &Target, at: &str, outcome: Outcome, why: &str) {
    let why = redact(why);
    r.warnings.push(match outcome {
        Outcome::Unreachable => format!("{t} ({at}): could not connect: {why}"),
        _ => format!("{t} ({at}): {why}"),
    });
    c.outcome = outcome;
    c.detail = Some(why);
}

fn probe_one(
    t: &Target,
    opts: &ProbeOptions,
    timeout: Duration,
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
    let path = match route(t, opts.resolver.as_ref()) {
        Ok(x) => x,
        Err(NoRoute::Unresolved(e)) => {
            let e = redact(&e);
            r.warnings.push(format!("{t}: {e}"));
            c.outcome = Outcome::Unresolved;
            c.detail = Some(e);
            return Ok(c);
        }
        Err(NoRoute::Credentials(e)) => {
            let e = format!("{}; nothing was sent to the proxy or the target", redact(&e));
            r.warnings.push(format!("{t}: not probed: {e}"));
            c.detail = Some(e);
            return Ok(c);
        }
    };
    let at = path.label();
    c.address = path.target;
    c.resolved_by = Some(path.resolved_by);
    c.proxy_address = path.via.as_ref().map(|_| path.connect.ip());
    on_contact(&Contact { outcome: Outcome::Attempt, ..c.clone() })?;
    let clock = Clock::new(timeout);
    let mut found = Vec::new();
    match t.protocol {
        Protocol::Tls | Protocol::SmtpStarttls | Protocol::LdapStarttls | Protocol::PostgresStarttls => {
            match probe_tls(t, &path, timeout, &clock) {
                Ok(obs) => {
                    r.stats.reachable += 1;
                    r.stats.tls_handshakes += obs.successes();
                    if obs.successes() == 0 {
                        let why = format!("no TLS 1.2 or 1.3 handshake succeeded ({})", obs.failure_reason());
                        fail(r, &mut c, t, &at, Outcome::Failed, &why);
                    } else {
                        c.outcome = Outcome::Ok;
                    }
                    found = tls_findings(t, &obs, opts.now);
                    // Plain TLS targets only: two more connections by the same
                    // route, TLS 1.0 then TLS 1.1 (STARTTLS targets are not
                    // checked for legacy versions; their summary says so).
                    if t.protocol == Protocol::Tls {
                        let mut conn = || path.open(t.port, timeout, &clock);
                        let old = legacy::probe(&t.host, &mut conn);
                        for (v, verdict) in &old.results {
                            if let legacy::Verdict::Unknown(why) = verdict {
                                r.warnings.push(format!("{t} ({at}): {} acceptance not determined: {}", v.label(), redact(why)));
                            }
                        }
                        if let Some(summary) = found.iter_mut().find(|f| f.detector == "probe.tls") {
                            summary.notes.push(legacy_note(&old));
                        }
                        found.extend(legacy_findings(t, &old));
                    }
                }
                // The budget ran out between handshakes: the target answered,
                // but what it was asked is not complete, so nothing is reported.
                Err(TlsFailure::Unreachable(_)) if clock.spent.get() => {
                    r.stats.reachable += 1;
                    fail(r, &mut c, t, &at, Outcome::Failed, &clock.why());
                }
                Err(TlsFailure::Unreachable(e)) => fail(r, &mut c, t, &at, Outcome::Unreachable, &e),
                Err(TlsFailure::Starttls(e)) => {
                    r.stats.reachable += 1;
                    fail(r, &mut c, t, &at, Outcome::Failed, &e);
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
                        found = ssh_findings(t, &k);
                    }
                    Err(e) => fail(r, &mut c, t, &at, Outcome::Failed, &e.to_string()),
                }
            }
            Err(e) => fail(r, &mut c, t, &at, Outcome::Unreachable, &e.to_string()),
        },
    }
    let note = path.note();
    for mut f in found {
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

/// The TLS handshakes of [`tls::probe`], each over a fresh connection by
/// `path`, upgraded first by the target's STARTTLS exchange if it has one.
fn probe_tls(t: &Target, path: &Route<'_>, timeout: Duration, clock: &Clock) -> Result<tls::TlsObservation, TlsFailure> {
    let mut starttls_error = None;
    let result = {
        let mut conn = || {
            let s = path.open(t.port, timeout, clock)?;
            if t.protocol == Protocol::Tls {
                return Ok(s);
            }
            let s = starttls::upgrade(t.protocol, s, clock.limit(timeout)?).map_err(|e| {
                let why = e.to_string();
                starttls_error = Some(why.clone());
                std::io::Error::other(why)
            })?;
            // The handshake that follows gets what is left, too.
            rearm(&s, clock.limit(timeout)?)?;
            Ok(s)
        };
        tls::probe(&t.host, &mut conn)
    };
    result.map_err(|e| match starttls_error {
        Some(why) => TlsFailure::Starttls(why),
        None => TlsFailure::Unreachable(e.0),
    })
}

impl tls::TlsObservation {
    /// Number of handshakes that completed.
    pub fn successes(&self) -> usize {
        self.groups.iter().filter(|(_, ok)| *ok).count()
            + usize::from(matches!(self.modern, Some(Ok(_))))
            + usize::from(self.tls12 == Some(true))
    }

    fn failure_reason(&self) -> String {
        match &self.modern {
            Some(Err(e)) => aegisq_core::finding::redact(e),
            _ => "no reason recorded".into(),
        }
    }
}

fn is_pq(name: &str) -> bool {
    alg::identify_all(name).iter().any(|a| a.status.is_pq_safe())
}

/// Turn one TLS observation into findings. Pure, so it can be tested
/// without a network.
pub fn tls_findings(t: &Target, obs: &tls::TlsObservation, now: OffsetDateTime) -> Vec<Finding> {
    let mut out = Vec::new();
    if obs.successes() == 0 {
        return out;
    }
    let modern = match &obs.modern {
        Some(Ok(hs)) => Some(hs),
        _ => None,
    };
    let negotiated = modern.and_then(|hs| hs.group.clone());
    let negotiated_pq = negotiated.as_deref().map(is_pq).unwrap_or(false);
    let tls12 = obs.tls12 == Some(true);

    // Groups the server accepted: from the single-group TLS 1.3 handshakes,
    // plus whatever the PQ-capable client negotiated (which may be over
    // TLS 1.2, where the single-group handshakes cannot succeed).
    let mut accepted: Vec<(String, String)> = obs
        .groups
        .iter()
        .filter(|(_, ok)| *ok)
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
            } else if !other.is_empty() {
                notes.push(format!(
                    "the server accepts {} but not {}, which current browsers and OpenSSL 3.5 offer by default; \
                     those clients negotiate a classical group. Enable X25519MLKEM768 on the server",
                    other.join(", "),
                    client_offer[0],
                ));
            }
        }
        Some(Err(e)) => notes.push(format!(
            "a handshake offering {offer_text} together failed ({}) although other handshakes succeeded; \
             a large ClientHello carrying an ML-KEM key share is a known trigger for middlebox and server bugs, \
             and clients that hit it may retry without post-quantum key exchange or fail outright",
            aegisq_core::finding::redact(e),
        )),
        _ => {}
    }
    if tls12 {
        notes.push(
            "TLS 1.2 is accepted; TLS 1.2 has no standardised post-quantum key exchange, so clients that cannot do \
             TLS 1.3 get a quantum-vulnerable exchange"
                .into(),
        );
    }
    let classical_offered = tls12 || accepted.iter().any(|(g, _)| !is_pq(g));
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
    .with_note("observed live; groups outside the probed set were not tested");
    if let Some(how) = starttls::description(t.protocol) {
        f.notes.push(format!("TLS reached through {how} on every connection; TLS 1.0/1.1 acceptance was not tested"));
    }
    f.notes.extend(notes);
    out.push(f);

    if let Some(hs) = modern {
        if let Some(suite) = &hs.suite {
            for a in alg::identify_all(suite) {
                if matches!(a.primitive, Primitive::KeyAgree | Primitive::Kem) {
                    continue; // already reported from the group
                }
                let usage = match a.primitive {
                    Primitive::Signature | Primitive::Pke => Usage::Authentication,
                    Primitive::Hash | Primitive::Mac | Primitive::Xof => Usage::Integrity,
                    _ => Usage::DataEncryption,
                };
                out.push(
                    Finding::new(AssetKind::Algorithm, Some(a), usage, location(t), "probe.tls.suite")
                        .with_evidence(&format!("negotiated cipher suite {suite}")),
                );
            }
        }
        for (i, der) in hs.chain.iter().enumerate() {
            for mut f in aegisq_discovery::material::scan_der(&t.to_string(), der, now) {
                f.location = location(t);
                f.detector = "probe.tls.certificate".into();
                f.evidence = format!("certificate {i} of {} presented by the server", hs.chain.len());
                f.notes.push(if i == 0 { "leaf certificate".into() } else { "chain certificate".into() });
                f.notes.push("recorded as presented; the probe does not validate trust".into());
                out.push(f);
            }
        }
    }
    out
}

/// The TLS 1.0/1.1 result, as a note on the live key-exchange summary.
fn legacy_note(obs: &legacy::LegacyObservation) -> String {
    use legacy::Verdict;
    if !obs.results.is_empty() && obs.results.iter().all(|(_, v)| matches!(v, Verdict::NotAccepted(_))) {
        let names: Vec<&str> = obs.results.iter().map(|(v, _)| v.label()).collect();
        return format!("{} are not accepted", names.join(" and "));
    }
    obs.results
        .iter()
        .map(|(v, verdict)| match verdict {
            Verdict::Accepted { .. } => format!("{} is accepted (see the probe.tls.version finding)", v.label()),
            Verdict::NotAccepted(_) => format!("{} is not accepted", v.label()),
            Verdict::Unknown(why) => format!("{} acceptance not determined ({})", v.label(), redact(why)),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Turn the TLS 1.0/1.1 check into findings: one protocol finding naming the
/// accepted legacy versions, which the risk engine rates classically broken,
/// or none. Pure, so it can be tested without a network.
pub fn legacy_findings(t: &Target, obs: &legacy::LegacyObservation) -> Vec<Finding> {
    let accepted: Vec<(legacy::Version, &str)> = obs.accepted().collect();
    if accepted.is_empty() {
        return vec![];
    }
    let weak: Vec<String> = accepted.iter().map(|(v, _)| v.weak_name().to_string()).collect();
    let evidence = accepted.iter().map(|(v, cipher)| format!("{} ServerHello choosing {cipher}", v.label())).collect::<Vec<_>>().join("; ");
    let f = Finding::new(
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
    .with_evidence(&evidence)
    .with_note(
        "observed live: the server answered a fixed TLS 1.0/1.1 ClientHello with a ServerHello for that version; \
         the probe read only its version and cipher suite and closed the connection without completing the handshake",
    )
    .with_note("TLS 1.0 and 1.1 are deprecated (RFC 8996) and have no post-quantum key exchange");
    vec![f]
}

/// Turn one SSH KEXINIT into findings.
pub fn ssh_findings(t: &Target, k: &ssh::KexInit) -> Vec<Finding> {
    // Both directions: what the server offers either way is offered (AQ-10).
    // Server to client first, then names offered only client to server.
    let both = |s2c: &[String], c2s: &[String]| -> Vec<String> {
        let mut out = s2c.to_vec();
        out.extend(c2s.iter().filter(|n| !s2c.contains(n)).cloned());
        out
    };
    let ciphers = both(&k.ciphers_s2c, &k.ciphers_c2s);
    let macs = both(&k.macs_s2c, &k.macs_c2s);
    let names = |v: &[String]| v.iter().filter(|n| !ssh::is_pseudo_algorithm(n)).cloned().collect::<Vec<_>>();
    let lists = [
        ("KexAlgorithms", names(&k.kex)),
        ("HostKeyAlgorithms", names(&k.host_keys)),
        ("Ciphers", names(&ciphers)),
        ("MACs", names(&macs)),
    ];
    let banner = aegisq_core::finding::redact(&k.banner);
    aegisq_discovery::protocols::scan_ssh_offer(&t.to_string(), &lists)
        .into_iter()
        .map(|mut f| {
            f.location = location(t);
            f.detector = format!("probe.{}", f.detector.trim_start_matches("config."));
            f.confidence = Confidence::High;
            if let AssetKind::Protocol(p) = &mut f.asset {
                p.directive = "live KEXINIT".into();
            }
            f.notes.push(format!("observed live from the server's KEXINIT ({banner})"));
            f
        })
        .collect()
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

    fn obs(groups: &[(&str, bool)], negotiated: &str, tls12: bool) -> TlsObservation {
        TlsObservation {
            groups: groups.iter().map(|(g, ok)| (g.to_string(), *ok)).collect(),
            modern: Some(Ok(Handshake {
                group: Some(negotiated.into()),
                version: Some("TLS 1.3".into()),
                suite: Some("TLS_AES_256_GCM_SHA384".into()),
                chain: vec![],
            })),
            tls12: Some(tls12),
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
            groups: vec![("X25519MLKEM768".into(), true), ("X25519".into(), true)],
            modern: Some(Err("connection reset by peer".into())),
            tls12: Some(false),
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
        let o = TlsObservation { groups: vec![("X25519".into(), false)], modern: Some(Err("alert".into())), tls12: Some(false) };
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
        };
        let fs = legacy_findings(&target(Protocol::Tls), &obs);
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
        };
        assert!(legacy_findings(&target(Protocol::Tls), &obs).is_empty());
        assert_eq!(legacy_note(&obs), "TLS 1.0 and TLS 1.1 are not accepted");
        let obs = LegacyObservation {
            results: vec![
                (Version::Tls10, Verdict::Unknown("no reply within the timeout".into())),
                (Version::Tls11, Verdict::NotAccepted("y".into())),
            ],
        };
        assert!(legacy_findings(&target(Protocol::Tls), &obs).is_empty());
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
