//! AegisQ Probe: authorised, allow-listed live probing of TLS and SSH key
//! exchange.
//!
//! Configuration files say what a server *offers*; a probe shows what it
//! *negotiates*. The probe connects only to targets listed in an allow-list
//! file ([`allow`]), sends no application data, never authenticates, and
//! never completes an SSH key exchange. Findings use the same data model as
//! file discovery, so every report format, the risk engine and `aegisq diff`
//! work on them unchanged.
//!
//! Locations are `tls://host:port` or `ssh://host:port`, with no line.

#![forbid(unsafe_code)]

pub mod allow;
#[doc(hidden)]
pub mod fuzz;
pub mod ssh;
pub mod tls;

use aegisq_core::algorithm::{self as alg, Primitive};
use aegisq_core::{AssetKind, Confidence, Finding, Location, ProtocolInfo, Usage};
use allow::{Protocol, Target};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;
use time::OffsetDateTime;

/// Longest per-connection timeout accepted.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Debug)]
pub struct ProbeOptions {
    /// Connect, read and write timeout for every connection.
    pub timeout: Duration,
    /// Reference time for certificate validity.
    pub now: OffsetDateTime,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        ProbeOptions { timeout: Duration::from_secs(5), now: OffsetDateTime::now_utc() }
    }
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct ProbeStats {
    pub targets: usize,
    pub reachable: usize,
    pub tls_handshakes: usize,
    pub ssh_kexinits: usize,
}

#[derive(Debug, Default)]
pub struct ProbeResult {
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
    pub stats: ProbeStats,
}

fn location(t: &Target) -> Location {
    Location { path: t.to_string(), line: None }
}

/// Open a TCP connection to the first address that accepts one.
fn connect(t: &Target, timeout: Duration) -> std::io::Result<TcpStream> {
    let mut last = None;
    for addr in t.authority().to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                s.set_read_timeout(Some(timeout))?;
                s.set_write_timeout(Some(timeout))?;
                s.set_nodelay(true)?;
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "name resolved to no address")))
}

/// Probe every target in order. Targets must already have been checked
/// against the allow-list.
pub fn probe(targets: &[Target], opts: &ProbeOptions) -> ProbeResult {
    let timeout = opts.timeout.min(MAX_TIMEOUT);
    let mut r = ProbeResult { stats: ProbeStats { targets: targets.len(), ..Default::default() }, ..Default::default() };
    for t in targets {
        match t.protocol {
            Protocol::Tls => {
                let mut conn = || connect(t, timeout);
                match tls::probe(&t.host, &mut conn) {
                    Ok(obs) => {
                        r.stats.reachable += 1;
                        r.stats.tls_handshakes += obs.successes();
                        if obs.successes() == 0 {
                            r.warnings.push(format!("{t}: no TLS 1.2 or 1.3 handshake succeeded ({})", obs.failure_reason()));
                        }
                        r.findings.extend(tls_findings(t, &obs, opts.now));
                    }
                    Err(e) => r.warnings.push(format!("{t}: could not connect: {}", e.0)),
                }
            }
            Protocol::Ssh => match connect(t, timeout) {
                Ok(s) => {
                    r.stats.reachable += 1;
                    match ssh::probe_stream(s) {
                        Ok(k) => {
                            r.stats.ssh_kexinits += 1;
                            r.findings.extend(ssh_findings(t, &k));
                        }
                        Err(e) => r.warnings.push(format!("{t}: {e}")),
                    }
                }
                Err(e) => r.warnings.push(format!("{t}: could not connect: {e}")),
            },
        }
    }
    r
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
    .with_note("observed live; TLS 1.0/1.1 and groups outside the probed set were not tested");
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

/// Turn one SSH KEXINIT into findings.
pub fn ssh_findings(t: &Target, k: &ssh::KexInit) -> Vec<Finding> {
    let join = |v: &[String]| v.iter().filter(|n| !ssh::is_pseudo_algorithm(n)).cloned().collect::<Vec<_>>().join(",");
    let mut text = String::new();
    for (directive, list) in
        [("KexAlgorithms", &k.kex), ("HostKeyAlgorithms", &k.host_keys), ("Ciphers", &k.ciphers_s2c), ("MACs", &k.macs_s2c)]
    {
        let names = join(list);
        if !names.is_empty() {
            text.push_str(&format!("{directive} {names}\n"));
        }
    }
    let banner = aegisq_core::finding::redact(&k.banner);
    aegisq_discovery::protocols::scan_ssh(&t.to_string(), &text)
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
        Target { protocol: p, host: "gw.example.test".into(), port: 443 }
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

    #[test]
    fn ssh_kexinit_maps_to_findings() {
        let k = ssh::KexInit {
            banner: "SSH-2.0-OpenSSH_9.9".into(),
            kex: vec!["mlkem768x25519-sha256".into(), "curve25519-sha256".into(), "kex-strict-s-v00@openssh.com".into()],
            host_keys: vec!["ssh-ed25519".into()],
            ciphers_s2c: vec!["aes256-gcm@openssh.com".into()],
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
        let t = Target { protocol: Protocol::Ssh, host: "127.0.0.1".into(), port };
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
