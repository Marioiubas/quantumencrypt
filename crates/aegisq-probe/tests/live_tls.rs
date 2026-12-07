//! End-to-end probes against real rustls servers started on 127.0.0.1.

use aegisq_core::{AssetKind, Finding, ProtocolInfo};
use aegisq_probe::allow::AllowList;
use aegisq_probe::{probe, ProbeOptions};
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, SupportedProtocolVersion};
use std::io::Read;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

/// Start a TLS server on an ephemeral port that accepts any number of
/// connections, completes the handshake and reads until the client closes.
fn server(groups: Vec<&'static dyn SupportedKxGroup>, versions: &[&'static SupportedProtocolVersion]) -> u16 {
    let ck = rcgen::generate_simple_self_signed(vec!["probe-test.local".into()]).unwrap();
    let cert = CertificateDer::from(ck.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
    let provider = CryptoProvider { kx_groups: groups, ..aws_lc_rs::default_provider() };
    let cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let Ok(mut sock) = sock else { continue };
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut conn = ServerConnection::new(cfg).unwrap();
                while conn.is_handshaking() {
                    if conn.complete_io(&mut sock).is_err() {
                        return;
                    }
                }
                let mut buf = [0u8; 64];
                loop {
                    match conn.complete_io(&mut sock) {
                        Ok((0, 0)) | Err(_) => return,
                        Ok(_) => {
                            if let Ok(0) = conn.reader().read(&mut buf) {
                                return; // close_notify received
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

fn run(port: u16) -> aegisq_probe::ProbeResult {
    let list = AllowList::from_toml(&format!("[[target]]\nhost = \"127.0.0.1\"\nport = {port}\nprotocol = \"tls\"\n")).unwrap();
    let targets = list.select(&[]).unwrap();
    probe(&targets, &ProbeOptions { timeout: Duration::from_secs(5), ..Default::default() })
}

fn summary(fs: &[Finding]) -> &Finding {
    fs.iter().find(|f| f.detector == "probe.tls").expect("a live key-exchange finding")
}

fn info(f: &Finding) -> &ProtocolInfo {
    match &f.asset {
        AssetKind::Protocol(p) => p,
        _ => unreachable!(),
    }
}

use aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
use rustls::version::{TLS12, TLS13};

#[test]
fn hybrid_server_negotiates_ml_kem() {
    let r = run(server(vec![X25519MLKEM768, X25519, SECP256R1], &[&TLS13]));
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let s = summary(&r.findings);
    let p = info(s);
    assert!(p.pq_offered, "{s:?}");
    assert_eq!(p.offered, ["X25519MLKEM768", "X25519", "secp256r1"]);
    assert!(s.evidence.contains("negotiated X25519MLKEM768 over TLS 1.3"), "{}", s.evidence);
    assert!(!s.notes.iter().any(|n| n.contains("TLS 1.2 is accepted")));
    // The served certificate is captured, located at the endpoint.
    let cert = r.findings.iter().find(|f| matches!(f.asset, AssetKind::Certificate(_))).expect("certificate");
    assert_eq!(cert.location, s.location);
    assert_eq!(cert.detector, "probe.tls.certificate");
    assert!(r.findings.iter().any(|f| f.detector == "probe.tls.suite"));
}

#[test]
fn classical_server_is_quantum_vulnerable() {
    let r = run(server(vec![X25519, SECP256R1, SECP384R1], &[&TLS13, &TLS12]));
    let s = summary(&r.findings);
    let p = info(s);
    assert!(!p.pq_offered && p.classical_offered);
    assert!(!p.offered.iter().any(|g| g.contains("MLKEM")));
    assert!(s.notes.iter().any(|n| n.contains("TLS 1.2 is accepted")));
    assert!(!s.notes.iter().any(|n| n.starts_with("silent downgrade")));
}

#[test]
fn server_group_order_alone_is_not_a_downgrade() {
    // rustls servers use the client's key share when they support it, so a
    // server listing X25519 first still gives a PQ-capable client the hybrid.
    // (A server that overrides the client is covered by the unit test
    // `silent_downgrade_is_flagged`.)
    let r = run(server(vec![X25519, X25519MLKEM768], &[&TLS13]));
    let s = summary(&r.findings);
    assert!(info(s).pq_offered, "{s:?}");
    assert!(!s.notes.iter().any(|n| n.starts_with("silent downgrade")), "{:?}", s.notes);
}

#[test]
fn closed_port_is_a_warning_not_a_finding() {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let r = run(port);
    assert!(r.findings.is_empty());
    assert_eq!(r.stats.reachable, 0);
    assert!(r.warnings[0].contains("could not connect"), "{:?}", r.warnings);
}
