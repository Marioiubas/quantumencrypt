//! AQ-07: a target's whole probe finishes within its time budget.

use aegisq_probe::allow::AllowList;
use aegisq_probe::{probe, Outcome, ProbeOptions, TARGET_BUDGET_TIMEOUTS};
use std::io::Read;
use std::net::TcpListener;
use std::time::{Duration, Instant};

/// A server that accepts every connection, reads what it is sent and never
/// answers, so each of a TLS target's handshakes runs to the timeout.
fn silent_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for c in listener.incoming() {
            let Ok(mut c) = c else { return };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while matches!(c.read(&mut buf), Ok(n) if n > 0) {}
            });
        }
    });
    port
}

#[test]
fn aq_07_a_target_that_answers_no_handshake_is_stopped_at_its_budget() {
    let port = silent_server();
    let list = AllowList::from_toml(&format!("[[target]]\nhost = \"127.0.0.1\"\nport = {port}\nprotocol = \"tls\"\n")).unwrap();
    let timeout = Duration::from_millis(300);
    let t0 = Instant::now();
    let r = probe(&list.select(&[]).unwrap(), &ProbeOptions { timeout, ..Default::default() });
    let took = t0.elapsed();

    // Seven TLS handshakes and two legacy hellos ran nine timeouts before;
    // now the target stops at its budget (with slack for a loaded machine).
    assert!(took < timeout * (TARGET_BUDGET_TIMEOUTS + 2), "took {took:?}");
    assert!(took >= timeout * (TARGET_BUDGET_TIMEOUTS - 1), "took {took:?}");
    let c = &r.contacts[0];
    assert_eq!(c.outcome, Outcome::Failed, "{c:?}");
    assert!(c.detail.as_deref().unwrap_or("").contains("time budget"), "{c:?}");
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(r.warnings.iter().any(|w| w.contains("time budget")), "{:?}", r.warnings);
}
