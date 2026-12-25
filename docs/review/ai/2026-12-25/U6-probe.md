# V10: the live probe (lib, tls, legacy, mask)

This is an AI review. Author and reviewers may share blind spots.

**Phase 1 was not blind.** While I looked for my files, a search command printed the older unit report of 2026-12-23 (findings U6-F1 to F11) before I had read any code. I opened the later report (U6b) and the author's answers only after the phase 1 experiments and a short phase 1 draft.

## Verdicts

| File (`crates/aegisq-probe/src/`) | SHA-256 | Verdict |
|---|---|---|
| `tls.rs` | `5e564e0fa93a35c62d231f4e98b8ca4c82072cb112b06c616c37e9b7ad1d3622` | **changes requested** (V10-1) |
| `lib.rs` | `fc5431da0f11fe6d038f536848eebdf33c0964004225a4bb5ad43f64fb62a9cc` | **approved**, three low findings open |
| `legacy.rs` | `12fdab367137886587deac522c8b27f9acb41871b4a323c84b3b2092558bc8ca` | **approved** |
| `mask.rs` | `4b1ddd470e81654e3a925e5b863ae42ad24b8ac1864ba038b66eaab844883570` | **approved** |

Read in full: the four files, `tls12.rs`, `cmd/probe.rs`. Read in part: `ssh.rs`, `untrusted.rs`, `ALLOWLIST.md`, `THREAT_MODEL.md` T14 and T16. Not read: `allow.rs`, `socks.rs`, `starttls/`, `fuzz.rs`, and the bodies of most integration tests.

## Findings

| ID | Severity | Where | New since 4cfb921? |
|---|---|---|---|
| V10-1 | medium | `tls.rs:328,364` | older; the "complete" statement on top of it is new |
| V10-2 | low | `lib.rs:1030` | new |
| V10-3 | low | `tls.rs:189`, used at `lib.rs:690` | new |
| V10-4 | low | `lib.rs:966` | older |

### V10-1: a weak certificate that the probe received is dropped, and the probe is "complete"

The probe makes six handshakes and can receive a certificate in each. It reports only the chain from the PQ-capable client's handshake (the sixth). If that one succeeds, certificates from the other five are thrown away without a comparison or a warning.

- **Input:** a local TLS 1.3 server that answers as two members behind one address do. Connection 6 gets a P-256 certificate, all others an RSA-2048 certificate signed with SHA-1.
- **Command:** `aegisq-6 probe --allow-list al.toml --timeout 2 --fail-on critical`

| Server | `--fail-on critical` | `--fail-on high` | SHA-1 certificate in the report |
|---|---|---|---|
| SHA-1 certificate on every connection (OpenSSL) | 1 | 1 | yes, `critical 100` |
| SHA-1 certificate on 5 of 6 handshakes | **0** | **0** | **no** |
| SHA-1 certificate on handshake 3 only | **0** | **0** | **no** |

In the last two rows the report says `complete-for-declared-scope`, no coverage failure, `passed-for-declared-scope`. The declared scope (`cmd/probe.rs`, `coverage`) names "the certificates presented". `aegisq-pin` gives the same exit codes, but had no such statement.

THREAT_MODEL T16 says that load-balancer members can differ. That covers members the probe did not meet; here it completed handshakes with them. The case is usual while a certificate is being replaced, and the result then changes from run to run.

An RSA-1024 certificate on handshake 3 only is dropped too, but that handshake fails, so the gate exits 1 as incomplete.

**Fix:** keep every different chain, each with its own `unverified` reason, and report all of them, with a note when there is more than one. Add a test with a different certificate on one group handshake.

### V10-2: no limit on the number of chain certificates reported

Every certificate in the chain gives a finding, a warning and a gap. SSH names have a limit of 256 for this reason; certificates have none.

- **Input:** a server that sends its leaf and 10,000 further "certificates" of one byte each.

| | Time | JSON | Warnings (stderr) |
|---|---|---|---|
| `aegisq-pin` | 0.2 s | 10 KB | 108 bytes |
| `aegisq-6` | 1.3 to 1.8 s | 14.1 MB | 1.6 MB |
| `aegisq-6`, through a proxy with credentials of 255 characters | 3.3 s | 15.4 MB | not measured |

The single `coverage_failures` line lists all 10,000, so text and Markdown reports are about 1 MB too. The growth is linear and the size of a handshake message bounds it, so this is low. It comes from the fix for U6b-3.

**Fix:** a limit as for SSH names; one finding and one gap for the rest.

### V10-3: a TLS 1.2 handshake with a wrong key counts as an answer

`is_answer` accepts every failure after a TLS 1.2 server has sent its certificate. Its comment names one case, a server that asks for a client certificate. A bad signature passes too, and from the code so do a timeout and a reset (not run).

- **Input:** a TLS 1.2 server that presents an RSA-2048 certificate and signs with another key.
- **Result:** no handshake succeeded, yet the probe is `complete` and `--fail-on critical` exits 0. The same fault in TLS 1.3 is `check-not-determined`, exit 1.

The classical exchange and the certificate are reported, the certificate with the note that nothing shows the server holds its key, and a warning is printed. So nothing weak is hidden, and this is low.

**Fix:** count it as an answer only when the server sent a CertificateRequest; or at least not after a signature error, a timeout or a reset.

### V10-4: "No action" for a server that also accepts P-521

- **Input:** a TLS 1.3 server with X25519MLKEM768 and P-521.
- **Result:** `classical_offered: false`, priority info, "No action", complete. A client without ML-KEM gets P-521.

The code counts TLS 1.0/1.1 after STARTTLS as classical because they are not tested, but not the groups it does not test (P-521, X448, ffdhe). A note and the scope statement say that other groups were not tested, so this is low.

**Fix:** also offer P-521, X448 and the ffdhe groups in one fixed TLS 1.3 ClientHello, or replace "No action" by a text that names the limit.

## Earlier findings (U6b), old input or a variant, both binaries

| Finding | Result | Check |
|---|---|---|
| U6b-1 later connection refused | fixed | Server stops after 3, 7 and 8 connections. After 3: pin has 0 findings and exits 0; aegisq-6 has 3 findings, incomplete, exit 1 |
| U6b-2 older version chosen | fixed | SSL 3.0 to every hello: pin has nothing, exit 0; aegisq-6 reports `SSLv3`, exit 1. TLS 1.0 alike |
| U6b-3 unreadable certificate | fixed; brought V10-2 | RSA-1024 CA with a broken date: "Unreadable certificate", gap, exit 1. With a good date: critical |
| U6b-4 SSH 1.99 and 1.5 | fixed | Critical finding, exit 1; pin exits 0 for both |
| U6b-5 wrong remark on large ClientHellos | fixed | Static-RSA server: "no handshake was completed", no such remark |
| U6b-6 gate on a failed probe | fixed, except V10-3 | See "What held" |
| U6b-7 search list (r1-3) | answer accepted, reasoned only | Code read; no DNS server was set up |
| U6b-7 text of `mask.rs` (r1-4) | fixed | The comment now matches the code |
| U6b-7 r2-4, r2-6, r2-7 | answers accepted, mostly reasoned | Code read; `handshake_failure` to everything is incomplete, exit 1 |
| U6b-7 after STARTTLS (adv-4) | answer accepted, reasoned only | Code read |
| U6b-7 flood of SSH names (adv-5) | fixed | 8,000 names: 256 read, gap, exit 1, under 0.1 s |
| U6b-7 password of digits (adv-7) | fixed | Proxy echoes user name and password in banner and algorithm names: neither appears in five formats, warnings or audit log |
| U6b-7 SSH details (adv-8) | fixed | Silent server: timeout text; MAC `none` reported, gate trips at high |

## What held

- **Weak servers:** TLS 1.0 only, TLS 1.0 to 1.3, static RSA, DHE, RSA-1024, SSH ciphers and MACs `none`, RC4, DES, MD5, `ssh-dss`: all reported. NULL-only and P-521-only TLS servers: incomplete.
- **Failed probes:** with `--fail-on critical`, exit 1 for slow, silent, closing, flooding and oversized replies, alerts 40, 70 and 112, a slow SMTP greeting and a PostgreSQL refusal. The longest took 4.0 s with a timeout of 1 s, which is the stated budget.
- **Exit codes:** `--fail-on-incomplete` 1; `--allow-incomplete` with `--fail-on` 0; `--allow-incomplete` alone 2.
- **Allow list:** four requests outside the list (other spelling, protocol, port, final dot) exit 2, and the test server saw no connection. The code follows no redirect or referral, and resolves a name once.
- **Hostile text:** escape codes, line breaks, bidirectional characters and an AWS-style key in a certificate subject appear raw in none of the five formats. Markdown escapes the HTML.
- **Handshake signatures:** a server with the wrong key is not accepted in TLS 1.2 or 1.3.

## Not checked

Name resolution against a hostile DNS server, IPv6, STARTTLS over LDAP, Windows and macOS, fuzzing, the insides of the TLS libraries. No unit test was run. An expired certificate is recorded with its dates and does not trip `--fail-on critical`; I did not judge that rule.

## Lead's check
V10-1 is confirmed by reading `probe` in `tls.rs`: `keep` holds only the first verified chain, and `obs.presented` is the chain of the last handshake whenever that one succeeds. The lead did not run the servers again.
