# U6: the network probe

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U6-r1](reviewers/U6-r1.md) (seven files), [U6-r2](reviewers/U6-r2.md) (the TLS code: `lib.rs`, `tls.rs`, `tls12.rs`, `legacy.rs`), [U6-adv](reviewers/U6-adv.md) (adversary, all files). None saw another's result. All servers ran on this machine; no other host was contacted. All paths are G-SEC.

| Path (`crates/aegisq-probe/src/`) | SHA-256 | Verdict |
|---|---|---|
| `lib.rs` | `be4ff7601b1d36460b8507646a2a848d31583895b3ecf5b795e83d10681c62f6` | **changes requested** (3 of 3) |
| `tls.rs` | `7a0b979bd285191e4d3ba5de6609aec630386f23d15a9f3a1879460c43085ab0` | **changes requested** (r1, r2; the adversary had no objection) |
| `legacy.rs` | `5179da3d1c7f07f02f041afccaa9b817ae6e06025d8936d05f6378ff72845f8f` | **changes requested** (r2, adversary; r1 approved with a low finding) |
| `tls12.rs` | `374841c2d83b28ed35fee960f2564dc9cc3576be617b8406e64e978dc86f7352` | **approved** (3 of 3) |
| `mask.rs` | `02bd29255a68de78b1e8ec8a182aee5090a90a7179d5de6e0aa641b0d70de370` | **approved** (r1, adversary) |
| `allow.rs` | `064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028` | **approved** (r1, adversary), low finding open |
| `starttls/mod.rs` | `3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b` | **approved** (r1, adversary) |
| `ssh.rs` | `ed31205e4de61dadfcfb7ae59c28e1205f891288dba05ec8dc780fce934c64d3` | **approved**, carried over: unchanged since 2026-12-23. The adversary asked for changes, see Dissent |
| `socks.rs` | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | **approved**, carried over; no objection of the adversary |
| `starttls/smtp.rs` | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | **approved**, carried over; no objection of the adversary |
| `starttls/ldap.rs` | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | **approved**, carried over; no objection of the adversary |
| `starttls/postgres.rs` | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | **approved**, carried over; no objection of the adversary |

**What held:** the probe contacted no address, port or protocol outside its list, except U6b-7. It sent only handshakes, no client certificate and no data. Slow, silent and flooding servers ended within the limits. Control characters and echoed proxy credentials were removed from the outputs, except U6b-7. The fixed ClientHellos match their documentation.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U6b-1 | medium | One connection refused after the first ones throws away everything that was seen (`tls.rs:259,268,275`, `lib.rs:612,676`). A server with a limit of five connections gives "could not connect" and no finding, and `--fail-on low` exits 0; without the limit it exits 1. A rate limiter is common. Reproduced by the lead. Not a regression | Only the first connection makes the target unreachable; a later one is "not determined" | r1-1, r2-3 |
| U6b-2 | medium (r1: low) | A server that answers with an older version (TLS 1.0, SSL 3.0) has shown that it uses it, and the probe drops this (`legacy.rs:373-382`, `lib.rs:811,937`). A real mail server with TLS 1.0 only gives no finding and exit 0, with a general warning. A hybrid server that also takes SSL 3.0 is "No action". Reproduced by the lead | Keep the version and report it; count it as classical | r1-2, r2-2, adv-3 |
| U6b-3 | medium (adversary: high) | A certificate that cannot be parsed disappears (`lib.rs`, `tls_findings`; `discovery/src/material.rs:439` drops the count). An RSA-1024 CA with one wrong character in a date: exit 0, no warning. With a good date it is critical. Reproduced by the lead | Return the count, and warn for each certificate not read | adv-1 |
| U6b-4 | medium | A banner `SSH-1.99-` says that the server also takes older SSH versions (RFC 4253, 5.1). The probe reports "No action" (`lib.rs`, `ssh_findings`). Reproduced by the lead | A finding for SSH-1 | adv-2 |
| U6b-5 | medium | When no handshake succeeds, the report says that the ML-KEM handshake failed "although other handshakes succeeded" and suggests a fault with large ClientHellos (`lib.rs:792-797`). Usual for a server that has static RSA only or asks for a client certificate | Write the note only when a handshake without ML-KEM succeeded | r2-1 |
| U6b-6 | medium, outside the gated paths | `probe --fail-on` exits 0 when nothing could be checked, and `diff` then shows the old findings as resolved (`cmd/probe.rs:85`, `cmd/mod.rs:349`). A warning is printed | A `--fail-on-incomplete` for the probe, or exit 1 | r1, r2-5 |
| U6b-7 | low | The resolver's search list can lead to a name that is not on the list; a proxy password of digits can come back as `RSA-<digits>`; 7,500 findings and 5 s from one 60 KB SSH message; "accepts X but not Y" when Y was not determined; some refusals have another cause; a text of the Markdown report is out of date | See the reports | r1-3, 4, r2-4, 6 to 8, adv-4 to 8 |

## The findings of 2026-12-23

| Finding | Result | Why |
|---|---|---|
| U6-F1 | **partly**; answer not accepted in full | "What is not determined counts as classical" does not cover a refused later connection (U6b-1) and an older version (U6b-2) |
| U6-F2 to F11 | fixed, answers accepted | Original inputs; for F10 a changed copy made the new tests fail, as it should |

## Dissent

- `ssh.rs`: the adversary asked for changes because of U6b-4. The lead read the function: it accepts `SSH-1.99-` as the RFC asks and hands the banner on. The omission is in `lib.rs`. The earlier approval of `ssh.rs` stays.
- U6b-3: the adversary said high. The lead takes medium: the certificate must be malformed, and nobody found a real one of this kind.
- U6b-2: the lead takes medium, because a real OpenSSL server in an ordinary mail setup shows it.

## Not checked

The insides of rustls, AWS-LC and x509-parser; connections over IPv6; Windows and macOS; the author's tests. Reviewer 2 saw a list of commit titles by accident, but no earlier finding.
