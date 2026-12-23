# U6: the live probe

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U6-r1](reviewers/U6-r1.md) (reviewer, all ten files), [U6-r2](reviewers/U6-r2.md) (TLS specialist: `tls.rs`, `lib.rs`, `legacy.rs`, `allow.rs`), [U6-adv](reviewers/U6-adv.md) (adversary, all ten files). None saw another's result. All paths are G-SEC.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-probe/src/tls.rs` | `2cc1562a2136ce9580984ddb10e9deabd3722e6076ba0f9d66a50bfd69d190aa` | **changes requested** (3 of 3) |
| `crates/aegisq-probe/src/lib.rs` | `57164833099d4a4f035c48464aade92f4fdb83a8301ac2283ae00de2eec81f72` | **changes requested** (3 of 3) |
| `crates/aegisq-probe/src/allow.rs` | `8e89db5ad3ec23a89c5911fc86177e68e0200c5d95d97b684846429725235553` | **changes requested** (r1 and r2 approve, adversary changes; see Dissent) |
| `crates/aegisq-probe/src/legacy.rs` | `bfe9c2e2c75d8c1c58e64022faabf2ca2833858de04d78763f3cc3d31dcd2b1a` | **approved** (3 of 3) |
| `crates/aegisq-probe/src/ssh.rs` | `ed31205e4de61dadfcfb7ae59c28e1205f891288dba05ec8dc780fce934c64d3` | **approved** (2 of 2) |
| `crates/aegisq-probe/src/socks.rs` | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | **approved** (2 of 2) |
| `crates/aegisq-probe/src/starttls/mod.rs` | `04f0c959ccd08ab8f13b53d7f55707af2e663f986ac285f0ec75437a60afbf6d` | **approved** (2 of 2) |
| `crates/aegisq-probe/src/starttls/smtp.rs` | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | **approved** (2 of 2) |
| `crates/aegisq-probe/src/starttls/ldap.rs` | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | **approved** (2 of 2) |
| `crates/aegisq-probe/src/starttls/postgres.rs` | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | **approved** (2 of 2) |

What held: handshake signatures are checked. A server with the wrong key was rejected for RSA-PSS, ECDSA P-256, P-384 and P-521 and Ed25519 in TLS 1.2 and 1.3, and for RSA PKCS#1 in TLS 1.2. The verifier that accepts any trust chain is private to the probe crate. No session state is shared between handshakes. No way was found to contact an endpoint that the allow-list does not name, except as F7 says. Replies are bounded, and data sent before STARTTLS completes is refused.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U6-F1 | medium | A handshake that fails for any reason counts as "not accepted" (`tls.rs:169,174`, `lib.rs:632`). A server with hybrid TLS 1.3 and static-RSA or DHE TLS 1.2 is reported `classical_offered: false`, "No action", with no warning. The same follows from one timeout, a reset, mTLS or a P-521 certificate. Three reviewers reproduced it independently | Three results per group and for TLS 1.2: accepted, refused by a TLS alert, not determined with the reason. No "No action" while one is not determined. State the TLS 1.2 suite limit, or send a fixed ClientHello with RSA, DHE and CBC suites as `legacy.rs` does | r1-1, r2-1, r2-2, adv-1 |
| U6-F2 | medium | A server certificate's subject puts raw terminal escapes, line breaks, HTML and bidirectional overrides into text and Markdown (`lib.rs:682`, `aegisq-core/src/finding.rs`, `text.rs:118`, `markdown.rs:77`). T3 and T14 are false | Clean subject and issuer where they are stored, and every untrusted name in the writers | r1-2, adv-3 |
| U6-F3 | medium | Name resolution has no time limit (`lib.rs:225`, before the clock starts). A hostile DNS server held the probe for over 45 s with a 4 s budget | Start the clock first; resolve on a helper thread | adv-2, r1-3, r2 |
| U6-F4 | low | The budget of four timeouts can be exceeded: 17.8 s for 12 s. T8 and the `--timeout` help are false (`lib.rs:297,508`) | Pass a deadline and not a duration | r1-3, adv-4 |
| U6-F5 | low | A leading `-` in a server's SSH list hides the weak names after it, because the list is read again as configuration text (`lib.rs:757`, `protocols.rs:146`) | Classify the parsed list directly | r1-4, adv-6 |
| U6-F6 | low | An RSA-1024 server gives no finding, a misleading "BadSignature" and exit 0 | Record the chain and report it, marked as not verified | r1-7, r2-4 |
| U6-F7 | low | `allow.rs`: IPv4-mapped forms pass the refusal of unspecified, multicast and broadcast pins, and `host = "0.0.0.0"` contacts the local machine | One check for hosts and pins, after `to_canonical()` | r1-6, r2-5, adv-7 |
| U6-F8 | low | `allow.rs`: load errors repeat the password of a proxy URL, a numeric `password_env` and raw control characters. T13 is false for the numeric case | Do not quote rejected values | r1-5, adv-8 |
| U6-F9 | low | A hostile proxy can repeat its own credentials into JSON, warnings and the audit log. T8 is false | Mask both values in all server text | adv-5 |
| U6-F10 | low | Every existing probe test still passes when both handshake-signature checks are replaced by an accept. The present code is right; a regression would be silent. Confirmed by the lead in a separate build folder, with a marker showing that the changed code ran | A test with certificate A and key B, for TLS 1.2 and 1.3 | r2-3 |
| U6-F11 | info | Bidirectional characters pass redaction. SSH names match by substring, so `notmlkem768` is hybrid. A warning alert hides TLS 1.0. The "trust not validated" note is missing when the last handshake fails | See the reports | adv-9, adv-10, r2-6, r2-7 |

## Dissent

`allow.rs`: r1 and r2 found the same problems as the adversary, rated them low and approved. The adversary asked for changes because two stated rules are false. This review's rule is that a false stated rule means changes requested, so the lead follows the adversary. No reviewer found a way for a third party to misuse the allow-list; the operator writes it.

## Not checked

ML-DSA certificates, IPv6, macOS and Windows, dependency internals (rustls, webpki, AWS-LC) and fuzzing. r2 did not test proxied or STARTTLS targets; the other two did. The lead did not repeat the network experiments.
