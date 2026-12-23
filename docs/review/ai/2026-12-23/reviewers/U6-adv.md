# U6-adv: adversary (G-SEC), `aegisq probe`

Black-box attacks with `$S/bin/aegisq-all`, loopback only. Scripts: `$S/work/U6-adv/` (`gosrv` = `go/`, `cvsrv` = `cv/`, `injsrv` = `inj/`; rebuild with `go build`; `lib.sh` has the runner, `show.py` the summary).

## Read
Non-test code of every file below was read in full except `fuzz.rs` (seen in part only); unit-test modules only in part.
Also read: `aegisq-cli/src/cmd/probe.rs`; parts of `aegisq-core/src/finding.rs`, `aegisq-discovery/src/protocols.rs`, `aegisq-policy/src/risk.rs`, `aegisq-report/src/{text,markdown}.rs`; docs/ALLOWLIST.md; the probe rows of THREAT_MODEL.md.

| File | SHA-256 | Non-test lines read |
|---|---|---|
| allow.rs | 8e89db5ad3ec23a89c5911fc86177e68e0200c5d95d97b684846429725235553 | 1-482 |
| fuzz.rs | 4f22d46dd4e5438cc0ff703b22b2ccd29dd66d90468563571c90411062bbfe24 | partial |
| legacy.rs | bfe9c2e2c75d8c1c58e64022faabf2ca2833858de04d78763f3cc3d31dcd2b1a | 1-407 |
| lib.rs | 57164833099d4a4f035c48464aade92f4fdb83a8301ac2283ae00de2eec81f72 | 1-780 |
| socks.rs | 6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28 | 1-308 |
| ssh.rs | ed31205e4de61dadfcfb7ae59c28e1205f891288dba05ec8dc780fce934c64d3 | 1-173 |
| tls.rs | 2cc1562a2136ce9580984ddb10e9deabd3722e6076ba0f9d66a50bfd69d190aa | 1-177 |
| starttls/ldap.rs | 612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226 | 1-212 |
| starttls/mod.rs | 04f0c959ccd08ab8f13b53d7f55707af2e663f986ac285f0ec75437a60afbf6d | 1-246 |
| starttls/postgres.rs | bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122 | 1-53 |
| starttls/smtp.rs | c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a | 1-51 |

## Verdicts
| Path | Verdict | Reason |
|---|---|---|
| src/tls.rs | CHANGES REQUESTED | U6-adv-1: a failed TLS 1.2 or single-group handshake is recorded as "not accepted" |
| src/lib.rs | CHANGES REQUESTED | U6-adv-1, -2, -3, -4, -5 |
| src/allow.rs | CHANGES REQUESTED | Two stated rules are false (U6-adv-7, -8); both low severity |
| src/ssh.rs | APPROVE | No break in the parser; U6-adv-6 is in how lib.rs/protocols.rs re-parse its names |
| src/legacy.rs | APPROVE | Every hostile reply ended as "not determined", with a warning |
| src/socks.rs | APPROVE | Replies bounded; credentials sent only after method 02; U6-adv-5 is outside this file |
| src/starttls/mod.rs, smtp.rs, ldap.rs, postgres.rs | APPROVE | Bounds and coalesced-data refusal held; the per-reply timeout contributes to U6-adv-4 |

## Findings

### U6-adv-1 TLS 1.2 (or a classical group) that could not be tested is silently reported as not offered: "hybrid, No action"
- Severity: **medium**. src/tls.rs:174 (`tls12 = Some(handshake(..)?.is_ok())`), the same `.is_ok()` for each group in the loop above it; src/lib.rs:558.
- Every error (timeout, reset, any alert, no common suite, client certificate required) becomes `false`; the reason is dropped, with no warning and no note.
- Reproduced with ordinary Go servers that do negotiate classical key exchange:
  - `gosrv rsakex`: TLS 1.3 X25519MLKEM768, TLS 1.2 with `TLS_RSA_WITH_AES_128_GCM_SHA256` only. `openssl s_client -tls1_2 -cipher AES128-GCM-SHA256` connects.
  - `gosrv mtls`: requires a client certificate. The server log shows TLS 1.2 ECDHE P-256 negotiated, then "client didn't provide a certificate".
  - `relay.py 21012 21010 7`: the seventh connection stalls. The control without the stall reports "TLS 1.2 is accepted".
  - `relay.py 21013 21010 '' 1.2`, `--timeout 2`: a slow server uses up the target budget inside handshake 7. Only TLS 1.0/1.1 warnings appear, although T8 says a target over budget is reported as failed "with nothing from it".
  - `pgfront.py`: the stall behind postgres-starttls, so there is not even a legacy warning.
- Observed: `pq_offered: true, classical_offered: false`, status hybrid, priority info, recommendation "No action", exit 0. Expected: TLS 1.2 "not determined" with the reason, as legacy.rs does.
- Fix: keep a three-way result (accepted / refused by `protocol_version` or no common group / unknown + reason) for TLS 1.2 and each group; add a warning and note for unknown; do not recommend "No action" while any is unknown; if the clock is spent during a handshake, fail the target.

### U6-adv-2 A hostile DNS server hangs the probe with no time limit
- Severity: **medium**. src/lib.rs:225 (`to_socket_addrs`), called by `route()` before `Clock::new` at line 421.
- `ns.sh tc` with `dns.py` (private mount/network namespace): the UDP answer has TC=1; the TCP retry is accepted and never answered. With `--timeout 1` (4 s budget) the probe was still blocked when killed at 45 s. The audit log was empty and later targets are never reached. A silent DNS server (`ns.sh silent`) took 10.1 s.
- Expected: T8, "each target's whole probe ... must finish within four timeouts". The name of an unpinned proxy takes the same path (reasoned).
- Fix: start the clock before `route()`; resolve on a helper thread and stop waiting at the deadline (outcome `unresolved`).

### U6-adv-3 A server certificate's subject injects terminal escapes and lines into the text and Markdown reports
- Severity: **medium**. src/lib.rs:682 passes the subject on; it is printed raw through `aegisq-core/src/finding.rs:225,264` by `aegisq-report/src/text.rs:118` and `markdown.rs:77,214,233` (`esc` handles only `|` and newline).
- `injsrv`, CN `gw ESC[2J ESC[H ESC]0;owned BEL \n::error::...`: `inj1.out` holds the raw ESC, BEL and newline bytes, so a server can clear the screen, set the title and start a new line (34-character limit in text). `inj1.md` holds the ESC and BEL bytes and the whole name; `cv` server 2 also put `<script>` into Markdown unescaped.
- Contradicts T3 and T14 ("Banners and errors are redacted before they reach reports"). The same renderer serves `aegisq scan`, so a scanned certificate file should do the same (reasoned, not run).
- Fix: replace control and bidi/format characters in certificate names when the finding is built or in `Finding::name()`, and use `esc_text` for names in Markdown.

### U6-adv-4 The four-timeout target budget can be overrun by about half
- Severity: **low**. src/lib.rs:298 and 508: one `clock.limit(timeout)` value is given to an exchange that applies it to each of three replies.
- `smtp_slow.py` and `socks_slow.py` (2.95 s per reply), `--timeout 3`: 17.8 s against a 12 s budget, both. By reasoning the worst case is about six timeouts (6 min at `--timeout 60`).
- Fix: pass a deadline, not a duration, through `socks::connect` and `starttls::upgrade`.

### U6-adv-5 A hostile proxy can put its credentials into warnings, JSON and the audit log
- Severity: **low** (the proxy already has them; the report's readers do not). src/lib.rs, server text quoted in warnings and SSH notes.
- `socks_echo.py` answers as the target with `SSH-2.0-alice:hunter2pw` and `554 login alice pass hunter2pw`. The password is in `echo1.json` (6 lines), stderr and `echo1.audit`; not in SARIF, CBOM, Markdown or text.
- Contradicts T8 ("never reach a report, warning or audit-log line") and ALLOWLIST.md ("Credentials never appear in the audit log").
- Fix: for a proxied target with credentials, mask both values in all server text before it is stored; or state the limit.

### U6-adv-6 A leading `-` in an SSH name-list hides the weak algorithms after it
- Severity: **low** (needs a hostile server, which could also lie outright). `ssh_findings` re-parses names as sshd_config text; `aegisq-discovery/src/protocols.rs:146,150` treats `-` as removal.
- `ssh_srv.py` case `dashmid`: ciphers `-aes,3des-cbc,arcfour` give no cipher finding and no warning. Case `dash`: a KEX list starting `-x,` is reported with nothing offered.
- Fix: build findings from the parsed lists, or refuse names starting with `-`, `+` or `^`.

### U6-adv-7 IPv4-mapped IPv6 pins bypass the unspecified/multicast/broadcast refusal
- Severity: **low**. src/allow.rs `validate_pin`.
- `address = "::ffff:0.0.0.0"`, `"::ffff:224.0.0.1"` and `"::ffff:255.255.255.255"` load and a connection is attempted; the plain IPv4 forms are refused. This machine has no IPv6, so where the connection would land was not observed. Separately, `host = "0.0.0.0"` loads and reached a loopback listener (the documented rule covers only `address`).
- Fix: apply `to_canonical()` before the checks, and check IP hosts too.

### U6-adv-8 Allow-list load errors print raw control characters, and echo a numeric credential
- Severity: **low**. src/allow.rs `validate_host` and `parse_error`.
- `host = "\u001b[2J/x"`, an unknown key or an unknown protocol with an escape prints a raw ESC to stderr. `password_env = 48151623` prints "invalid type: integer `48151623`"; T13 says a credential written there is refused without being echoed.
- Fix: strip control characters from every load error; for type errors print only position and expected type.

### U6-adv-9 Bidi and format characters survive redaction
- Severity: **info**. `aegisq-core/src/finding.rs:289` removes only `is_control()`.
- An SSH banner or SMTP/LDAP text with U+202E, U+2066 or U+2028 reaches stderr, JSON and the audit log unchanged (`s_bidi`, `s_bidierr`, `r_smtp_esc`, `r_ldap_diag`).

### U6-adv-10 SSH KEX names are matched by substring
- Severity: **info**. A server offering only `notmlkem768,x-kyber-sidh-broken` is reported hybrid, "No action" (`s_fakepq`). An SSH server can claim any name in any case, since no key exchange is completed.

## Questions answered
- Contact with a host or port not listed: not achieved (`0.0.0.0` and mapped pins are entries the author wrote; U6-adv-7).
- Bytes it must not send: none seen. The SSH servers got only the banner, the proxy only the documented messages, and after late-injected plaintext the STARTTLS servers got only ClientHellos.
- Hang beyond budget: yes, U6-adv-2 (no limit seen) and U6-adv-4.
- Unbounded memory: no; peak 29 MB. Panic: none.
- SOCKS credentials: only by echo, U6-adv-5.
- Content injection: yes, terminal and Markdown (U6-adv-3). All JSON, SARIF and CBOM files written still parse as JSON (the inputs were the hostile cases above).
- False safe conclusion: yes, U6-adv-1. TLS 1.0 support was never reported "not accepted" when the server accepted it.
- Certificate without its key: rejected (`BadSignature`), nothing recorded.

## Considered and rejected
- TLS: HelloRetryRequest for the offered group and for an unoffered group, fatal alert, random bytes, immediate close, floods of HelloRequest/CCS/warning alerts, oversized handshake message, 80 KB certificate name, 151-certificate chain, malformed chain certificates, HTTP reply, byte drip: clean errors or correct reports.
- Another party's certificate in the chain is recorded, but labelled "chain certificate" and "recorded as presented".
- Legacy: ServerHello split over two records, warning alert before it, RC4 suite, TLS 1.2 version, drip: "not determined" with a warning. SSL 3.0 reply: "not accepted", as documented.
- SSH: 5,000-byte pre-banner line, 40 pre-banner lines, 400-byte banner, lengths 0xffffffff and 65536, overlong name-list, newline in a name, quotes and markup in names, 8,000-name lists (1.0 s, 21 MB), 15,000 KEX names (0.2 s): bounded.
- SMTP: endless multi-line, 100 KB line, coalesced injection, mixed codes, bare CR, STARTTLS only on the first line: refused.
- LDAP: 4- and 8-byte huge lengths, indefinite length, inner overrun, deep nesting, trailing byte, wrong message ID: refused.
- PostgreSQL: `S` + extra bytes, `N`, `E` + 70 KB, junk: refused. `S` before the request is accepted, then normal TLS follows; harmless.
- Data injected 0.1 s after the go-ahead goes to rustls and fails; documented in starttls/mod.rs.
- SOCKS5: unoffered method, version 4, 0xff, bad auth version or status, 255-byte and empty domain, unknown ATYP, non-zero RSV, unassigned REP, early replies, early close: handled as documented.
- Allow-list: `127.0.0.1.`, `127.1`, `0x7f.1`, `127.0.0.0x1`, full-width digits, `#` suffix: refused.
- `username_env` can name any environment variable, so a hostile allow-list author could send a secret to their own proxy; the allow-list is declared trusted.

## Not checked
- IPv6 connections; a real resolver returning several addresses; DNS search domains; Windows and macOS.
- A second HelloRetryRequest on one connection (my script's second reply was malformed), 0-RTT, resumption.
- SARIF and CBOM validity against their schemas under hostile input; `aegisq scan` with a hostile certificate.
- `fuzz.rs` in full, all unit tests; no fuzzing, no source patch or fix was built or tested.
- rustls, AWS-LC and x509-parser internals.
