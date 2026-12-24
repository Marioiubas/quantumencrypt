# U6-adv: network probe, adversary role (pin 4cfb9218338a)

## 1. Role, reading, limits
Attack role only, blind: no old findings, RESPONSE.md or other report was opened. Reviewer and author are AI models, possibly of the same family.
Read in full, tests included: lib.rs, tls.rs, tls12.rs, legacy.rs, mask.rs, socks.rs, ssh.rs, starttls/{mod,smtp,postgres}.rs, CLI cmd/probe.rs. All code outside the tests, but not every test: allow.rs, starttls/ldap.rs. In part: fuzz.rs (first 150 lines), discovery material.rs and protocols.rs (only what the probe calls), docs/ALLOWLIST.md, THREAT_MODEL T8/T14/T16/T34.
All servers ran on loopback and are stopped. The DNS test ran in its own network namespace. No source was changed and nothing was built.

SHA-256 (from sha256sum, paths below crates/aegisq-probe):
    190d35c82bb2c9e73c810bb27a0c4c048b6f1a8acbdfd598bfcc5e7f1983a9d9  src/fuzz.rs
    ed31205e4de61dadfcfb7ae59c28e1205f891288dba05ec8dc780fce934c64d3  src/ssh.rs
    064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028  src/allow.rs
    5179da3d1c7f07f02f041afccaa9b817ae6e06025d8936d05f6378ff72845f8f  src/legacy.rs
    bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122  src/starttls/postgres.rs
    3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b  src/starttls/mod.rs
    612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226  src/starttls/ldap.rs
    c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a  src/starttls/smtp.rs
    be4ff7601b1d36460b8507646a2a848d31583895b3ecf5b795e83d10681c62f6  src/lib.rs
    374841c2d83b28ed35fee960f2564dc9cc3576be617b8406e64e978dc86f7352  src/tls12.rs
    02bd29255a68de78b1e8ec8a182aee5090a90a7179d5de6e0aa641b0d70de370  src/mask.rs
    7a0b979bd285191e4d3ba5de6609aec630386f23d15a9f3a1879460c43085ab0  src/tls.rs
    6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28  src/socks.rs
    baf84462d05eee0d95f34827848899b917b148cf18e30c37ebc9cb76e427e104  crates/aegisq-cli/src/cmd/probe.rs

## 2. Verdict per path
- lib.rs: **changes requested** (U6-adv-1, -2, -3; also -4, -5, -7)
- ssh.rs: **changes requested** (U6-adv-2)
- legacy.rs: **changes requested** (U6-adv-3)
- allow.rs, tls.rs, tls12.rs, mask.rs, socks.rs, starttls/{mod,smtp,ldap,postgres}.rs, cmd/probe.rs: no attack of medium or higher found in them; approved from the attack role only.

## 3. Findings
W = S/work/U6-adv. Servers: `ssh_srv.py PORT CASE`, `tls_srv.py PORT CASE [pg]` (TLS 1.3 written in Python, takes only X25519MLKEM768), `socks_srv.py`, `st_srv.py`, `dns_srv.py`. `run.sh PROTO PORT NAME` writes the allow-list and runs `aegisq-pin probe --allow-list NAME.toml --timeout 2 --fail-on ${F:-low} --json ...`.

### U6-adv-1 (high): a presented certificate that cannot be parsed vanishes without a trace
lib.rs, `tls_findings`, the loop over `p.chain` that calls `material::scan_der`; that function returns `read_der(..).findings` and drops `unread` (crates/aegisq-discovery/src/material.rs:439).
- `python3 tls_srv.py 40044 badleaf`, then `./run.sh tls 40044 badleaf`: the handshake completes with a P-256 leaf whose notBefore has one wrong character. Result: `--fail-on low` **exit 0**, `"warnings": []`, no certificate finding, target counted as ok. The control (`base`, same server, good date) reports the leaf as quantum-vulnerable, low.
- `tls_srv.py 40044 badca`, `F=medium ./run.sh tls 40044 tls_badca`: chain with an RSA-1024 CA with the same fault: exit 0, no warning. Control `goodca` (date intact): critical "certificate Weak CA", exit 1. `junkca` (5 bytes that are no certificate): silent, too.
- Expected: a warning, and a finding or note that certificate i of n was not read. The only trace is "certificate 0 of 2" in the evidence of the other certificate, and none at all when the leaf is the one lost.
- Refutation tried: `aegisq scan` on the same CA file says INCOMPLETE and trips the gate (exit 1), so the project itself treats this as uncertainty. OpenSSL still prints the certificate and its 1024-bit key. rustls accepts it because it checks only the key and the signature here. Argument for medium: such a certificate is malformed, and a client that validates would refuse it. I found no naturally issued certificate that triggers it.
- Fix: return the unread count from discovery to the probe; warn and add a finding of status unknown per certificate not read or read in part.

### U6-adv-2 (medium): a server that offers SSH protocol 1 is reported clean
ssh.rs `read_banner` accepts `SSH-1.99-`; lib.rs `ssh_findings` never looks at it. By RFC 4253 section 5.1 that version means that the server also supports older protocol versions.
- `ssh_srv.py 40022 v199` (banner `SSH-1.99-Cisco-1.25`, hybrid KEX, ML-DSA host key), `./run.sh ssh 40022 v199`: `--fail-on low` exit 0, no warning, every finding info, recommendation "No action".
- Refutation tried: the banner is quoted inside a note in the JSON, but nothing says what it means, and no document I read says that SSH-1 is not tested. The ML-DSA host key only serves to reach exit 0 at `low`; with Ed25519 the omission is the same.
- Fix: a protocol finding with weak version SSH-1 for `SSH-1.99-`, and for the refused `SSH-1.x`.

### U6-adv-3 (medium): a ServerHello for SSL 3.0 is thrown away and read as "not accepted"
legacy.rs `server_hello` (`version < offer.version`), lib.rs `legacy_note`.
- `tls_srv.py 40044 ssl3` answers the three fixed ClientHellos with an SSL 3.0 ServerHello choosing RC4-SHA. `F=medium ./run.sh tls 40044 tls_ssl3`: exit 0, no warning, and the note says only "TLS 1.0 and TLS 1.1 are not accepted". Same priorities as the clean control `base`.
- `ssl3only` (SSL 3.0 to everything): no finding, exit 0 at `low`, one warning, "no TLS 1.2 or 1.3 handshake succeeded", which does not mention SSL 3.0.
- Refutation tried: THREAT_MODEL T16 says "SSLv3 is not tested" and that a lower version is "not accepted". That excuses not asking. Here the probe holds the proof and discards it, and the user's report says neither. Argument for low: that documented limit, and SSL 3.0 without TLS 1.0 is rare.
- Fix: on a ServerHello for SSL 3.0 (0x0300), report SSLv3 as an accepted weak version, and keep the reason in the note.

### U6-adv-4 (low): STARTTLS, untested TLS 1.0/1.1 does not count as classical
lib.rs `tls_findings` / `with_legacy`. `tls_srv.py 40044 old10 pg` (PostgreSQL SSLRequest, hybrid only, takes TLS 1.0 with 3DES): `F=medium` exit 0, no warning, key exchange `hybrid-pq`, info. The same server as plain `tls` gives critical, exit 1. The gap is documented (ALLOWLIST.md, README, a note on the finding), hence low; but the rule "unknown is not no" that applies to `tls` targets is not applied, and no warning is printed.
Fix: run the same two ClientHellos after STARTTLS, or set `classical_offered` and warn.

### U6-adv-5 (low): classifying a hostile KEXINIT is outside the time budget
lib.rs `ssh_findings`, protocols.rs `emit_list`. `ssh_srv.py 40022 many` sends 60 kB of host key names `rsa1000,rsa1001,...`: 7,500 findings, about 5 s of CPU for one run with `--timeout 1` (budget 4 s), 11 MB JSON and 18 MB CBOM. Memory stayed at 35 MB, and the 64 KiB packet cap bounds the cost per target. Contradicts "each target's whole probe must finish within four of these" for such a server.
Fix: cap the names or findings per list, with an uncertainty record for the rest.

### U6-adv-6 (low): the resolver's search list can lead to another name
lib.rs `Lookup::resolve` passes the name without a final dot. In a private namespace (`unshare -mn bash dns_ns.sh`) with `search corp.test`, `gw.bank.example` got NXDOMAIN and the probe then contacted 127.0.0.9, the address of `gw.bank.example.corp.test`, which is not on the list. T34 accepts trust in the system's resolver for the name itself, not for another name, and the address is recorded; hence low.
Fix: append `.` to names with more than one label, or document it.

### U6-adv-7 (low): a proxy password of digits can come back as a key size
lib.rs `Said::clean_finding` leaves `algorithm` alone. With password `31415926`, a server behind the proxy that offers the host key name `rsa31415926` gets `RSA-31415926` into the text, JSON, SARIF, Markdown and CBOM outputs (`socks_srv.py`, case `ssh`). ALLOWLIST.md says an algorithm name that echoes a credential is masked. Needs a digits-only secret and a hostile peer that already knows it.

### U6-adv-8 (info)
- A stalled SSH server gives the warning "Resource temporarily unavailable (os error 11)" instead of a timeout (ssh.rs `SshError::Io`).
- SSH MAC `none` is only "Unrecognised algorithm name" (low), while cipher `none` is critical.

## 4. What held
- Weak SSH names: RC4, DES, 3DES, Blowfish, CAST, IDEA, cipher none, group1, rsa1024, DSA, HMAC-MD5 are critical; unknown names give an unknown finding.
- Allow-list: other port, other protocol, `[::ffff:127.0.0.1]` on another port and a `user@host` trick all exit 2, and the listener on the unlisted port saw no contact, also with ALL_PROXY and HTTPS_PROXY set. Of two DNS addresses only the first was contacted. `0.0.0.0` and `::ffff:0.0.0.0` answers were refused. The SOCKS CONNECT carried exactly the listed address and port.
- Time and memory: stalled TLS stopped at 8 s with `--timeout 2`; SSH trickle at 2 s; SOCKS reply trickle at 2 s; floods of SSH lines, SMTP lines, ChangeCipherSpec, alerts, empty records and a 16 MB handshake length, and an 8 kB+ LDAP length, all ended at once with a warning. A 171-certificate chain took 0.13 s.
- Output text: ESC, BEL, C1, bidi and U+2028 in the SSH banner, certificate names, SMTP and LDAP texts were replaced in the outputs checked. Tokens were masked. Proxy credentials echoed in banner, KEX names, SMTP and LDAP texts were masked, any case.
  `password=...` in a certificate subject is printed: `safe_identifier` documents that only known tokens are masked there.
- Sent bytes: 9 connections for `tls`, 7 for STARTTLS, 1 for SSH. After a completed handshake the server saw only ChangeCipherSpec, Finished and close_notify; no client certificate, no application data. Data injected with the SMTP go-ahead was refused.

Not checked: rustls, AWS-LC and x509-parser internals; IPv6 on the wire; Windows and macOS; a proxy with a DNS name; groups and suites outside the probe's fixed lists (documented as untested); a trickling SMTP greeting (my script sent an invalid line; read_message has the deadline in code).
