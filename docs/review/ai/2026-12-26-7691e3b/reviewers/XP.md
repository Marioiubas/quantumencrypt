# XP: adversary review of the probe and the data policy, candidate 7691e3b

## 1. Role and scope

I am an AI reviewer acting as an adversary. Reviewer and author may be the same family of model, so shared blind spots are possible. I give no approval: this report says what I tried to break, what broke and what held.

Disclosures:
- In the call that printed the brief I also ran `git log --oneline | head -3`, before I knew that log messages are off limits. I saw three subject lines (pinning the candidate; "Look for an imported name before a line is read closely"; "Simplify a test of the clock"). I opened no earlier review report.
- My random policy generator was built with default features, against the policy crate and not through the command line. The other tests used the built programs.
- The machine was shared and busy (load 6 to 12), so wall times are inflated.

| File (SHA-256 below) | Read |
|---|---|
| probe: allow, mask, tls, tls12, legacy, ssh, starttls/*; cli cmd/probe | full, tests excluded |
| probe: lib.rs | to about line 1420 |
| probe: socks.rs | to about line 300 of 428 |
| probe: fuzz.rs | not read |
| policy: engine.rs | full |
| policy: flowset.rs, replay.rs | all non-test logic (replay from line 60) |
| policy: resolve.rs | to about line 1700; the rest was only exercised by tests |
| policy: format.rs | 1500-2668; the struct section by search only |
| policy: fixture.rs | 190-810 |
| policy: lint.rs, mod.rs | not read; lint was run for time only |
| data-policy.md | sections 1 to 6.3 and the policy test section; the rest by search |

```
064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028  crates/aegisq-probe/src/allow.rs
ac45cd816588640a481bf2cbf645b2db3cbe7d481d6a3ad545c8bed17fc389c4  crates/aegisq-probe/src/fuzz.rs
6c0a764280566750a21c019909db9f51702b7f94b4bed4ecede7ae510bf21819  crates/aegisq-probe/src/legacy.rs
294f40fc406fa6e2ccf8e96d2a3cf0f2fdaa34421f72a3801bcdab50cfc761ca  crates/aegisq-probe/src/lib.rs
4b1ddd470e81654e3a925e5b863ae42ad24b8ac1864ba038b66eaab844883570  crates/aegisq-probe/src/mask.rs
6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28  crates/aegisq-probe/src/socks.rs
8bf57ef2bcf4e44a57a5792a840e82350cc9db14baaa3271e4af46fa4ed790f4  crates/aegisq-probe/src/ssh.rs
ff6f21cac66f9d6db685167eb059518191652e369f92867f2e7d051f232e2606  crates/aegisq-probe/src/tls.rs
e0115714d9b402308f1e52ae0b33ad96dab14365aaec00b95051c9636a055e7b  crates/aegisq-probe/src/tls12.rs
612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226  crates/aegisq-probe/src/starttls/ldap.rs
3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b  crates/aegisq-probe/src/starttls/mod.rs
bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122  crates/aegisq-probe/src/starttls/postgres.rs
c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a  crates/aegisq-probe/src/starttls/smtp.rs
79897885f2b99687615344b09b764a5a217fb43fb6d1bb8969ccdd328e033d0a  crates/aegisq-cli/src/cmd/probe.rs
b79e916f03c89eca68ed111731cc4911831a8a0e0e798468cea7e03bef3fc3fb  crates/aegisq-policy/src/data/engine.rs
8a242195baeec2a62947441cbcccd02c92a8738950558f4475e9b8e13929d977  crates/aegisq-policy/src/data/fixture.rs
2e5d6e05d74aef7390aeef7ed895ecfb9fe6c29c147c2705c61f6c8b4723aa6d  crates/aegisq-policy/src/data/flowset.rs
b9dcdb21e1a1b007d9d660554da639f22e2602564ba83309ef8d4ac568ba5665  crates/aegisq-policy/src/data/format.rs
dc0fd10a9561f76a501eae79e7cc3e3bb5346d89e316d2ad98aaaa3cda0246c6  crates/aegisq-policy/src/data/lint.rs
b4de3ce59da39526ecb0ad2e55b25c181b281242761a51c85114e8b0afae884a  crates/aegisq-policy/src/data/mod.rs
e5dfcd5595a43c22eb93ffd2e66b51e9a11a85f3963ff5b84ccabece57cd67ea  crates/aegisq-policy/src/data/replay.rs
66eec7c42f203d16fafcb1af5e8238425c93dc3ea7712ea46c0c2a0c57d37323  crates/aegisq-policy/src/data/resolve.rs
5a3724ff7034c0112dcd9634fd469e8bd88fead47fe1607d774fd2770650b09f  docs/design/data-policy.md
```

## 2. Findings

No high, medium or list A finding. Three of level info, all older than this candidate or (XP-1) not compared with it.

### XP-1 (info, list B): a weak certificate kept for TLS 1.0/1.1 clients only is not reported if the server also takes TLS 1.2/1.3
- Where: `crates/aegisq-probe/src/lib.rs` (the choice of the additional certificate question); the scope text is at `crates/aegisq-cli/src/cmd/probe.rs:114`.
- Input: a server with an EC and an RSA-1024 certificate for TLS 1.0/1.1 clients, and an EC and an RSA-2048 certificate for newer ones (`out/XP/probe/t10.py`, case "1.0 ec+weak rsa; modern ec+rsa2048").
- Observed: RSA-1024 is not in the findings and the coverage is complete.
- Why only info: the scope text says that for TLS 1.0/1.1 this question is asked only of a server that takes only these versions, and TLS 1.0 itself is reported critical, so `--fail-on` fails anyway. Not run with the old program.
- Fix, if wanted: none needed; the limit is written down.

### XP-2 (info, list B): a fixture that names an undeclared destination in `kill_switch` passes as if nothing were switched off
- Where: `crates/aegisq-policy/src/data/fixture.rs:717` checks only the syntax of the id. Older: the old program gives the same output.
- Input: `out/XP/pt/kx.toml` with `out/XP/pt/eo.toml`: destination `a`, `kill_switch=["aa"]`, `expect={outcome="allow"}`.
- Command: `aegisq-pin policy test --policy eo.toml kx.toml --as-of 2027-01-05`
- Observed: exit 0, "ok c: allow", and no note about `aa`. With `["a"]` the decision is a deny by `aegisq.kill-switch`.
- Why only info: a case that expects the kill switch to act fails visibly, and the coverage list says "not exercised: built-in aegisq.kill-switch". An undeclared id could also be meant.
- Fix, if wanted: a note for a `kill_switch` or `unreachable` id that the policy does not declare.

### XP-3 (info, list B): the SSH host key algorithm `null` is "Unrecognised algorithm name", low
- Where: `crates/aegisq-core/src/algorithm.rs:789`. Older: the old program gives the same.
- Input: a server whose host key list is only `null` (RFC 4462: no host key signature), otherwise modern (`out/XP/probe/t17.py`).
- Observed: `--fail-on medium` exits 0, coverage complete. `none` as host key or key exchange name is also "unrecognised"; `none` as cipher or MAC is reported critical.
- Why only info: rare, and the report says that it did not recognise the name; it claims nothing false.
- Fix, if wanted: name `null` and `none` in these two lists.

## 3. What held

### Probe
Times are with `--timeout` of 1 or 2 s. All servers were on localhost and their logs were compared with the output.
- Hangs and memory: 5 protocols x 20 hostile behaviours (silence, one byte at a time, endless records, alerts, banners, BER, resets) ended within about 4 x the timeout per target, at 13 MB. None was complete or clean. Eight silent targets took 32.4 s, which is the sum of the single times.
- Random damage: 644 runs with mutated server bytes (TLS with three certificate types, SSH) with the overflow-checked program: no panic, no exit code other than 1 under `--fail-on-incomplete`, longest 4.1 s.
- Weak protocol, certificate, name: TLS 1.0/1.1, RSA-512/1024, SHA-1 and MD5 signatures, weak intermediates, a second weak certificate, a weak certificate in only one version, SSH 1.99/1.5, and the usual weak SSH names were reported. Servers with DSA, NULL, anonymous or DHE-only suites gave a gap, never a clean result.
- Refusals: of the answers tried to a single hello, only alert 70 counts as "not accepted"; resets, other alerts, silence and garbage give a gap.
- Large certificates (up to 62 KB; 20,000 names; 5,000 extensions): at most 0.4 s and 16 MB.
- Text in output: escape and bidirectional characters from banners, algorithm names, certificates and STARTTLS replies were absent from all five formats, stderr and the audit log.
- Credentials: a proxy's credentials echoed in banners, algorithm names, certificates and STARTTLS replies were masked. Values changed by the peer (hex, base64, split by a control character) or parts under 8 characters can be shown; `mask.rs` says so in its header.
- Allow-list: only exact entries were contacted, 40 other spellings were not. A name is looked up once per target; two targets with the same name each look it up again. The resolver returning 0.0.0.0, multicast or broadcast led to no connection. If a name gives several addresses, one is used for all connections to that target. Through a proxy: one connection, never a direct one, credentials only after the proxy chose that method.
- STARTTLS: injected data, refusals, wrong LDAP ids, unexpected PostgreSQL bytes: gap in every case, and only the documented bytes were sent.

### Data policy
- Random model: 12 runs, 24,000 random orgs, 16,984 resolved projects (100,151 refused) and 960,000 evaluations of org against effective policy; 104,840 decisions differed. No looser outcome, `would_be`, mode or class, no lost category or transform, no credential, kill switch, unknown destination, drift, failed transform, reroute or deny violation.
  - My model also flagged a waiver named only in the effective decision (12 runs) and a lower effective class (2 cases). I read one waiver case and both class cases. The waiver was an org waiver for the mode that the project had raised, with the same deny. In the class cases the project turned `warn` into an enforcing mode, so the transform now acts. The outcome is the same or stricter in all; the other waiver cases I judged only by the automatic outcome comparison.
- 36 hand-written project files that try to loosen an org: all loosenings refused. Accepted were only the empty file, a different project name, `60m` for `1h` and a limit without the org's cap (the org's cap stays), a new category, and hiding a destination.
- Waivers: refused in a project file; in force on the first and last day only, not the day before or after; not for another project, no project or another case of the name; not for a class with `waivable=false`. A project resolved as `p1` does not get the waiver of `other` when the request claims to be `other`. A file that names itself `project="other"` does resolve; who may use a name is outside what the tool checks.
- Editing an effective policy by hand (mode, deny rule, waiver date) did not loosen the decision, or the file was refused (endpoint, review date).
- `--fail-on-change loosening`: 5,691 random pairs of org policies through the command line. All 1,307 pairs in which outcome, `would_be` or mode became weaker were counted as loosening.
- Time: the slowest input I found, a policy of 966 KB and fixtures of 1,003 KB (`out/XP/pt/slow-org.toml`, `slow-fix.toml`), used 43 to 66 s of processor time (64 to 141 s wall) and was then refused with exit 2 and nothing reported. The old program behaves the same (46 s). `docs/POLICY.md` line 319 states this bound as about a minute and a half on a busy machine, so I do not count it as a finding. Lint took at most 1.2 s.

### Not checked
IPv6 connections (none in the sandbox), real name servers (replaced by a preloaded stub), SCHANNEL or other real server products, the lint rules, separate waiver files, and the parts marked unread above.

## 4. Verdict per file

As an adversary I approve nothing. No file needs a change from this review.

| File | Result |
|---|---|
| probe: allow, mask, tls, tls12, legacy, ssh, starttls/*, cli cmd/probe | attacked, held; no change requested |
| probe: lib.rs | attacked, held; XP-1 (B); read in part |
| probe: socks.rs | attacked, held; read in part |
| probe: fuzz.rs | not reviewed |
| policy: engine, flowset, replay | attacked, held; no change requested |
| policy: resolve, format | attacked, held; read in part |
| policy: fixture | attacked, held; XP-2 (B); read in part |
| policy: lint, mod | not reviewed |
| data-policy.md | compared in part; no contradiction found |

No serious fault in third-party software was found, so there is no PRIVATE.md.
