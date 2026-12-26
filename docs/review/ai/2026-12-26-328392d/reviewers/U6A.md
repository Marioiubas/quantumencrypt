# U6A: probe (unit U6) and data policy (unit U10: engine, format, replay, lint, policy_test)

> AI review, one reviewer of several. No human reviewed anything recorded here. Reviewer and author are AI models, possibly of the same family, and can share blind spots. A clean result is not proof of security. Where reviewers differ, the summary of the lead decides.

Role: independent reviewer. This is an AI review; no human reviewed anything here. Candidate 328392d ("new") compared with cfbac69 ("old"), with the two release builds. All servers were on 127.0.0.1. No source copy was built and no unit test was run: every result comes from the built programs, unless it says "by reading".

## Read

| File (under `crates/`) | SHA-256 | Read |
|---|---|---|
| `aegisq-probe/src/lib.rs` | `ded4a986280432806c024bc9704a413621dcbbaef50b3d19d94ee66eef95ca56` | all code; tests not |
| `aegisq-probe/src/tls.rs` | `4007d3e3a67cc6346994ac08745743f4862f4a5ce2dfe5dc4e6e4fec41546a97` | all code |
| `aegisq-probe/src/ssh.rs` | `8bf57ef2bcf4e44a57a5792a840e82350cc9db14baaa3271e4af46fa4ed790f4` | all code; tests not |
| `aegisq-probe/src/legacy.rs` | `31e4aa3dbb79b74bb1a6dabc2e6d175cce429f40bcbfc2e085358b9126461c94` | all code; tests not |
| `aegisq-probe/src/tls12.rs` | `e0115714d9b402308f1e52ae0b33ad96dab14365aaec00b95051c9636a055e7b` | whole |
| `aegisq-cli/src/cmd/probe.rs` (ungated) | `da18a4136f9c23654d7b0d2c35a62222b7d4c967b3dfd7957dd71dee1ae8029c` | whole |
| `aegisq-policy/src/data/engine.rs` | `b79e916f03c89eca68ed111731cc4911831a8a0e0e798468cea7e03bef3fc3fb` | all changes; lines 340-500 and 1286-2464; the rest not |
| `aegisq-policy/src/data/format.rs` | `b9dcdb21e1a1b007d9d660554da639f22e2602564ba83309ef8d4ac568ba5665` | all changes; lines 925-1015; the rest not |
| `aegisq-policy/src/data/replay.rs` | `e5dfcd5595a43c22eb93ffd2e66b51e9a11a85f3963ff5b84ccabece57cd67ea` | whole but for about 15 lines |
| `aegisq-policy/src/data/lint.rs` (ungated) | `dc0fd10a9561f76a501eae79e7cc3e3bb5346d89e316d2ad98aaaa3cda0246c6` | whole |
| `aegisq-cli/src/cmd/policy_test.rs` | `23e6ffdc7a36515a6536656c42901ff8d149aa8523ca0b7b819b9e855cfae0db` | whole |

## Phase 1 findings

### U6A-1, low, NEW: a server with TLS 1.0 or 1.1 only is never asked for its second certificate, and is "complete"
`aegisq-probe/src/tls.rs:549-550` (`other_key`), text in `aegisq-cli/src/cmd/probe.rs:113` (scope statement).

The question for the other kind of key is asked only when an answer of TLS 1.2 or 1.3 showed one kind. When the server has only TLS 1.0 or 1.1, there is no such answer, so no question is asked and no gap is counted. The certificate of the old handshake is now read, which makes the result complete.

- Input: `openssl s_server -cert e.pem -key e.key -dcert w.pem -dkey w.key -cipher DEFAULT@SECLEVEL=0 -tls1`; `e` is ECDSA P-256, `w` is RSA-1024 signed with SHA-1. Protocol `tls`.
- Control: `openssl s_client -tls1 -cipher ECDHE-RSA-AES128-SHA:@SECLEVEL=0` gets `CN = w.test`, 1024 bit.
- Observed: `probe --fail-on-incomplete`: 9 connections, only ECDSA-P256, `complete: true`, exit 0. Old: `complete: false`, exit 1. The same (complete, only ECDSA) with `-tls1_1` and with both versions.
- Expected: a gap, or the question. The scope statement promises "one more question for the kind of key ... that no answer in TLS 1.2 and 1.3 showed". Here neither kind was shown there, and no question was asked.
- Refutation tried: with `--fail-on critical` the exit status is still 1, through the finding(s) for the old handshake. So a gate at that level does not pass. That, and the rarity of such a server, make it low.
- Fix: count the kinds of the TLS 1.0 and 1.1 answers too, and when they show one kind only, ask or record a gap. At the least, say so in the scope statement.
- List **B** (or a small code change).

### U6A-2, low, NEW: `protocol_version` in answer to the second TLS 1.2 question is taken as "no other certificate"
`aegisq-probe/src/tls.rs:554-564`, the arm `_ => {}`.

After TLS 1.2 was accepted, alert 70 to the second TLS 1.2 ClientHello becomes the verdict "not accepted" and falls through without a gap. That alert is not one of those that `says_none` lists. It contradicts the first answer, so nothing was determined. The same alert to the TLS 1.3 question does give a gap.

- Input: a relay before a server with TLS 1.2 only and the two certificates above. It passes connections 1 to 9 and answers connection 10 with `15 03 03 00 02 02 46`.
- Observed: `--fail-on critical --fail-on-incomplete` exits **0**, `complete: true`, only ECDSA-P256. Control without the relay's answer: RSA-1024 is reported, exit 1. Alerts 47, 80, 112 and 0, a closed connection, silence and garbage, given to both questions of a server with TLS 1.3, are all incomplete, as they should be.
- Contrived: it needs a server or balancer that refuses the version for this one hello.
- Fix: turn the arm for a refused version into a gap, unless `none` is true.
- List **B** (one line of code).

### U6A-3, info, NEW: the threat model gives the old number of connections
`docs/THREAT_MODEL.md:44` (T13) says "about nine sequential connections (six handshakes and three fixed ClientHellos...)" for `tls` and about seven for STARTTLS; line 65 (T34) says about nine. Measured: 9 to 11 for `tls`, and 8 for SMTP STARTTLS with two certificates (by reading 7 to 9). T8, ALLOWLIST.md and ARCHITECTURE.md have the new numbers. `probe --help` gives no number. Fix: correct T13 and T34. List **B**.

### U6A-4, info: the text of `require-met-by-unknown` is too wide when `require` has two keys
`aegisq-policy/src/data/lint.rs:634`. It says that a lapsed declaration "meets it, whatever it declared". With `require = { retention = ["unknown"], jurisdictions = ["eu"] }` a lapsed declaration does not meet the rule, because its jurisdictions do not count (by reading; the warning itself was run). It is true of the key that it names. List **B**.

### U6A-5, info: a deny is a tightening whatever else changed
`aegisq-policy/src/data/replay.rs:269` (`nothing_weaker`). When the new outcome is `deny`, only the categories are compared. A lower mode, or a new waiver, is then called a tightening: fail-closed/allow to transform/deny gives `tightening`, exit 0. The module comment states this rule, and the case itself is denied, so it is no fault of the gate. But a lower mode counts for other requests, and lost categories are compared for just that reason. List **B**: name it in the comment, or compare the mode too.

No high or medium finding.

## Verdict

| File | Verdict |
|---|---|
| probe `lib.rs`, `ssh.rs`, `legacy.rs`, `tls12.rs` | approved |
| probe `tls.rs` | approved, with U6A-1 and U6A-2 low |
| `engine.rs`, `format.rs` | approved for the changes and what they touch |
| `replay.rs` | approved |
| `lint.rs`, `policy_test.rs`, `cmd/probe.rs` (ungated) | no blocking finding; U6A-1 (scope text) and U6A-4 |

## Phase 2: old findings

| Id | Result | What I ran |
|---|---|---|
| U68A-1 | **fixed** | Original: RSA-1024 shown to TLS 1.2 only. Old: only ECDSA. New: both, 9 connections. Variation: connection 7 cut after its certificate: both still reported |
| PB-3 | **fixed**, but U6A-1 for TLS 1.0/1.1 only | Original: `-dcert` RSA-1024 with SHA-1. Old: ECDSA only. New: both, exit 1. Variations: STARTTLS (SMTP) with TLS 1.2 and 1.3 and with 1.3 only, Ed25519 + RSA, a server with P-521 as its only group, a client certificate demanded in 1.2 and in 1.3: both every time |
| U68A-3 | **fixed** | Go server, TLS 1.2, `RequireAnyClientCert`, 60 runs each. Old: 13 (ECDSA) and 7 (RSA) incomplete. New: 0 and 0 |
| U68A-5 | **partly** | TLS 1.2 cut after its certificate: old lost it, new reports RSA-1024. Original (TLS 1.3, connection 3 cut after 4 records): RSA-1024 is still not reported. The run is incomplete, exit 1, and the false sentence "no handshake got that far" did not appear in any new run. What remains is a known limit |
| U1B-1, probe part | **fixed** | Certificate subject with U+3000 and U+00A0 before `root:pw@tcp(`: old exit 101 (panic), new exit 0. Variations: `@unix(`, STARTTLS, SSH banner and SSH algorithm names, five formats |
| U10A-1 = U10B-3 | **fixed** | Original: "overridden: flow f" is back. Variation: a `warn` flow in observe mode |
| U10A-2 | **fixed** (as a warning) | `["eu"]` against `["eu","us"]`: `more-jurisdictions`. Exact match: none. 12 destinations: 8 named "and 4 more" |
| U10A-3 | **fixed** (as a warning) | `retention` and, as variation, `training_use`. `require-never-met` still stands beside it |
| U10A-4 | **fixed** | Another `--as-of`: a note. Same date: none |
| U10A-5 | **fixed** | Original with `allow`, variation with `warn` at the target: `ok` no longer listed |
| U10B-1 | **fixed** | Original fail-closed, and observe: old "tightening", exit 0; new "changed", exit 1 |
| U10B-2 | **fixed** | Requests without a project, with `env` only, with `other` and `pay`, 78 random org files with 1 to 3 scopes: old looser in 23 + 23 comparisons, new in none of 312 |
| U10B-4 | **fixed** | Original `allow` to `warn`, variation `allow` to `deny`: old exit 0, new "changed", exit 1 |
| AX, data-policy part | nothing open | It had no finding for this part |

## Checked and found sound

**Probe**
- Connections: 9 to 11 for `tls`. Through a SOCKS5 proxy, 11 per target with and without an address pin, and 0 direct. With a pin and no proxy, 11 to the pinned address. The new questions use the same path, address and time budget as the others (by reading).
- Time per target, `--timeout 1`: never answers 4.0 s (4 connections); a byte every 0.1 s 2.6 s and less. With `--timeout 2`, silence on the last questions only: 4.1 s.
- Endless records (ChangeCipherSpec, 1-byte and empty handshake records, warning alerts, a 16 MB message), chains of 1 to 1000 certificates, endless SSH banner lines, an SSH packet of 2 GB, 5000 names: under 0.3 s each, incomplete unless the answer was whole.
- About 700 runs with the server's TLS 1.2 answer truncated or with changed bytes: no panic, none "complete".
- Escape codes, line breaks and bidirectional characters in certificate names, SSH banner and SSH names: raw in none of text, JSON, SARIF, CBOM, Markdown, nor on the terminal.

**Data policy**
- Generator with an oracle of my own (`work/U6A/gen.py`): random policies over all modes, outcomes, transforms with categories, `declassifies_to`, reroutes, waivers, limits, classes and categories. 3,300 pairs of baseline and new policy. Oracle fields: outcome, `would_be`, class, effective class, categories, mode, reroute target, obligations and the same for `would_be_effects`, waivers. Result: no weakening called a tightening or left out, but for the stated rule of U6A-5 (16 pairs, all with a new `deny`). The same generator on old, 800 pairs: 68 with lost categories or a new target, so it does find such faults.
- Exit status in every one of the 3,300 pairs agreed with the kind of change. By hand: `loosening` fails on loosening, changed and removed; `any` also on tightening. `added` fails neither, and a renamed case fails through `removed`.
- In `nothing_weaker` the effective class is not compared when a mode gets stricter: observe with a transform to fail-closed with the same transform plus `declassifies_to = "public"` is a tightening. I judge it right, since the data was sent unchanged before. The same change without the mode is "changed", exit 1.

## Not checked

- Unit tests were not run. IPv6, DNS, IMAP, LDAP and other STARTTLS protocols, Windows and macOS.
- `engine.rs` and `format.rs` outside the parts named above; `resolve.rs`, `flowset.rs`, `fixture.rs`.
- The generator has one part per case, no detectors, taint or drift, and one date. Reroutes are frequent in it, `transformable` denies less so.
- Hand-edited baselines only in four forms. A baseline without `class` or `categories` is not compared on them, without a note; the tool always writes them.

## Doubts

- An `added` case passes `--fail-on-change any`. The help says "when a decision changed", so this is consistent, but a reader may expect otherwise.
- In mode observe or warn, adding `declassifies_to` to a transform gives "no decision changed" (old and new), although the effective class after enforcement would be lower. Enforcement later is where it would count, and there the step from observe to fail-closed is called a tightening. Two changes in a row can so bring in a lower effective class without a "changed". I rate it as a doubt, not a finding, because each request is still treated more strictly than before.
