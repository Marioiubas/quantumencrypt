# V11: policy rules, evidence, recognised names (98982a7)

This is an AI review. The author and the reviewers may share blind spots. The findings of phase 1 were written down before the old reports were opened.

| File | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-policy/src/rules.rs` | `091161aeadf6c4b4f1b051defb97602b0903d6c1de2eb47ae31c19854cb4da71` | **changes requested** (V11-1, V11-3, V11-4) |
| `crates/aegisq-policy/src/evidence.rs` | `e0950a1da37c2d9f519abe011c90f8954b09c39d0396259dd0af688c60ae0240` | **approved**, low and info open |
| `crates/aegisq-core/src/recognised.rs` | `0a0ba003192c48b49db62cac773314415eee068438a63957ce6796228c7f5e06` | **approved**, low open |
| `crates/aegisq-cli/src/cmd/policy.rs` (not gated) | `09f40871905e55ea61cc5af142bc17fd56dccd42cc6e1733f16ba1535b28980d` | changes requested (V11-2) |
| `examples/policies/nist-ir-8547.toml` (not gated) | `253507beb968b466eb9bb1851f31c048e0d78d3a75abad8fe441e3a30577f141` | changes requested (V11-5) |
| `examples/policies/cnsa-2.0.toml` (not gated) | `44245f6c40d7847aa7d4fa1165ef92b85ba46f8d44f7563d1f0a497c283d7c0c` | no finding of its own; V11-2 applies to every pack |

Read in full: `rules.rs`, `recognised.rs`, `evidence.rs` except a few lines of its tests, the cnsa and nist packs. Read in part: `cmd/policy.rs` (not lines 421 to 565, Markdown and SARIF output), the diff of `docs/POLICY.md`, the path checks of `config.rs`. The eu pack was run, not read in full.

## Findings

Inputs are in the work folder `w6/V11`. "Old" means that aegisq-pin does the same.

| ID | Severity | Place | Finding | Since |
|---|---|---|---|---|
| V11-1 | medium | `rules.rs:759-767`, `names_algorithm` 778 | A waiver for one algorithm of a certificate exempts its other algorithm | old; the new promise in POLICY.md is false |
| V11-2 | medium | `rules.rs` `PolicyCheck::new` (`passed`), `cmd/policy.rs:129, 180` | Weak assets that the CBOM reader left out do not stop the pass | old; the warning in the output is new |
| V11-3 | medium | `rules.rs` `hint` 860-880, `glob_set` 953 | `algorithm = ["SHA1"]` passes a report with SHA-1, without a hint | old |
| V11-4 | medium | `rules.rs:752, 764-767, 772-776` | Matching the recognised parts is not counted: 1.7 s became 28.5 s | **new** |
| V11-5 | medium | nist pack, `nist-sp800-131a-weak-key-establishment` and its header | DH-1024 and ECDH-P192 of unknown use pass today | rule is new, gap remains |
| V11-6 | low | `rules.rs:571` | Ordinary checks that took 1.0 s are refused now (exit 2) | **new** |
| V11-7 | low | nist pack, "Left out" | 3DES, DES, RC4 and MD5 never match, and the header does not say so | old |
| V11-8 | low | `cmd/policy.rs`, `evidence.rs:86` | A scan with `--exclude` passes and the output does not mention it | old |
| V11-9 | low | `recognised.rs:15-41` | OIDs of DES, 3DES, RC4, RC2 and PBE are not known | file is new |
| V11-10 | info | `cmd/policy.rs:146` | Age and subject of a report are shown, never checked | old |

### V11-1: a waiver for ECDSA hides an RSA-1024 key
Input: `tree/certs/mixed.pem`, a leaf with an RSA-1024 key, signed by a P-256 CA. Rules `w1.toml`: deny `status = ["classically-broken"]`, deny `algorithm = ["RSA-1024"]`, and a waive rule with `paths = ["certs/mixed.pem"]`, `match = { family = ["ecdsa"] }`.

`aegisq-6 policy check r.json --policy w1.toml` gives, for that certificate, `waived 2`:
`no-rsa1024 certificate leaf [waived by w-ecdsa]` and `no-weak certificate leaf [waived by w-ecdsa]`.
The other certificate in the tree still fails the run. With the mixed certificate as the only finding (as a CBOM, `t2.py`, "cert waive ecdsa") the exit status is 0.

Cause: `names_algorithm` asks for **any** algorithm of the certificate. `Parts` holds only what a name says beside itself, so for `RSA-1024` it is empty, and `all()` over nothing is true. POLICY.md: a waiver exempts a finding only if it names the algorithm "and everything else that is recognised in it". The test `a_waiver_covers_every_algorithm_of_a_finding` has no certificate.

Fix: require that each entry of `algorithms(f)` is named (`all`, and not empty), as well as its parts. Test: a certificate with two families, waived by each alone and by both.

### V11-2: what the reader left out does not stop the pass
Input: a CycloneDX 1.6 CBOM with one component `RSA-1024` and no `evidence.occurrences`, which is an optional field. Rule: deny `status = ["classically-broken"]`.
Result: exit 0, `"passed": true`, with the warning "not compared: 1 cryptographic asset(s) without evidence.occurrences". A certificate whose algorithm references name no component passes in the same way.

The output does say it, so this is not silent. But the reader knows that cryptographic assets were not evaluated, and the exit status is what a pipeline reads. A private key without an occurrence is kept as a finding. POLICY.md does not say that other assets are left out.
Fix: keep such assets as findings without a location, as private keys are; or treat "cryptographic assets not compared" like an incomplete scan (exit 1, `--allow-incomplete`).

### V11-3: another spelling of a known algorithm
Report `r.json` has SHA-1, 3DES and RSA-1024.

| `match.algorithm` | Exit | Hint |
|---|---|---|
| `["SHA-1"]`, `["rsa-1024"]` | 1 | |
| `["SHA1"]`, `["TripleDES"]`, `["DES-EDE3*"]`, `["RSA1024"]`, `["rsa_1024"]`, `["PBEWithMD5AndDES"]` | 0 | none |

The only trace is the general list "RULES THAT MATCHED NOTHING", which POLICY.md calls "usually the aim" for a deny rule. The names in findings are normalised now and the names in rules are not, so the same `SHA1` rule fails a CBOM that writes `SHA1` and passes AegisQ's own report. `identify` knows all these names; `hint` already calls it for another purpose.
Fix: when a pattern without wildcard is recognised under another name, give a hint with that name ("AegisQ writes this SHA-1"), or let a deny rule match the recognised name too. Never widen a waiver this way.

### V11-4: work that is not counted
`Looks` counts patterns and 10 steps per rule and finding. It does not count the walk over `parts`: family comparisons, look-ups of remembered names, and the exact names in `waives`.
Input: `perf4.py`. One TLS protocol with 300 suite names of twelve algorithms each, N occurrences, and 4,096 rules (314 kB).

| CBOM | Rules | aegisq-pin | aegisq-6 |
|---|---|---|---|
| 633 kB, N = 20,000 | `family = ["fn-dsa"]` | 1.7 s | **28.5 s** |
| 633 kB, N = 20,000 | `algorithm = ["zzI"]` | 2.3 s | **44.2 s** |
| 1,005 kB, N = 32,000 | `family = ["fn-dsa"]` | not run | 49.4 s |
| 617 kB, N = 20,000, one algorithm per name | `family = ["fn-dsa"]` | 1.3 s | 7.2 s |

Exit 0 each time, so the limit was not reached. The time grows with the number of occurrences, and the CBOM limits (32 MiB, 200,000 findings) allow several times more; by reasoning only, that is minutes. The comment at `MAX_STEPS` ("under a minute") and POLICY.md ("the work of matching patterns ... is counted") do not hold here. It takes thousands of rules, and the machine was shared, so the times are rough; the ratio is the point.
Fix: remember the answer per rule and per set of parts (all occurrences share one), or count a step for each part looked at.

### V11-5: the NIST pack and keys that are disallowed today
Input: a CBOM of another tool with one component; `--fail-on high --as-of 2026-12-25`.

| Component | Exit | Entries |
|---|---|---|
| `RSA-1024` | 1 | violation |
| `DH-1024`, `FFDH-1024`, `ECDH-P192`, `P-192` | **0** | pending only |
| `DSA-1024` | **0** | pending only |

The usage of every finding in such a CBOM is `unknown`. The signature rule includes `unknown`, the key-establishment rule does not. The header says: "SP 800-131A already disallows keys below 112 bits of security, and the rules for these are in force". Native scans of `sshd_config`, nginx, Java, Python and JavaScript gave a usage and did fail as they should.
DSA is left out with a reason (2048-bit DSA is accepted), but that reason does not cover the name `DSA-1024`.
Fix: add `unknown` to the usages of the second rule, and a rule for `DSA-1024`, or name both under "Left out".

### V11-6: the step limit refuses cheap checks
20,000 findings in 20,000 files and 600 rules like `**/vendorI/*.rs`: aegisq-pin decides in 1.0 s, aegisq-6 stops after 1.5 s with exit 2 ("more than 10000000000 steps"). The count is path length times pattern length, far more than `globset` needs for such patterns. It fails closed and says why. POLICY.md names 4,096 such rules as too many, not 600. Fix: a rate that fits the pattern, or a lower number in the text.

### V11-7 to V11-10
- **V11-7.** 3DES, DES, RC4, MD5 match no rule of the nist pack at 2036-01-01. "Left out" names the 112-bit symmetric standards and SHA-1 only. From memory, not checked here: SP 800-131A Rev. 2 also disallows three-key TDEA for encryption after 2023, so its use as a source for RSA alone looks selective.
- **V11-8.** `scan ex --exclude 'src/**' --exclude 'certs/**'`, then `policy check`: exit 0, no warning, although the excluded files hold MD5, 3DES and RSA-1024. `diff` has a use for `is_reduced`; `policy check` has none. Fix: a warning with the number of patterns.
- **V11-9.** Name `Cipher-A` with OID 1.2.840.113549.3.7 (3DES), .3.4 (RC4), .3.2 (RC2), 1.3.14.3.2.7 (DES), 1.2.840.113549.1.5.3 or 1.2.840.113549.1.12.1.3 (PBE): status `unknown`, no weak-crypto rule matches. It matters where a tool writes the OID as the name.
- **V11-10.** A report dated 2019 passes in 2026 without a word. Date and subject are in the output, and no document promises a check. A `--max-age` and an expected subject would help gates.

## Old findings

| Finding | Result | Checked with |
|---|---|---|
| U9b-1 | fixed | `aegisq.toml` or the scope missing: exit 2 with a pin (JSON; CBOM without a file), a warning without one. A CBOM scanned with a named file that lacks the scope still gives 0 with a warning; documented, accepted |
| U9b-2 | fixed | Origin missing or unknown: exit 2 with a pin; aegisq-pin gave 1 with a note |
| U9b-3 | fixed as asked | The warnings are in the JSON. See V11-2 for what they do not stop |
| U9b-4 | **partly** | Patterns are bounded. Parts are not (V11-4), and cheap checks are refused (V11-6) |
| U9b-5 | fixed | Contradicting status: exit 1. A wrong count: exit 0 with a warning, as answered; accepted |
| U9b-6 | fixed | `//`, `.` parts and `{src/,..}` give a hint; an empty scope is refused |
| PACKb-1 | fixed | `SHA1`, `AES128-GCM`, `MLDSA65`, `ML_KEM_768`, `DESede`, `arc4`: 0 before, 1 now |
| PACKb-2 | fixed | Skipjack, RIPEMD-128, Whirlpool, Tiger, Rainbow, SIKE fail the cnsa pack |
| PACKb-3 | **partly** | RSA-1024 fails today. DH-1024, P-192 and DSA-1024 of unknown use do not (V11-5) |
| PACKb-4 | accepted | The gap is named in the cnsa and nist headers |
| PACKb-5, 6 | text present | The words of the sources were not compared again |
| PACKb-7 | not checked | |

## What held
- `until` and `after` include their day; an expired waiver no longer applies. The date is UTC whatever `TZ` says. Dates with a time, `2026-02-30`, `2026-2-3` and unknown keys are refused.
- Unknown families, statuses, usages and assets are refused, never ignored.
- An empty scan and a scan with everything excluded are inconclusive, exit 1.
- Waivers for `SHA1withRSA` and for cipher suites of a CBOM need every part. A waiver by `rsa` alone does not exempt them.
- About 180 algorithm names against the cnsa pack at 2036-01-01: those that passed are in the suite, named under "Left out", or not recognised. The pack says that unrecognised names pass.

## Not checked
The packs against their source documents (no web use): dates, quotes, page numbers and versions are taken as written. The eu pack beyond two runs. AI rules (`ai` feature). SARIF and Markdown output. The author's tests were not run.

## Lead's check
V11-1 to V11-5 are confirmed. V11-1: a new RSA-1024 certificate signed by a P-256 CA, "waived 2", exit 0. V11-2: "passed", with a warning. V11-3: the rule `SHA1` passes and `SHA-1` fails on the same report. V11-4: 494 KB with 4,096 rules takes 33.8 s, 1.8 s before. V11-5: `RSA-1024` fails and `DH-1024` passes with `--fail-on high`.
V11-2 and V8-3 have one cause; one fix can close both.
