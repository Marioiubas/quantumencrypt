# U9-adv: adversary (G-SEC), policy rules and aegisq.toml

Commit 63ed818. Experiments ran on `$S/bin/aegisq-all` (SHA-256 62a088c2d2d97397f4a9b855ee6f092903a076877f7a74a53255eb5cf47756a2).
Minimal inputs: `$S/work/U9-adv/keep/`.

## Read
| File | SHA-256 | Lines read |
|---|---|---|
| crates/aegisq-policy/src/rules.rs | 43396454a855e26302103fd9753b096d69e9ce5d4e2d9a92859901846dee4a75 | all 1543 |
| crates/aegisq-policy/src/config.rs | d665e0e4d609106ed00f6fca5586c4d14b4ca08aa9cb617119067ae8cf185d6c | all 275 |
| docs/POLICY.md | 2ba7797563c5936cc00e21fad6c56866097ef3085fac76253153b27dd2b207e3 | all 258 |
| docs/CLI.md | 485bc0f6ffd65f279c461673c3f73b95d618213a018e4a23dc68389f68f5b500 | 1-339 (includes scan, diff, policy check) |
| crates/aegisq-report/src/cbom_in.rs | cf3a15ccc83c68121fafc6587238a24e7409e872d1e93b130089966b2b1c6423 | 40-699, supporting |
| crates/aegisq-cli/src/cmd/policy.rs | a3fe546b3589e03e2dc403b3266b69f20f12bfa41d3487b75faedeacdd45a30e | 1-262, supporting |
| crates/aegisq-discovery/src/suppress.rs | 2b46f51e590157ea60051a512a8ac6c8dad369257714bb5420ba2a0ca84c5deb | 1-165, supporting |
| policy risk.rs 1-330; cli cmd/scan.rs 150-465, cmd/mod.rs 60-312; report diff.rs 140-170 | not hashed | parts, supporting |

## Verdicts
| Path | Verdict | Reason |
|---|---|---|
| crates/aegisq-policy/src/rules.rs | CHANGES REQUESTED | No waiver or suppression cleared a private-key finding, but a pinned rule file is loosened by scope names from the scanned tree (-1) |
| crates/aegisq-policy/src/config.rs | CHANGES REQUESTED | Source of -1; the number of scopes is unbounded, so the 6ee797e bound does not stop a hang (-5) |

## Findings

### U9-adv-1 A pull request loosens a SHA-256-pinned rule file through `[[scope]]` in its own aegisq.toml
Severity: medium. rules.rs:511 (scope match), config.rs:208 (first matching scope wins), cli cmd/mod.rs `load_policy` (auto-load); docs/POLICY.md:29, docs/THREAT_MODEL.md:18.
Input: `archive/a.py` generates an RSA-2048 key. Pinned rules (`keep/scoped.toml`): deny rsa in scope `Archive*`; deny rsa everywhere; waive scope `Legacy SSH`.
- Honest aegisq.toml (`Archive protection` = `archive/**`): exit 1, 2 violations.
- The PR puts `[[scope]] name="Legacy SSH" paths=["**"]` first. Same rule file, `--policy-sha256` matches: **exit 0**, 0 violations, 1 waived. The `Archive*` rule no longer matches and nothing says so.
Expected: POLICY.md says to pin the rules "so a pull request cannot loosen the rules it is checked against"; THREAT_MODEL.md:18 says aegisq.toml files "change priorities, not behaviour". Neither holds for rules with `scope`. A private key stays a violation.
Verified: reproduced. With `scan --config good.toml`, a file outside the tree, the check exits 1 again.
Fix: record in the report whether the policy was auto-loaded, and its SHA-256; in `policy check`, refuse or warn when a rule uses `scope` and the policy came from the scanned tree. Correct both documents: scoped rules need `--config` as well as the pin.

### U9-adv-2 A private-key component without occurrences passes the gate, in one form with no message
Severity: medium. cbom_in.rs:486-499 (`exact`), 569 (`best_effort`).
- `keep/c1.json`: a foreign CBOM whose only component is a `private-key` with no `evidence.occurrences` (optional in CycloneDX 1.6). Exit 0. stderr says "1 cryptographic asset(s) without evidence.occurrences", not that it is a private key.
- `keep/c17.json`: the same component in a CBOM where other components have `aegisq:occurrenceIdentity`. Exit 0, stderr **empty**, nothing on stdout: line 497 adds 0. `keep/c11.json` (AegisQ's own key component without its evidence and identity) behaves the same.
Expected: POLICY.md:22 "A private-key component in any CBOM is a private-key finding"; T27 "so it is always a policy violation".
Verified: reproduced. c17 needs a merged or edited CBOM; c1 is a valid foreign CBOM.
Fix: in both readers, emit one finding with no location for a private-key component that has no occurrences. Count occurrence-less assets in the notes of `exact`.

### U9-adv-3 `policy check` passes an incomplete scan without saying so
Severity: medium. cli cmd/policy.rs:85-143; the snapshot it evaluates does not carry the report's `coverage`.
Input: `vendor/vendor/k.pem` (a PEM private key) beside `a.py`; also dist, build, target, node_modules, .venv, .tox. `scan --fail-on critical` exits 1 (incomplete). The documented pipeline, `scan --json r.json` then `policy check` with an empty rule file: **exit 0**, stderr empty, no mention in the output, although r.json has `coverage.complete = false`.
Expected: SECURITY_INVARIANTS D-1 "An incomplete scan is never a pass" (its evidence covers `scan` only). POLICY.md says a pass covers what the scan found, but not that this report was marked inconclusive.
Verified: reproduced. A developer hides a key by moving it to `dist/`.
Fix: read `coverage`; exit 1 when it is incomplete unless a flag allows it, and say so in every format. At minimum, a stderr note.

### U9-adv-4 A 0.9 MB CBOM exhausts memory
Severity: medium (availability). cbom_in.rs:525, 575: `asset.clone()` per occurrence.
Input: one certificate component whose name, subject, issuer, dates and format are each 1024 four-byte characters, and `"occurrences":[{},{},...]`. Generator is described here; the files were not kept.
| Occurrences | File | Peak memory |
|---|---|---|
| 10,000 | 55 KB | 229 MB |
| 50,000 | 175 KB | 1077 MB |
| 300,000 | 925 KB | aborted under a 6 GB limit (signal 6, "memory allocation of 301989888 bytes failed") |
About 21 KB per 3-byte occurrence, so the 32 MiB cap does not bound memory. It never passes, but it is a crash, not exit 2.
Verified: reproduced with `policy check`. `diff` uses the same reader (reasoned, not run).
Fix: cap total occurrences or retained bytes with an exit-2 error, or share the asset (`Arc`).

### U9-adv-5 The number of scopes in aegisq.toml is unbounded; findings x scopes hangs `scan`
Severity: medium (availability; the file is auto-loaded from the scanned tree). config.rs:184-215; risk.rs:125, 177 (two linear searches per finding).
Input: `a.py` with repeated `hashlib.md5` lines, and N scopes `paths=['*x<i>?']` (`keep/scopes5000.toml`).
| Scopes | aegisq.toml | Findings | Time |
|---|---|---|---|
| none | - | 2000 | 0.5-0.8 s |
| 2500 | half of the next | 2000 | 8 s |
| 5000 | 184 KB | 1000 | 13 s |
| 5000 | 184 KB | 2000 | 27-28 s |
| 10000 | 369 KB | 4000 | over 60 s, killed |
| 27871 | 1 MB | 6000 in 300 files | over 60 s, killed |
Expected: 6ee797e and THREAT_MODEL.md:18 bound pattern length so a planted file cannot take hours. The product of scopes and findings is still open. The gate does not pass; the job hangs.
Verified: reproduced on a loaded shared machine, so rely on the growth, not the absolute times.
Fix: cap scopes and patterns per scope, and look the scope up once per path.

### U9-adv-6 Rules that cannot match, or matched nothing, are not reported
Severity: low. rules.rs:776 (`validate`), policy.rs:234-262.
Each of these loads and adds no violation for an RSA finding in `src/k.py`, with no message: `paths` of `./src/**`, `/src/**`, `src/`, `src`, `SRC/**`, `src/** ` (trailing space), `!src/**` or an empty string; `algorithm = ["RSA_2048"]`; `family = ["rsa"], algorithm = ["AES*"]`; `scope = "Archve*"`. The AI rule `asset = ["ai-endpoint"], route = ["other-host"]` also adds nothing. In aegisq.toml a scope with `paths = []` is accepted and matches nothing; rules.rs refuses empty lists.
Verified: reproduced.
Fix: refuse impossible path globs and `paths = []`; list rules that matched nothing in every format.

### U9-adv-7 `*` in a waiver's `paths` crosses `/`
Severity: low. rules.rs:658 (no `literal_separator`).
A waiver `paths = ["infra/*.py"]` waives `infra/deep/prod/x.py` (`keep/g.toml`). Authors used to shell or gitignore globs waive more than they mean to, and POLICY.md does not say it.
Verified: reproduced. Fix: document it; changing it would change the 1.x meaning.

### U9-adv-8 A small rule file multiplies entries without a cap
Severity: low (availability). rules.rs:1173 onwards.
`keep/R_all.toml` (257 KB, 4096 rules `paths=['*']`): with a 1000-finding, 767 KB report, over 60 s and 3.3 GB; with 10,000 findings, aborts under a 6 GB limit. It never passes.
Verified: reproduced. Fix: cap total entries with an exit-2 error.

### U9-adv-9 A scope name from the scanned tree reaches stderr raw
Severity: low. config.rs:188, 191.
`name = "x\n::error::pwned\u001b[31m"`, `paths = ["["]`: stderr gets a new line starting `::error::pwned` and a live escape byte. GitHub Actions reads lines of that form as workflow commands. The report formats I looked at replace or escape these characters.
Verified: raw bytes reproduced; not run inside Actions. Fix: replace control characters, or name the scope by index.

### U9-adv-10 A key in `__pycache__`, `.mypy_cache` or `.svn` passes `scan --fail-on critical`
Severity: low (declared scope; outside my assigned paths). aegisq-discovery/src/lib.rs:81.
`__pycache__/__pycache__/k.pem` beside `a.py`: exit 0, "complete for the declared scope", with one line saying the directory was not entered. For `__pycache__`, `--include-vendored` finds it (exit 1). Unlike `.git`, these can be committed.
Verified: reproduced. Fix: treat them as a coverage failure, or run the key-header rules in them.

## Questions answered
- Can a developer clear a private-key finding? Not by any waiver, ignore, date, severity, threshold or hand-edited suppression I tried in `scan --fail-on` or `policy check` (rules.rs:1173-1240, suppress.rs:85, 113). Keeping the key from becoming a finding works: -3, -10, and -2 for CBOMs.
- Can a vulnerable non-key finding pass? By documented design: inline ignore, and aegisq.toml thresholds and CDF (T10, T11). Against the documentation: -1.
- Can a rule-file mistake disable a rule silently? Misspelt keys, tables, enum values, dates and empty lists are refused. Wrong globs, algorithm names and scope names are not (-6).
- Is the bound of 6ee797e enough? For building one pattern or one set, it held in what I tried. For the number of scopes, no (-5).

## Considered and rejected
Failed attacks on a private-key finding (exit 1 or 2 each time):
- Waive with `paths=["**"]`, `scope="*"`, `algorithm=["*"]`, three statuses, or `usage=["unknown"]` until 9999-12-31: still a violation.
- Waive naming `private-key`, or `key-material` with others: refused at load.
- Deny rule on `private-key` with severity info and `after=9999-12-31`: pending; the built-in violation remains.
- Rule id `AEGISQ.private-key`: refused.
- `aegisq:ignore` on the header line, on the line above, and in an HTML comment: not applied.
- Hand-edited `suppressed` and priority `info`, in JSON and in the CBOM identity: still a violation in `policy check`.
- aegisq.toml with a zero CDF, thresholds of 1.0 and a `**` scope: the key stays critical.
- .gitignore, .ignore and .aegisqignore containing `*`: no effect.
- Own CBOM with the key's type changed to `key`: exit 2. Key in a nested component: found.

Not counted as breaks:
- CBOM type altered to `public-key` (own CBOM), or `Private-Key`, `key`, `other`, `secret-key`, or assetType `algorithm` (foreign): exit 0. Whoever edits the input can also delete the component (T27 residual).
- `diff --fail-on-new`: another key at the same path is "unchanged" (bodies are never read); a second key in the file is new. A hand-suppressed new key passes `diff`; that promise is made for `policy check` only (T12).
- AI credentials: broad waivers do not apply; explicit ones without `paths` or `until` are refused; expired ones do not apply; ignores and hand edits do not apply; wildcard, upper-case and trailing-dot hosts are refused; malformed `ai_assets` exits 2. `paths=["**"]` until 9999-12-31 clears one (documented rule-file control). Deleting `ai_assets` or setting it to null passes (report control).

Mistakes that are caught (exit 2): `family=["RSA"]`, `severity="High"`, `familly`, a key in the wrong table, `[[rules]]`, `[rule]`, `[[Rule]]`, duplicate id, empty lists, `match={}`, 2026-02-30, "2026-2-3", a date with a time, `until` on deny, schema_version 2 or "1", an empty file. BOM and CRLF files load correctly.

Failed crash attempts: about 1 MB of `**/`, `**/a`, `*a`, `?`, `[!a]`, `{a,b}`, `{**/a,*b}`, nested braces, multi-byte text or zeros in one scope: at most 1.8 s and 640 MB, or exit 2. 1000 scopes of 1015 zeros plus `/**`: 13 s. Rule files with 1900-3400 such patterns: at most 2.3 s. Deeply nested TOML and /dev/zero as the policy: exit 2.

## Not checked
- Builds without `experimental-ai`; Windows and macOS; probe reports; most SARIF and Markdown content.
- `policy lint`, `resolve` and `test`; the published schemas against the parser; fuzz.rs and the existing tests.
- Detector evasion (encoded or split keys, archives, images); non-UTF-8 paths.
- No fix was built or tested.
- Scratch files (about 29 MB in `$S/work/U9-adv/`) were not deleted: the bulk delete was refused by the permission system.
