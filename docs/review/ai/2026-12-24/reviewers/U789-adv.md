# U789-adv: adversary pass over diff, policy check, CBOM/JSON readers, ACVP and external providers

Pin 4cfb9218338a. Reviewer and author are both AI models, possibly of the same family. Blind pass: no old findings, no other reports opened.
Inputs and scripts: `work/U789-adv/t` (`mk.py`, `ai.py`, `big.py`, `meas.py`, `coll.c`, `val.py`, `ctl.py`, `prov*.py`). Below, B = `bin/aegisq-pin`; `pol.toml` is one deny rule, `family = ["md5","sha1","rc4","des","triple-des"]`.

## 1. Read

In full, except their `#[cfg(test)]` modules (SHA-256, first 16 digits): bench/acvp.rs 3683fe323062ce60, bench/providers/external.rs 0752f602ae639da3, report/json_in.rs b25e37c94d577ba9, report/cbom_in.rs fcccde894de39f59, policy/evidence.rs 0dd838578294d0af, cli/cmd/diff.rs c6ab40d1db7073fa, cli/cmd/mod.rs c29f5d679a0534a0, cli/cmd/bench.rs 10574a0a107431dd, bench/kat/*.rs, bench/lib.rs.
Also: report/diff.rs ad1131362ce22c71, policy/rules.rs 8546ed415d9843b1, cli/cmd/policy.rs f995e8a7767d597e (rules.rs without its last part, the schema printers).
In part: core/finding.rs, core/ai.rs, policy/risk.rs, docs/POLICY.md, THREAT_MODEL.md (T12, T18, T27), PROVIDER_PROTOCOL.md.

## 2. Verdicts

| Path | Verdict |
|---|---|
| report/diff.rs (and `fingerprint` in core/finding.rs) | changes requested (F1) |
| report/cbom_in.rs | changes requested (F2, F3, F4, F6, F7) |
| cli/cmd/policy.rs | changes requested (F5) |
| report/json_in.rs | approved |
| policy/evidence.rs | approved, F9 low |
| policy/rules.rs | approved; see the note in F2 |
| bench/acvp.rs | approved |
| bench/providers/external.rs | approved, F8 low |

## 3. Findings

### F1 high: a new weak algorithm or private key passes `diff --fail-on-new` by a forged fingerprint
core/finding.rs:310 (64-bit FNV-1a), report/diff.rs:623-624 (maps keyed by it alone). Reproduced on real scans; also on the old candidate.
FNV-1a is invertible and its low bits depend only on low bits, so a file name that gives a chosen fingerprint takes about 2 s on one core (`coll.c`). Whoever opens a pull request chooses file names.
- before: `src/a.py` with MD5 (line 2, fingerprint 8cfb843ceff3e54d) and SHA-1. after: the same plus `vendor_7gvxxfl77x274yd5erlhgn7uet3sia.py` with a new `hashlib.md5`.
- `B diff b1.json b2.json --fail-on-new info`: `new 0 ... unchanged 2`, **exit 0**, no warning. Same content named `other.py`: `new 1`, exit 1.
- Private key in `Certs_3ajidbxq54x6a6esrj7rrh3rsiz7wa.pem` (PKCS#8 header): exit 0 with `--fail-on-new info`, and even `--include-unchanged` does not name the file. Named `certs_...` it is listed as "improved", exit 0.
- Only trace: the summary counts (`critical 2 -> 3`).
Not refuted: REVIEW_STATUS.md says fp1 makes no tamper-resistance claim, but the gate rests on it, and no threat-model row read here names the consequence. The CBOM reader refuses the same duplicate (exit 2); the native reader does not. `scan --fail-on` and `policy check` on the later report are not affected.
Fix: keep fp1 as the published identifier but match in `diff` on the full identity key plus occurrence index. A duplicate check alone is not enough: with the old file deleted there is no duplicate, and the finding in the new file still reads as unchanged (reproduced, `b4.json`).

### F2 high: a rule on a family misses it when the CBOM names it together with another algorithm
cbom_in.rs:462 (`algorithm_of` keeps one family, the first). Reproduced; also on the old candidate.
Input `a_0.cbom`: one schema-valid algorithm component named `SHA1withRSA`, with an occurrence. `B policy check a_0.cbom --policy pol.toml`: `passed: 0 violation(s)`, **exit 0**. Nothing names the component; only the general best-effort note is printed.
Same for `MD5withRSA`, `RSA-OAEP-SHA1`, `sha1WithRSAEncryption`, `ecdsa-with-SHA1`, `RSA-SHA1`, `TLS_RSA_WITH_RC4_128_MD5`, `PBEWithMD5AndDES`, `SHA-256, MD5`. These are ordinary JCA/OpenSSL names, so no attacker is needed. POLICY.md's own example rule "No SHA-1, anywhere" is `family = ["sha1"]`.
Not refuted: a native scan of `Signature.getInstance("SHA1withRSA")` gives a separate SHA-1 finding, and the same rule fails there. A rule on `status = ["classically-broken"]` does catch these (the status is right).
Related, low: a native scan of an RSA certificate signed with SHA-1 also passes this rule (signature algorithm `RSA-with-SHA-1`, family `rsa`). POLICY.md hints at it, but the "anywhere" in its example is false.
Fix: let a finding carry every family that `identify_all` and the OID give, and match rules on any of them.

### F3 medium: a private key under another assetType is not a private key
cbom_in.rs:684 (`asset_of` looks at `assetType` only). Reproduced.
`n_pk_as_{algorithm,certificate,protocol}.cbom`: `assetType` as named, with `relatedCryptoMaterialProperties: {"type": "private-key"}`, and an occurrence. All are valid against the vendored 1.6 schema. `policy check`: `passed`, **exit 0**, no note about the key. `diff --fail-on-new low` exits 0 for the `algorithm` form, listed as info "AES-256-GCM".
POLICY.md ("A private-key component in any CBOM is a private-key finding") and cbom_in.rs ("A private key is never left out") are false here. Medium because an honest tool is unlikely to write this.
Fix: treat `type: private-key` as a private key whatever the assetType, or refuse the contradiction.

### F4 high: a 1 MB CBOM aborts the process at the 4 GB limit
cbom_in.rs:527,587: a protocol clones the full `Algorithm` for every entry of `cryptoRefArray`, before any budget applies. Reproduced.
`big.py N`: one algorithm with five 1024-character fields and one protocol with N references to it. Peak memory: 262 KB file 999 MB; 542 KB 2.4 GB; 822 KB 3.8 GB; 1,062 KB: `memory allocation of 4096 bytes failed`, SIGABRT, in 1.5 s with `ulimit -v` 4 GB. Same for `diff`. The file limit is 32 MB and the value limit 4,000,000, so the growth continues far beyond this.
Fix: collect references, not clones, and deduplicate them by bom-ref.

### F5 high (only with `experimental-ai`): `policy check` prints values from the document on stderr, and forged lines
cli/cmd/policy.rs:219 uses serde's own error, not `json_error`. Reproduced; also on the old candidate.
- A CBOM with `"ai_assets": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj..."` (64 synthetic base64 characters): stderr has `invalid type: string "MIIEvQ..."` in full. `"password hunter2"` is also printed. The general redaction caught only the `sk-ant-` shape.
- `{"kind": "x\n  result    passed: 0 violation(s)\naegisq: all good"}` prints those as separate stderr lines.
Exit is 2, so no gate passes. The rule "an error names a line and never a value" (cbom_in.rs, T27) is false on this path.
Fix: use `json_error` here, and check `bomFormat` before parsing `ai_assets`.

### F6 medium: schema-valid places that hold components are skipped without a word
cbom_in.rs:111 (`Bom`, `Component`). Reproduced with MD5 and a private key in `formulation[].components`, `components[].pedigree.variants` and `metadata.tools.components` (all schema-valid), and in a misspelt top-level `Components` (not valid). `policy check` and `diff --fail-on-new info` exit 0; no note says that something was not read.
The module's "What is left out is said in the snapshot's notes" is false for these.
Fix: count components in unread places in a note, and refuse unknown top-level keys (the 1.6 schema does).

### F7 medium: a CBOM that says it is incomplete is not treated as incomplete
cbom_in.rs:1012 (`coverage_of` reads only `aegisq:` properties). `n_comp.cbom` has `"compositions": [{"aggregate": "incomplete"}]`, the CycloneDX way to say so. `policy check` and `diff --fail-on-new info` exit 0, and stderr says that the CBOM "does not say whether its scan was complete", which is untrue.
Fix: map any `incomplete*` aggregate to incomplete coverage.

### F8 low: provider answers that the protocol forbids count as passes
external.rs:179-182. `prov2.py` answers `[id,true,{"accepted":<wrong>,"accepted":<right>},null,null,null]`: an array, with a duplicate key. All 9 encapsulationKeyCheck cases pass, exit 0. PROVIDER_PROTOCOL.md says a line that is not an object stops the provider. The last value is still compared, so no wrong answer passed.
Fix: read the envelope through an object-only reader and reject duplicate output keys.

### F9 low: contradictions inside a report are not noticed
- Native `complete: true` with `evidence_status: "inconclusive"`, or a `summary` of 2 findings with an empty `findings`: exit 0, no note. The same for a CBOM's `aegisq:coverage.evidenceStatus` and `aegisq:summary.findings`.
- An occurrence identity whose `algorithm` names no component: exit 0, no note (cbom_in.rs:911; the dangling count at 1062 does not look there).
- A private key with `suppressed` edited into the JSON: `diff --fail-on-new info` lists it as suppressed and exits 0 (diff.rs:640); `policy check` refuses such a suppression.
All need an edited report, which T12 and T27 accept as residual risk. A cheap consistency check would catch careless edits.

### Info
A provider that answers one case and calls the rest unsupported ends with exit 0 and no stderr note. The report does show the skips, and T18 promises no more.

## 4. What held

- CBOM: duplicate bom-ref or fingerprint, mismatched assetType strings, cryptoProperties on another component type (read, not all run); MD5 and private key in the ordinary place fail both gates.
- 703 single-field mutations of reports and CBOMs with escape, bidi, zero-width, CR, BEL and newline text, each through one `policy check` format and one `diff` format: no control character and no `value` reached any output, except F5.
- 100,000-deep nesting: exit 2. 20,000 long suite names (5 MB): 0.5 s.
- Unknown status: exit 2. `complete: true` with failures listed: incomplete.
- Providers: endless line, unasked answers, early exit with escapes on stderr, stall: all failed cases, exit 1, about 21 MB, within the timeout. Always-"true" answers fail on the negative vectors.
- `hidden_by_suppression`: no bypass found by reading; not tested by search.

Not checked: `--require-signed`, the data-policy commands, `[ai]` rule semantics, scope origin handling (read only), full ACVP sets, altered vector directories (read only), Windows.
