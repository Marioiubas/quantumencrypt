# V8: `diff`, the CBOM reader, ACVP vector sets, provider helpers

AI review of commit 98982a7 (compared with 4cfb921). Author and reviewers are AI models and may share blind spots. Phase 1 findings (V8-1 to V8-6) were written down before the old report was opened.

## Verdicts

| File | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-report/src/diff.rs` | `cfda6e888520e53f50ab5a6dc13921d2769e16cf988b8e68637d4290a8eafb92` | **changes requested** (V8-1) |
| `crates/aegisq-report/src/cbom_in.rs` | `ad438c0dd8c1ffd10a7ea3d6fe3dba5353238e1ed7e876be0ac607dab8697a53` | **changes requested** (V8-2, V8-3) |
| `crates/aegisq-report/src/json_in.rs` | `4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580` | **approved** |
| `crates/aegisq-bench/src/acvp.rs` | `c2174ed05a9d6d343ad814af9d3798c895dfe00756d126eb9df7d210b8d2041f` | **approved** |
| `crates/aegisq-bench/src/providers/external.rs` | `8346096cca2ff5c249d9bd2e67f84d7f1b3c290e7bd6e6ca3c924efff1943f9b` | **approved** |

**Read:** all of `json_in.rs` and `acvp.rs`; all code outside the test modules of the other three, and every changed line of `external.rs`. Also `kat/*.rs`, `cmd/diff.rs`, `cmd/bench.rs` and `one_reading.rs` (code), the changes to `cbom.rs` and `aegisq-bench/src/lib.rs`, most of `cmd/policy.rs` and `evidence.rs`.
**Not read:** the test modules inside `diff.rs`, `cbom_in.rs` and `external.rs`; the new integration tests, except one.

## Findings

| ID | Severity | Place | New? |
|---|---|---|---|
| V8-1 | medium | `diff.rs` `reduced_scope`; `policy/src/evidence.rs` `DeclaredScope`; `cmd/scan.rs` `coverage` | older, left open by the fix of U78b-4 |
| V8-2 | medium | `cbom_in.rs` `asset_of`, `public_key`, `stated` | older; the module text that is false is new |
| V8-3 | low | `cbom_in.rs` `best_effort` | older; the claim in T27 is false |
| V8-4 | low | `diff.rs` `Pairs::new`, `to_markdown` | older |
| V8-5 | low | `cbom_in.rs` `read` (`best_effort: !identified`) | older |
| V8-6 | low | `docs/POLICY.md`, "Incomplete scans"; `evidence.rs` `counted` | not compared |

### V8-1 (medium): a later scan of less still passes `--fail-on-new`

The declared scope has no scan target and no `--kms-export`. Two scans can say the same scope and cover different things.

```
r/src/a.py: hashlib.md5(b"x")      r/docs/b.py: x=1
aegisq scan r      --subject app --json r1.json
aegisq scan r/docs --subject app --json r2.json
aegisq diff r1.json r2.json --fail-on-new low
  -> resolved critical MD5 src/a.py:2; "warnings": [], no scope_reduced; exit 0
```

The same happens when the first scan has `--kms-export kms.txt` (an `RSA_2048` key) and the second does not: "resolved RSA-2048 kms.txt", exit 0, no warning. The previous candidate also exits 0 in both cases.

The help text, README, STABILITY and MIGRATING say that the gate fails when the later scan "covered less than the earlier one". That is true for the flags in `DeclaredScope` only. A new weak use in the part that was left out is not shown either: MD5 added to `src/a.py` gives exit 1 with a scan of the whole tree and exit 0, "new 0", with a scan of `docs`. Without `--subject`, a different directory name gives a warning, but the exit status does not depend on it.

**Fix:** put into the scope the number of KMS exports and what kind of target was scanned, and compare them. For the target, record something that does not reveal the absolute path, for example the path relative to the repository root, or a digest of it. Until then, make the documents name the flags that are compared.

### V8-2 (medium): the size of a key in another tool's CBOM is ignored

The module says that everything a component says counts, "the size" included, and that the worst decides. `relatedCryptoMaterialProperties.size` is only copied to a certificate's `public_key_bits`, where nothing in the classification uses it.

| Input (algorithm component named `RSA`) | Result |
|---|---|
| public key, `size` 1024 | `quantum-vulnerable`, high; a deny rule on `classically-broken` exits 0 |
| certificate whose key has `size` 1024 | the same, exit 0 |
| `classicalSecurityLevel` 80 | the same, exit 0 |
| `parameterSetIdentifier` 1024 | `classically-broken`, critical, exit 1 (fixed since 4cfb921) |
| `diff`, key of 2048 changed to 512 under one `bom-ref` | "unchanged", `--fail-on-new high` exits 0 |

No note says that the size was not used. For `classicalSecurityLevel` the code only marks the component as unclear, and "unknown" is weaker than `quantum-vulnerable`, so the mark is lost.

**Fix:** classify the key's algorithm together with its size, as `stated` does for the parameter set. Treat RSA, DH and EC components that give a level below 112 as classically broken.

### V8-3 (low): assets that are not compared are counted, not named, and one gets a wrong reason

T27 says "an asset that is not compared is named". That holds for AegisQ's own CBOMs. For other tools' CBOMs the note has numbers only.

- `MD5` without `evidence.occurrences`: exit 0, "1 cryptographic asset(s) without evidence.occurrences". A CBOM in which no asset has an occurrence passes any rule set.
- `MD5` with an occurrence but without `cryptoProperties` (the type `cryptographic-asset` is given): exit 0, and the note says that it does "not say whether [it holds] a private key". The name is not looked at.
- `diff`: `MD5` has an occurrence before and none after, with the same `bom-ref`. It is shown as resolved, exit 0. The same note is there.

**Fix:** name the first few places, as `exact` does. Classify a component without `cryptoProperties` by its name. Do not call a finding resolved when its `bom-ref` is still in the later CBOM.

### V8-4 (low): one weak use replaced by another in the same file is "unchanged"

`old(): a = hashlib.md5(b"x")` becomes `brand_new_password(): pw = hashlib.md5(b"x")`: "unchanged 1", exit 0, no warning. The same for nginx `ssl_protocols TLSv1;` changed to `SSLv3 TLSv1;`, and for a TLS component whose version goes from `1.0` to `SSLv3, 1.0`. Matching by kind and number is a sound choice, but the texts say only that "moved code is not reported as changed".

**Fix:** say it in "How to read this", in the README and in T12. The evidence digest already exists, so a note such as "unchanged, but the line is another one" is possible.

### V8-5 (low): a clean CBOM of AegisQ is called another tool's

A scan without findings writes a CBOM without identities. `policy check` and `diff` then say "a CBOM without AegisQ's per-occurrence identity ... read best effort". The result is right and the warning is false.

**Fix:** decide by the tool name together with the absence of any occurrence.

### V8-6 (low): a summary that counts too few findings gets no warning

POLICY.md: "one whose summary counts other numbers of findings than it lists gets a warning". With `summary.total` 0 and one finding there is none; only a larger count warns. The gate itself still uses the findings and exits 1.

### Notes (info)

- The text behind `identity_key` joins its fields with `|` and does not escape them. A path or a certificate name can hold `|`, so two findings can share one identity. `moved` still compares priority and status, so I see no practical way to hide something worse. Reasoned only.
- `HmacSHA1` is not matched by a deny rule on `SHA-1` and is `reduced-margin`. This looks intended, but POLICY.md could say it.
- `HAVAL`, `SHA0`, `Panama`, `PBKDF1`, `DualEC` and names with look-alike or invisible characters are `unknown`, low: `--fail-on-new high` passes. `Dual_EC_DRBG` is `quantum-vulnerable`.
- A set with an unknown `hashAlg` (`SHA2-257`) passes as before, because both built-in providers skip every ML-DSA pre-hash case; the text report lists the skips. `revision` is not checked.

## Edited and unsigned reports

The documents do say that this is out of scope: T12 ("Treat a diff as only as trustworthy as the two reports it compares") and T27 ("whoever can edit the CBOM can change the assessment it reports"). A report with its findings removed and `summary.total` set to 0 passes both gates in silence, as documented. With the old count there is a note, exit 0. With `coverage` removed there is a warning, exit 0; POLICY.md says so for `policy check`.

## Old findings

| Finding | Result | How checked |
|---|---|---|
| U78b-1 | fixed | A CBOM finding moved to another file with its old fingerprint: new, warning, exit 1. The author's test with a real colliding file name passes, and it checks that the pair still collides |
| U78b-2 | fixed | `SHA1withRSA`, `MD5withRSA`, `ecdsa-with-SHA1` and `TLS_RSA_WITH_RC4_128_MD5` hit a deny rule by algorithm; the previous binary matched by status only |
| U78b-3 | fixed | 900,000 references to one component with a name of 1,000 characters: at most 75 MB |
| U78b-4 | **partly**; answer not accepted as complete | `--exclude` and `--no-syntax` give exit 1 in all four pairs of formats. Target and `--kms-export`: V8-1 |
| U78b-5 | fixed | Original pattern and variants, all four pairs of formats: new, exit 1 |
| U78b-6 | fixed | A marker in 11 fields: exit 2, not repeated by `policy check` or `diff`. `ai_assets` by reading only |
| U78b-7 | fixed | `1.0, 1.3`, `AES-256` with `3DES`, and a secret key that refers to DES are broken now. A suite with only `identifiers` passes a rule on broken status; unknown by reading. The same class in another field: V8-2 |
| U78b-8 | fixed | All three asset types: exit 2 |
| U78b-9 | fixed | `formulation`, `pedigree`, `metadata.tools`, `Components`, `compositions: incomplete` |
| U78b-10 | fixed for what was run | Fewer findings than counted: a note. Repeated top-level keys in reports and repeated keys in answers refused. Assumptions, `s.JSON` and subdirectories by reading only |

## What the fixes broke

Nothing found that makes a gate pass wrongly.

- 45 ordinary pairs of name and properties of other tools: one changed. `PBKDF2` with the parameter set `SHA256` was `quantum-resistant`, info, and is now `unknown`, low. It is a false alarm on the safe side.
- A CBOM of hostile names, 0.9 MB: 0.38 s, before 0.14 s.

## What held

- The JSON and the CBOM of the same scan of 11 example directories (five of them have findings): no difference in `diff` in any order, and equal `policy check` results with the three example packs.
- 110 spellings of algorithms, the usual Java, OpenSSL and SSH ones among them: the weak ones are found, apart from the names in the notes and `GOST-R-34.11-94` (unknown).
- Reports of 0.8.0 compare as unchanged, JSON with CBOM.
- Provider helpers: everything unsupported gives exit 2; always "valid", empty signatures, answers ahead of the request, repeated keys, a crash, no answer and a line of 3 MB give exit 1. No control or bidirectional character reached an output.
- Vector sets: an empty group, no groups (exit 2), an unknown parameter set, a missing or non-boolean `testPassed`, empty expected values (exit 1).
- 60,000 findings of one kind in one file, half of them suppressed (51 MB): 1.4 s. 100,000 occurrences: 0.9 s.

## Not checked

`diff --require-signed`, live probe reports, image scans, AI assets in `diff`, full ACVP sets, manifests, Windows. The work tree of the reviewed copy lacks files under `docs/review/ai/2026-12-23/`; they were missing before this review, and no reviewed file is affected.

## Lead's check
- V8-1 is confirmed: the later scan covers only `docs`, the MD5 in `src` reads as "resolved", exit 0, no warning.
- V8-2 is confirmed for `diff`: a public key that goes from 2048 to 512 bits under one `bom-ref` is "unchanged", exit 0.
