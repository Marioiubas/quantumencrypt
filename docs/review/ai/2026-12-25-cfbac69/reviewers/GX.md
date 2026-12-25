# GX: adversary for the gates (units C1, C2, U6, U8, U9), phase 1

Commit under review: `cfbac69`. Compared with: `98982a7`. This is an AI review.
Role: only to break it. This report gives **no approval**; it has findings and a list of attacks that failed.
"new" and "old" are the prebuilt binaries `new-all` and `old-all`. All findings were reproduced by running them.

## 1. Files

| File | sha256 | Read | Verdict |
| --- | --- | --- | --- |
| core/src/one_reading.rs | d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f | all but tests | attacked, no approval given |
| core/src/recognised.rs | a21e31bc1a9d9f7b76389530aff54eff39cd53f2fc9ae3da7b1db546c07f88c8 | all but tests | attacked, no approval given |
| core/src/algorithm.rs | c7c012aa71f5694eb89aca6f705454133433f4b843834e4635235f77ce55ea9f | only the diff to old | attacked by input only, no approval given |
| core/src/algorithm/names.rs | 98f805630524ebe1692f21277e977c42fc47fa9df666597ffad64936ea2c5daf | lines 60-1560 and the diff | attacked, no approval given |
| report/src/attest.rs | 853e17e76bd166abe613b4964a77180b2f04a1fb6c9076c7d69864a88eb8a454 | all but tests | attacked, no approval given (GX-7) |
| report/src/diff.rs | f7b4792de151cb15947b79a3c6a7501f025e3b41dcb64430e1a223bdffae75d7 | lines 1-1100 | **changes requested** (GX-3; also GX-4, GX-5) |
| report/src/cbom_in.rs | 5005a09ef5b1a2bef2640ec75bbad7803bb42afb2590ae08452004549aa281d6 | all but tests | **changes requested** (GX-1, GX-2) |
| policy/src/rules.rs | 777a9326d126f03b3f5e9d6743025a6eaa9e2a98515158a94900640f54021c9e | all but tests and the AI-review details | **changes requested** (GX-1, GX-2) |
| policy/src/evidence.rs | 91c220c829e29f027a56f72a4236971fb0d2014e9bd622c6a1907046922bb13c | all but tests | attacked, no approval given |
| cli/src/cmd/attest.rs | 4621f7bd4df698f3384a8078f12c044e66b5c541b2491b91c80110b5c225ae22 | all | attacked, no approval given (GX-7) |
| cli/src/cmd/policy.rs | 99fe7b8519c3a2ed39476aea2d1d22c8365993223f8e02393f8810b7534cf428 | lines 25-340 (not the output functions) | attacked, no approval given |
| cli/src/cmd/diff.rs | 79b58223feeb47e0a337e6dc2ede2003a4375d869e379c47a0c3249ed1b39b36 | all | attacked, no approval given |
| probe/src/tls.rs | 70bc7f966fe7e861ed00457028486e18d5e5e8a39f852eae3df26c37e6ac5a54 | lines 1-400 | attacked, no approval given |
| probe/src/lib.rs | 27d1351ab33c32487eb68095e7cc565a40eedfc2bd03379a6a1d66e23a7cc1de | all but tests | attacked, no approval given |

(All paths are below `crates/aegisq-`.)

## 2. Findings

### GX-1 (medium): a deny rule by algorithm name misses a size, curve or mode that the CBOM gives beside the name
- Where: `cbom_in.rs:691-800` (`algorithm_of`) and `rules.rs:862` (`parts`), `rules.rs:931-965`. Older than 98982a7: the old binary does the same.
- Input: a CycloneDX 1.6 CBOM of another tool, with the parameter in its own field, which is the ordinary CycloneDX form.

| Component | Rule | new | old |
| --- | --- | --- | --- |
| `RSA`, `parameterSetIdentifier: "1024"` | `algorithm = ["RSA-1024"]` | exit 0 | exit 0 |
| `AES`, `"128"`, `mode: "gcm"` | shipped `examples/policies/cnsa-2.0.toml`, `--as-of 2040-01-01` | **exit 0** | exit 0 |
| `ML-KEM`, `"512"` | the same file | **exit 0** | exit 0 |
| `SHA-2`, `"256"` | the same file | **exit 0** | exit 0 |
| `AES-128-GCM`, `ML-KEM-512`, `SHA-256` as names | the same file | exit 1 | exit 1 |

- The same for `AES-128*`, `*ECB` against `mode: "ecb"`, `ECDSA-P256` and `*secp112r1` against `curve`, `DH-1024`.
- No hint or warning says that a rule did not see the parameter. AegisQ does read it: the status of the first row is `classically-broken`.
- What limits it: rules by `family` or `status` catch the RSA, ECDSA and DH cases. No such rule tells ML-KEM-512 from ML-KEM-1024 (both `quantum-resistant`).
- Cause: `algorithm_of` keeps the bare `name` and puts size, curve and mode only in the status and in other fields. `parts()` looks only at the name and the OID.
- Fix: also give the rules the name that the parameters make (`RSA-1024`, `AES-128-GCM`, `ML-KEM-512`, `ECDSA-P256`), as one more part. Test: each shipped policy gives the same exit code for both forms.

### GX-2 (low): a waiver for a named algorithm also covers another size, curve or mode
- Where: `rules.rs:948` (`names_all`). Same cause as GX-1. Older than 98982a7.
- Input: component `RSA-4096` with `parameterSetIdentifier: "1024"` (status `classically-broken`), a deny rule on RSA, and `waive` with `algorithm = ["RSA-4096"]`. Observed: exit 0, state "waived", new and old.
- Also: `["ECDSA-P256"]` waives curve secp112r1; `["AES-256-GCM"]` waives `mode: "ecb"`; `["RSA"]` waives RSA with 1024.
- Low, because the CBOM must contradict itself, or the waiver must be the bare name.
- Fix: the part of GX-1 must be named by the waiver too.

### GX-3 (medium, REGRESSION): `diff --fail-on-new` hides a new weak use at a new place
- Where: `diff.rs:731-745` (`by_component`), new since 98982a7.
- Input: two CBOMs of another tool, components without `bom-ref`. Before: `RSA-1024` without occurrences, and `RSA-1024` at `old/a.c`. After: `RSA-1024` without occurrences, and `RSA-1024` at `src/evil.c`.
- Command: `aegisq diff b.json a.json --fail-on-new low`
- new: **exit 0**, `resolved 0 new 0 ... unchanged 2`. No warning names the lost place.
- old: exit 1, `resolved 1 new 1`, `new critical RSA-1024 src/evil.c:3`.
- It also happens when only the earlier CBOM has the component without a place. With distinct `bom-ref`s new gives exit 1, which is right.
- Cause: without a `bom-ref` the component is known by its name. One finding without a place makes the whole component "unplaced", and then **any** leftover later finding is paired with **any** leftover earlier one, also when both have a place and the places differ.
- Fix: pair two findings only when at least one of the two has no place itself.

### GX-4 (low): `diff` does not see a weaker size beside the name when the status stays the same
- Where: `diff.rs` (comparison by algorithm id and status). Older than 98982a7.
- Input, all with `--fail-on-new info`: `AES` with set 256 then 40; `RSA` 4096 then 2048; `ML-KEM` 1024 then 512; public-key material `RSA` with size 2048 then 1024. Observed: exit 0, "unchanged 1", no warning, new and old.
- Caught (exit 1): algorithm `RSA` 2048 then 1024, curve P-256 then secp112r1, mode gcm then ecb.
- Fix: compare the parameter set, curve, mode and key size; call a smaller one "worsened", or warn.

### GX-5 (low): quadratic step in `by_component`
- Where: `diff.rs:739`, `v.remove(0)`. New since 98982a7.
- 45,000 / 90,000 / 180,000 occurrences (1.07 / 2.15 / 4.39 MB): new 1.3 / 2.5 / 9.3 s, old 0.9 / 1.9 / 5.4 s. The last doubling costs 3.7 times. The cap of 200,000 findings bounds it.
- Fix: `VecDeque::pop_front`, or an index.

### GX-6 (info): key material of an unclear type passes the private-key gate
- `related-crypto-material` of type `key`, `other`, `unknown`, `secret-key` or none, with the name "RSA private key": `policy check` and `diff` exit 0, with a note ("do not say whether they hold a private key"). Older; disclosed in the output. A name that says "private key" could count as one.

### GX-7 (low): `verify` does not say when it could not check for one reading
- Where: `cmd/attest.rs`, the arm `Ok(()) | Err(NoReading::NotJson) => {}`. Older in effect.
- Input: a correctly signed report with two `"findings"` keys, and also a UTF-8 BOM at the start, or a `NaN`, or invalid UTF-8. Observed: "verified", exit 0. Without the BOM: exit 1, as it should be. Lenient readers accept a BOM or `NaN`.
- Not a forgery: the signer signed these bytes.
- Fix: print that the one-reading check was not done, or refuse a non-JSON file whose first character (after a BOM) is `{`.

### Observations (info)
- Names such as `3DES.scrypt` or `P-192withRC5` are `unknown`, so a rule on `classically-broken` alone misses them. `RSA-4096 RC5` drops RC5 without a word. "Rivest-Shamir-Adleman" is not read as RSA (`unknown`).
- `ssh.rs:171` leaves out every name that begins with `ext-info-` or `kex-strict-`. A server that offers `ext-info-s-diffie-hellman-group1-sha1` gets exit 0 and "complete". No real algorithm has such a name; an exact list is safer.
- A native report whose findings were removed by hand gives exit 0 with the note "findings may have been taken out of it" (new and old).

## 3. Attacks that failed

- **Names.** 221,282 generated names, new against old: none became safer; 2,676 became stricter. No weak name found among the 8,098 names with a safe result (a sample was read). Look-alike letters, zero-width, full-width, very long and empty names: `unknown` or `classically-broken`.
- **CBOM forms.** Weak OID, curve, mode or set; contradicting primitive; nested, `metadata`, `formulation`, `pedigree` and `declarations` components; components without occurrences (old: exit 0, new: exit 1): all found. Wrong types, `Components`, specVersion 1.5 and 1.7, wrong bomFormat: exit 2.
- **Native report edited.** Family or status changed by hand: still exit 1 (names are classified again). `Findings`, unknown status, schema 2: exit 2.
- **Private keys.** Never waived by paths, usage, status, `algorithm = ["*"]`, asset or suppression properties. A waiver on `private-key` or `key-material` is refused (exit 2). A real key file with an ignore comment, as JSON and as CBOM: exit 1.
- **Waivers.** An RSA waiver does not cover `SHA1withRSA`, MD5 or 3DES parts, or protocols. `until` and `after` change on the right day.
- **Diff.** New occurrence, duplicate, suite, version, public to private: caught. Honest reports, native and CBOM, old and new version, all four pairs: an unchanged tree gives 0, new MD5 or RSA-1024 gives 1.
- **Signatures.** Refused: other content, signer, key, namespace, version, SHA-1, trailing data, second signature, swapped key, RSA, P-384, type mismatch, zero signature, Ed25519 s+L, small-order and non-canonical keys, and 27 odd allowed-signers lines. `--require-signed` with a missing, foreign or copied signature, or an older or same time: exit 2.
- **One reading.** Plain, escaped, other-case, long-s and Kelvin-sign duplicates: refused.
- **Time.** Ten other generators, to 40,000 items or 10 MB, are linear (4 s or less). 64 rules of 200 bad globs against 3,000 findings stop at the step limit with exit 2 in 0.5 s.
- **TLS probe.** Servers that hide classical or old versions behind 11 alert codes, a close or garbage: always exit 1. Silent and slow servers stop at 12 s, incomplete, exit 1. Floods and oversize messages: 0.2 s, exit 1. ESC, newline and bidi in a certificate name do not reach the output raw.
- **SSH probe.** 30 servers. Weak names in one direction only, `none`, capitals, more than 256 names, 1.99, 1.5, slow, control characters, bad UTF-8, trailing bytes, huge length: all exit 1. Exit 0 only where the first KEXINIT has no weak real name (a second, weak KEXINIT in the same stream is not read; info). A banner with ESC and bidi does not reach text or JSON raw.

## 4. Not checked

- `names.rs` 1560-1983, `algorithm.rs` as a whole, `diff.rs` after 1100, `tls.rs` after 400, output functions of `cmd/policy.rs`, tests.
- The slow, flood and SSH servers were run on the new binary only. No hostile server for STARTTLS, SOCKS, or a certificate with weak RSA or SHA-1.
- `scan --fail-on` only as a source of input; FIFO inputs; deep JSON to `policy check`; `new-default`.
- One edge is by design and cannot be closed: a server that answers a classical offer with alert 70 is read as "refused" and complete.

## 5. Files that should be gated

`docs/REVIEW_GATES.md` has no entry for these, and each decides an exit code:
`crates/aegisq-cli/src/cmd/policy.rs`, `crates/aegisq-cli/src/cmd/diff.rs`, and `crates/aegisq-cli/src/cmd/mod.rs` (reading the reports, coverage, `path_in_repository`).
`algorithm.rs` and `algorithm/names.rs` are gated only through snapshots, which cover listed names and not the classifier on other input.
