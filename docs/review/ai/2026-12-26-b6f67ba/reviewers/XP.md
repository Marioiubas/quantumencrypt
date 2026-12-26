# XP: adversary on `aegisq diff`, the CBOM/report readers and policy checks on them

> **This is an AI review. No human reviewed anything recorded here.** Reviewer and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security. This is the report of one reviewer as it was given; the lead's decisions are in the report of the unit.

Pin b6f67ba. Everything below was run with `bin/aegisq-new` and, for the regression question, `bin/aegisq-old` (7691e3b). Scripts: `work/XP/{h,d1,d2,d3,d4,p1,p2,p3,perf*,fuzz,t4}.py`.

## Scope

| File | SHA-256 | Read |
|---|---|---|
| crates/aegisq-report/src/diff.rs | 3b30445258c8ab323fee9829b070596ddc013465820f80d6602a9a17da4092ca | product code but for the AI diff and most of the text/Markdown writers |
| crates/aegisq-report/src/cbom_in.rs | 4ccd8c470dcf5e2bf1c05e45dc9a75cce0986e6df22afc4c27fbed1ea041a9fc | product code in full |
| crates/aegisq-policy/src/beside.rs | d9b0796cea5b1042509372438371d882bf16064b9f1f9ecdbe280457c51371e4 | in full |
| crates/aegisq-policy/src/evidence.rs | d5490b45c64f08f439aa8f0f793d2efb4ca136b75ccf53cbebfe4426999492db | product code in full |

Also read for context: rules.rs 700-1050, part of recognised.rs, POLICY.md, SECURITY_ASSUMPTIONS.md section on CBOMs, THREAT_MODEL T12/T27.

## Checked

- About 150 before/after pairs through `diff --fail-on-new info`: sizes, curves, modes, levels, protocols, suites, certificates, keys, places, nesting, missing bom-refs.
- About 110 policy cases: deny rules, and waivers that must not cover.
- Hostile inputs of 0.02 to 4.4 MB, time and peak memory.
- About 7,600 program runs on mutated reports and CBOMs (native, AegisQ's own CBOM, foreign CBOM). No exit code other than 0, 1, 2; no `panicked`; no ESC, bidi or NUL character in an output. About 2,600 of each 3,800 runs were refused with exit 2, so the depth is moderate.

## Findings

No regression against old was found. All findings are "older".

### XP-1 (medium, older, list A): lost information is reported as "improved", exit 0
`diff.rs` `moved`, 983-996. The status is compared before `weaker` is asked. Whatever stops being given or understood moves the status from broken to a milder one, and that counts as progress. The comment on `weaker` promises the opposite ("one of these that is no longer given or understood").

| before | after | result |
|---|---|---|
| `RSA`, parameterSetIdentifier `1024` | `RSA` without it (or `legacy`) | improved, critical > high |
| tls 1.2, suite name `TLS_RSA_WITH_3DES_EDE_CBC_SHA`, identifiers 0x00,0x0A | the same suite, identifiers only | improved, critical > low |
| tls 1.2, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` | identifiers 0x00,0x05 only (RC4) | improved, high > low |
| tls version `1.0` | version `0x0301` (the same) | improved, critical > low |
| certificate, signatureAlgorithmRef to `SHA1withRSA`, RSA-2048 key | without the ref, or with a ref to `sigalg-17` | improved, critical > high |

Yet RSA `4096` > no size is correctly "worsened". Expected: not "improved", and exit 1 (or inconclusive) when the milder status comes only from something missing or not understood.
Fix: before returning `Improved`, ask whether a size, reference, version or suite that was known is now absent or unknown; treat a move to `unknown` as no improvement. Reading the two-byte suite identifiers and 0x0301/0x0302 would remove two of the forms.

### XP-2 (medium, older, list A): a deny rule on `AES-128*` misses AES when the mode is in the name and the size is beside it
`beside.rs` 205-250 builds `AES-GCM-128`, which the taxonomy reads as AES-GCM of unknown size; nothing builds `AES-128-GCM`.
Input: `{"name":"AES-GCM","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"parameterSetIdentifier":"128","mode":"gcm"}}}`, rule `algorithm = ["AES-128*"]`: passed, exit 0. Same for `AES-CBC`, `AES_CBC`, `AESGCM`, `id-aes-CBC`, `AES/CBC/PKCS5Padding`, `AES/GCM/NoPadding`, and `AES/ECB/PKCS5Padding` against `AES-128*` (or `AES-128-ECB`).
The shipped pack `cnsa-2.0.toml` at 2032-01-02 therefore passes `AES-GCM` with 128, and fails `AES` with 128 and `gcm`. POLICY.md says that a rule sees the name together with the parameter set.
Fix: for Family::Aes, when the name has no size and the field is 128, 192 or 256, add `aes(size, mode)`, as `sized_by` does for RSA. The status should follow (reduced-margin, not unknown).

### XP-3 (medium, older, list A): quadratic time in `says` on native reports
`beside.rs` 15-32, called at 213 with the uncut field. CBOM strings are cut at 1024 characters; native report strings are not cut, and `MAX_FIELD` is applied only after the call.
Input: two native reports with one finding, name `"MD5 " + "a1"*150000`, parameter_set `"a1"*75000 + "b"`, the later one with one more `c`. 442 KB each: `diff` 146 s. Smaller: 61 KB 1.8 s, 119 KB 8.0 s (old 8.1 s). A policy check has it too when the finding says `"detector":"cbom"`: 119 KB 4.2 s. The limit for native reports is 256 MiB.
Fix: cut name (MAX_NAME) and field (MAX_FIELD) before `says`, or cut the fields of an algorithm when a native report is read.
I rate it medium and not high because it needs a hand-made report and holds `diff`, not a scan.

### XP-4 (medium, older, list A or a written limit): a protocol that gets weaker stays "unchanged"
`diff.rs` 975: of a protocol only `weak_versions` is compared, by name. An algorithm without an occurrence that a protocol refers to is a part of the protocol and has no finding of its own, so nothing else sees it.
tls 1.2 with cryptoRefArray to an `RSA` component without occurrences, parameterSetIdentifier `1024` > `512`: unchanged, exit 0. Also `4096` > `2048`, ECDH P-384 > P-256, AES 256 > 128, ML-KEM 1024 > 512, and version `1.0-1.3` with the suites X25519MLKEM768 and X25519 > X25519 alone (post-quantum offer lost, status already broken). `other_evidence` is set, but the gate passes.
Fix: keep the `Algorithm`s of the offer and compare them with `falls`; compare `pq_offered` too.

### XP-5 (medium, older, list A): a public key without `algorithmRef` hides what its name, OID and size say
`cbom_in.rs` `primary_algorithm`, 1359-1369, and `Index::of_key`. `algorithmRef` is optional in CycloneDX.
Component `RSA-1024`, related-crypto-material, public-key, size 1024 (also with oid 1.2.840.113549.1.1.1): status unknown, low. Rules `algorithm = ["RSA-1024"]`, `family = ["rsa"]` and `status = ["classically-broken"]` all pass, and so does `nist-ir-8547.toml` at 2036-02-01. No warning names it. `diff` of size 4096 > 1024 (or > none): unchanged, exit 0, without `other_evidence`. The same for the size of a private key.
A waiver is affected too: a certificate signed with `SHA256withRSA` whose 1024-bit key has no `algorithmRef` is waived by `algorithm = ["SHA256withRSA"]`.
The module comment says that whatever a component says about its algorithm counts.
Fix: without a reference, classify by OID and name as for an algorithm component and apply the size; keep the size in the finding's content.

### XP-6 (low, older, list A, small): a `paths` waiver covers assets that have no place
`cbom_in.rs` 1504 puts the `bom-ref` into the path. SECURITY_ASSUMPTIONS.md says that no `paths` rule can match such an asset.
`RSA-1024`, bom-ref `crypto/algorithm/rsa-1024@1.2.840.113549.1.1.1` (the usual CycloneDX style), no occurrences, waiver `paths = ["crypto/**"]`: waived, exit 0. With an occurrence at `src/a.c` it is a violation.
Fix: `selects_place` must not match `paths` for a finding without a place, at least for waivers; or correct the document.

### XP-7 (low, older, list A, small): a stated NIST level that falls is not seen where the name is exact
`cbom_in.rs` 720-742 returns the table's level. `ML-KEM` with nistQuantumSecurityLevel 5 > 1, `ML-DSA` 5 > 2, `AES` 5 > 1 or > 0, each without a parameter set: unchanged, exit 0, no `other_evidence`. The comment on `weaker` names "a stated level that fell".
Fix: keep the smaller of the two levels, as is done for `classical_bits`.

### XP-8 (low, older, list B): keys that refer to one long algorithm are slow
3.8 MB CBOM, one algorithm whose name and fields hold many algorithm names, and keys of different sizes that refer to it: `policy` 31 s, `diff` 82 s. Linear (1 MB: 9.9 s and 13.7 s; old 7.6 s and 24.7 s). By extrapolation, not measured, the 32 MiB limit is about ten minutes for a diff. Certificates in the same form: 22 s at 3.8 MB (much better than old). Memory stayed under 640 MB in all cases (highest: 199,999 empty occurrences, 781 KB).

### XP-9 (low, older, list B): forms that are not known
- Protocols: `ike` version 2 > 1, `wpa` 3 > 1, type `other` DTLS version 1.2 > 1.0, tls 1.3 > 1.2, an added `TLS_DH_anon_*` suite: unchanged. Version `0x0301` or `769` is not deprecated for a rule on `classically-broken`. A suite with identifiers only passes `family = ["rc4"]` without a warning.
- `padding` is not read; OAEP > PKCS#1 v1.5 there is invisible. (Read in the code; the same change in `mode` was run: unchanged with `other_evidence`.)
- `LMS` SHA256_M32_H20 > SHA256_M24_H20, `XMSS` SHA2_20_512 > SHA2_20_256, `BLS` BLS12-381 > BN254: unchanged with `other_evidence`.
- `DH` with `2`, `RSA` with `128 bytes`, `DSA` with `L=1024,N=160`, `ECC` with secp192r1 (rule `ECDSA*`), `RSA-2048` with classicalSecurityLevel 40 (broken, but waived by `RSA-2048`).
- A private key of type `other` named `RSA PRIVATE KEY (PEM)` or `priv_key`, or of type `credential` named `RSA private key`, is no private-key finding. Those of a vague type are counted in a note.

## Suspicious, refuted

- Terminal escapes, bidi, table and heading injection, `@name`, links: cleaned or escaped in text, JSON, Markdown and SARIF. `<script>` appears only inside code spans.
- `value` of key material is never printed. `password=...` in a certificate subject is printed, in others masked: by design of `safe_identifier`.
- Added, moved, duplicated and swapped findings, also without bom-ref, nested, in metadata or a pedigree: new or worsened.
- Waivers for `RSA`, `RSA-4096`, `AES-256`, `ECDSA-P256` with a weaker size, curve, mode or OID beside them, and lists of sizes: not waived.
- SHA-1 on a certificate that already has a 1024-bit key, SHA-3 512 > 256, and 3DES 168 > 112: old passed, new fails. The new code is right.
- SHA-3, BLAKE2 and level changes in the new code gave no pass that old did not have.

## Not checked

`--require-signed`, the AI assets of a diff, forged `aegisq:*` properties (a stated limit), inputs near the 32 and 256 MiB limits, long fuzzing, Windows paths.

## Verdict

- diff.rs: request changes (XP-1, XP-4)
- cbom_in.rs: request changes (XP-5; XP-6 and XP-7 are small)
- beside.rs: request changes (XP-2, XP-3)
- evidence.rs: approve (read in full; no finding)
