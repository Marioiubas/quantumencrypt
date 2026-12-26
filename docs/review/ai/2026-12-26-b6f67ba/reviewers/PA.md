# Review PA: comparison, foreign CBOMs, policy fields, evidence notes

> **This is an AI review. No human reviewed anything recorded here.** Reviewer and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security. This is the report of one reviewer as it was given; the lead's decisions are in the report of the unit.

Pin b6f67ba ("new"), compared with 7691e3b ("old"). Every result below comes from the two built binaries unless marked "read only".

## Scope

| File | SHA-256 | Read |
|---|---|---|
| crates/aegisq-report/src/diff.rs | 3b30445258c8ab323fee9829b070596ddc013465820f80d6602a9a17da4092ca | all production code; changed tests |
| crates/aegisq-report/src/cbom_in.rs | 4ccd8c470dcf5e2bf1c05e45dc9a75cce0986e6df22afc4c27fbed1ea041a9fc | diff; lines 1-1860 in full; the last ~120 lines only where changed |
| crates/aegisq-policy/src/beside.rs | d9b0796cea5b1042509372438371d882bf16064b9f1f9ecdbe280457c51371e4 | full |
| crates/aegisq-policy/src/evidence.rs | d5490b45c64f08f439aa8f0f793d2efb4ca136b75ccf53cbebfe4426999492db | all production code (1-600) |
| crates/aegisq-core/src/algorithm.rs (ungated) | b34ce727882d47cd04a7e9c1ee10086f44eaefc9c54018f0126da985c9d8f54b | changes only |
| crates/aegisq-core/src/algorithm/names.rs (ungated) | e83f0eaf8c63c338c4bb132e48f86001dcc20fe6c741ab4af75c0a361e5fee58 | changes only |

## What was checked

- About 300 hand-made CBOM pairs with an expected result, `diff --fail-on-new info`, new and old: key, digest, curve, mode, version, level, hybrid, unknown value, certificates, protocols.
- A sweep of about 230,000 pairs (78 names x 51 parameter sets, 19 curves, 8 modes), new against old, plus a simple oracle for sizes. Groups of differences were sampled, not read one by one.
- Reports from real small scans (JSON and CBOM, mixed too): lost key size, suppressed, unsuppressed, moved file, second use of the same key, changed digest.
- 27 edited reports for the notes and exit codes of `diff` and `policy check`.
- About 100 deny and waive rules, and 20 names with an OID, RFC, date or version in them.
- Time and memory by doubling, up to about 4 to 5 MB.

## Findings

No high and no medium finding.

**PA-1, low, old behaviour but new documentation says otherwise, list A (small).** A stated NIST level that falls is not seen for a recognised name.
`cbom_in.rs:725-742` replaces the algorithm by the recognised one and drops the level of the CBOM; the other branch (760) keeps it only for some statuses.
Input: name `ML-DSA`, no parameter set, `nistQuantumSecurityLevel` 5, later 3 or 1 or absent.
Observed: "unchanged", exit 0, no "other evidence" mark. Level 5 to 0 is seen.
Expected: worsened. docs/STABILITY.md (about 157-168), CHANGELOG.md line 30 and the comment at `diff.rs:952-961` say that a stated level that falls is worsened.
Fix: keep the stated level for the comparison, or say in the texts that it counts only for a name AegisQ does not know.

**PA-2, low, new regression, list A (one line).** A larger unknown curve is called worsened.
`diff.rs:837-839`, `Strength::falls`, turns only `before.size` into bits, not `after.size`.
Input: `ECDSA` with parameterSetIdentifier `numsp256t1`, later `numsp512t1`.
Observed: worsened, exit 1. Old: unchanged, exit 0. Expected: not worsened.
It errs on the safe side. Fix: treat both sides alike.

**PA-3, low, older, list B.** An unknown curve in the field `curve` is not compared by its number.
`size_of`, `diff.rs:856`, reads only the parameter set.
Input: `ECDSA`, curve `numsp512t1`, later `numsp256t1`; the same for `Tc26-Gost` 512 to 256. Unchanged with the "other evidence" mark, exit 0.
Fix: use the curve text when there is no parameter set. Best done together with PA-2.

**PA-4, low, older, list B.** A protocol of a foreign CBOM is compared by its broken names and versions only (`cbom_in.rs:1123`, `1149`).
Inputs, all exit 0: cipher suite AES_256 to AES_128; ECDHE to RSA key exchange; a reference to `RSA` whose size goes 4096 to 2048, or 1024 to 512 (component without a place of its own); all "unchanged" with the mark. TLS 1.3 to 1.2: "unchanged" with no mark.
Fix: put the size into the weak entry, keep the version in the content. Otherwise document.

**PA-5, low, older, list B.** A number that is not the strength hides one that is.
The size in the first position wins (`size_in`, `diff.rs:753`).
Inputs, exit 0 with the mark: `XMSS` `SHA2_10_256` to `SHA2_10_192` and `LMS_SHA256_M32_H10` to `M24` (tree height taken); RSA-PSS `4096 SHA-512` to `4096 SHA-256` (digest not compared). XMSS tree height 20 to 10 is now called worsened, which is new and is no loss of strength.
`SHA512withRSA` with parameter set 768, later 512, is called improved: 512 is read as the digest. The number is ambiguous.

**PA-6, low, older, list B.** A CBOM of AegisQ whose count was removed gets no note; a JSON report does.
`evidence.rs:522-532`: a missing `aegisq:summary.findings` is accepted in silence, while `evidence.rs:486` reports the same for JSON.
Input: scan a tree with one RSA-2048 key to a CBOM, delete that component and all `aegisq:summary.*` properties.
Observed: `policy check` exit 0 with no warning; `diff` exit 0 (it lists the key as resolved) with no word on the missing count.
Expected: "does not say how many findings its scan had". Needs a hand edit, and somebody who edits can also correct the count. Fix: give the JSON note when the CBOM says that AegisQ wrote it.

**PA-7, low/info, older, list B.** A finding turned into a suppressed one by hand gets no contradiction.
`evidence.rs:502` compares only total plus suppressed.
Input: JSON report with summary total 4, suppressed 0; set `suppressed` on one finding. No note in either program; `diff` counts it under "suppressed". Fix: compare the two counts separately.

**PA-8, low, new, list B.** Many protocols that each refer to many weak algorithms take about 8.5 times as long as before (`MAX_WEAK` 16 to 256, `cbom_in.rs:1092`).
`diff`, protocols x 256 weak references: 0.26 / 0.48 / 0.92 MB take 0.81 / 1.66 / 3.25 s (old 0.21 / 0.22 / 0.38 s). Linear. About 2 minutes at the 32 MB limit by extrapolation, not run.

**PA-9, info, older, list B.** Policy wording. docs/POLICY.md line 140 says that a waiver covers a field only if AegisQ reads all of it as one value. A waiver by `family` (or `ECDSA*`) also covers `RSA` with `garbage` and `ECDSA` with curve `urn:oid:1.2.3`. A waiver by exact name does not (`RSA-4096` with `garbage` fails). Reasonable, since the family is what was waived; the sentence should say so. Also, a deny rule on `SHA3-256` fires for `SHA-3` with 512, because the name alone reads as SHA3-256: a false alarm that the text does not state for deny rules.

## Suspicious, refuted

- No realistic pair was found where old said "worse" and new passes wrongly. The sampled differences were improvements, other spellings of one value, or nonsense fields.
- RSA, DH, DSA, AES, SHA-2/3, BLAKE2b, HMAC, ML-KEM/ML-DSA/SLH-DSA, Falcon, Frodo, HQC, McEliece, known curves by name or OID, certificate key and signature, lost hybrid, known to unknown size: falls are seen.
- Protocol versions in native reports: TLS 1.1 to 1.0, to SSLv3, SSLv3 to SSLv2, an added RC4 are worsened. TLS 1.0 to 1.1 is no longer called worse (old did).
- A changed name, a moved file, or a second key at another line give "new", exit 1, as documented.
- AES-256 to another mode of equal status is unchanged, with the mark; documented.
- Numbers of OIDs, RFCs and dates: `RSA 1.2.840.113549.1.1.1`, also with `_`, `RSA (RFC 8017)`, `rsa-2023-01-15`, `RSA 20230115`, `RSA FIPS 186-5` give no size (old read 840, 8017, 2023). `RSA (RFC 8017) 4096`, `RSA/1024/2023`, `RSA-1984` and `RSA-1024 (OID)` keep the right size. `rsa-key-2023-01-15` matches a pattern `RSA-?*` but none of the sizes tried.
- Curve OIDs with `urn:oid:` or `oid:` now match `ECDSA-P192` (old did not).
- Waivers for exact names do not cover a weaker size, another mode, another curve, a second algorithm or an unmatched OID.
- A lost finding with an unchanged summary, a missing or unreadable JSON summary, a missing coverage statement, all give a note. Incomplete coverage fails both commands. A smaller scope fails `diff`. Suppressed findings no longer give a false "added" note (old did).

## Time and memory (`diff`)

| Input | Largest size | New | Old |
|---|---|---|---|
| native report | 4.18 MB | 0.25 s | 0.23 s |
| distinct RSA sets | 2.02 MB | 2.55 s | 2.25 s |
| names with long OIDs | 4.59 MB | 10.4 s | 9.2 s |
| names of 1000 characters | 5.12 MB | 23.6 s | 22.9 s |
| long digit sets | 4.8 MB | 4.3 s | 7.6 s |
| 255 weak and 400,000 references | 3.5 MB | 0.9 s | not measured |

All grow about linearly. Memory stayed at or below 58 MB where measured (not for the first and third row). No crash.

## Not checked

- Optional features, the Markdown and SARIF outputs, the v2 data-policy format.
- Inputs between 5 MB and the 32 MB limit.
- The last ~120 lines of cbom_in.rs beyond the changes; tests were read, not run.

## Verdict

| File | Verdict |
|---|---|
| diff.rs | approve (PA-2 is a one-line fix) |
| cbom_in.rs | approve (PA-1: fix the code or the text) |
| beside.rs | approve |
| evidence.rs | approve |

The ungated algorithm.rs and names.rs: no finding.
