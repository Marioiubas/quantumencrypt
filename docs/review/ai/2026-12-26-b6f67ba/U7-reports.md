# U7: comparison of reports, and CBOMs of other tools

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `b6f67ba5c9fd334a2ae8ecd2bd54f8048f95ecba0fc63c7e7805d7f59d277698`, compared with `7691e3b`. Reports: [PA](reviewers/PA.md), [PB](reviewers/PB.md), [XP](reviewers/XP.md) (adversary). V is the lead. PA and PB did not know of each other.

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-report/src/diff.rs` | `3b30445258c8ab323fee9829b070596ddc013465820f80d6602a9a17da4092ca` | approved | **XP requests changes** (XP-1, XP-4) | XP-1 = PB-4, XP-4 = PB-3 = PA-4, PB-5, PA-2 (new), PA-3, PA-5, PA-8 low; PB-6 info |
| `crates/aegisq-report/src/cbom_in.rs` | `4ccd8c470dcf5e2bf1c05e45dc9a75cce0986e6df22afc4c27fbed1ea041a9fc` | **changes requested** | **PA approves** | XP-5 medium (list A); XP-6, PB-2 = PA-1 = XP-7 low (list A2); PB-1, XP-8, XP-9 low (list B) |

`json_in.rs`, `acvp.rs` and `providers/external.rs` are unchanged and were approved earlier. `algorithm.rs` and `algorithm/names.rs` have no gate: PA read their changes and found nothing.

## Read and checked

PB read `diff.rs` in full, PA all of its product code. XP and PB read the product code of `cbom_in.rs` in full, PA but for about 120 lines. PA compared the two programs on about 230,000 pairs, PB on 31,700 pairs with a known answer; neither found a pair that failed the gate before and passes wrongly now. XP ran 7,600 altered reports: no panic, and no exit code but 0, 1 and 2.

**One gate is looser by design, and the owner should know it:** a digest that gets shorter but stays strong (BLAKE2b 512, then 256) had exit 1 at `--fail-on-new low` in the last candidate and has 0 now. It is still "worsened", with priority `info`. TLS 1.0 to 1.1 is no longer called worse, as docs/STABILITY.md says.

## Findings of this unit

All that are named here with an input were repeated by the lead with the built program.

### XP-5, medium, older, list A: a public key without `algorithmRef` hides what it says of itself
`cbom_in.rs:1359` (`primary_algorithm`). `algorithmRef` is optional in CycloneDX.
Input: a component `RSA-1024`, type `public-key`, `size` 1024. A rule on `algorithm = ["RSA-1024"]`, on `family = ["rsa"]` or on `status = ["classically-broken"]` passes, and so does `nist-ir-8547.toml` today. With `algorithmRef` to an `RSA` all of them fail. `diff` of `RSA-4096` with 4096 and `RSA-1024` with 1024 is "unchanged", exit 0, without the note of another value. The finding is there with the status "unknown", but nothing says why.
**Fix:** without a reference read the OID and the name as for an algorithm, apply the size, and keep the size in what is compared.

### XP-6, low, older, list A2: a waiver by `paths` covers an asset that has no place
`cbom_in.rs:1504` puts the `bom-ref` in the path. `RSA-1024` with the `bom-ref` `crypto/algorithm/rsa-1024@1.2.840.113549.1.1.1` and no occurrence is waived by `paths = ["crypto/**"]`. docs/SECURITY_ASSUMPTIONS.md says that no `paths` rule can match it. **Fix:** no `paths` for a finding without a place, or correct the text.

### PB-2 = PA-1 = XP-7, low, older, list A2: a stated level that falls
`cbom_in.rs:725`. `ML-DSA` with `nistQuantumSecurityLevel` 5, later 2: "unchanged", exit 0. It is the first line of XG-7 of the last review, so it is known. It is named again because docs/STABILITY.md, the changelog and the answer to XG-1 now say that a stated level that falls is "worsened". The test for it sets only `classicalSecurityLevel`. **Fix:** keep the lower level, or correct the three texts.

### PA-2, low, **new**, list A2: a larger curve that is not known is called worse
`diff.rs:837-839` turns only the size before into bits. `ECDSA` with `numsp256t1`, later `numsp512t1`: "worsened", exit 1; the last candidate said "unchanged". On the safe side, and one line.

### Known, list B
- **PB-1:** the size of a key for `AES` or `HMAC` (256, later 128 or 64) is not compared. This is the second line of XG-7.
- **XP-4 = PB-3 = PA-4:** what a protocol refers to is not compared (RSA 1024, later 512). This is the fourth line of XG-7. The output says that a value has changed.
- **XP-1 = PB-4:** `RSA` with 1024, later without a size, is "improved", exit 0; the same when a suite is no longer named, and `1.0` later written `0x0301` (XG-5). From 4096 to none is "worsened".
- XP-8, XP-9, PB-5, PB-6, PA-3, PA-5, PA-8.

## Dissent

- `diff.rs`: XP rates XP-1 and XP-4 medium. **Decision: approved.** XP-4 is on the list of known limits. In XP-1 nothing gets worse that the report shows, the finding stays with a high priority, and the scan of AegisQ itself gives the size. "Improved" is the wrong word for something that is no longer said, so it is the first of list B to close.
- `cbom_in.rs`: PB rates PB-1 medium, list A. It was accepted as a limit in the last review, and nothing has changed since. PA approves, but did not try a key without a reference. **Decision: changes requested**, for XP-5.

## Not checked

`--require-signed`; the AI part of a comparison; Markdown and SARIF of a comparison by PA and PB; reports near the size limits; forged `aegisq:*` properties, which is a stated limit.
