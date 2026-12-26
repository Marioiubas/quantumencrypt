# U9: policy rules on reports

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `b6f67ba5c9fd334a2ae8ecd2bd54f8048f95ecba0fc63c7e7805d7f59d277698`, compared with `7691e3b`. Reports: [PA](reviewers/PA.md), [XP](reviewers/XP.md) (adversary). V is the lead.

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-policy/src/beside.rs` | `d9b0796cea5b1042509372438371d882bf16064b9f1f9ecdbe280457c51371e4` | **changes requested** | **PA approves** | XP-2, XP-3 medium (list A); PA-9 info |
| `crates/aegisq-policy/src/evidence.rs` | `d5490b45c64f08f439aa8f0f793d2efb4ca136b75ccf53cbebfe4426999492db` | approved | none | PA-6, PA-7 low |

`rules.rs` is unchanged and was approved earlier.

`beside.rs` was approved in the last review. Both findings are older than this candidate; that review overlooked them.

## Read and checked

PA and XP read both files in full (PA: `evidence.rs` without its tests). About 210 rules and waivers were run. The count of a report includes suppressed findings now: the lead took each of three findings out of a report, and each time `policy check` says so (CB-2 is closed). V-4 is closed for `diff`, and for a rule on `ECDSA-P192` with `urn:oid:` and `oid:` before the number.

## Findings of this unit

### XP-2, medium, older, list A: a rule on `AES-128*` misses AES when the mode is in the name and the size beside it
`beside.rs:205-250` makes `AES-GCM-128` of it, which no table knows.
Input: `AES-GCM` with `parameterSetIdentifier` `128`; also `AES-CBC` and `AES/CBC/PKCS5Padding`. `match = { algorithm = ["AES-128*"] }` passes, exit 0. **The pack `cnsa-2.0.toml` for 2032-01-02 passes it too**, and fails `AES` with `128` and `gcm`, which says the same (repeated). docs/POLICY.md says that a rule sees the name together with the parameter set.
**Fix:** when the name is AES without a size and the field is 128, 192 or 256, add the algorithm of that size and mode, as `sized_by` does for RSA.

### XP-3, medium, older, list A: comparing two crafted reports takes time in the square of a field
`beside.rs:15` (`says`), called at `:213` before `MAX_FIELD` is looked at. Fields of a native report are not cut. Two reports of 114 KB with a long name and a long parameter set: 5.5 s in both versions (the lead). XP: 442 KB, 146 s. The limit for a report is 256 MiB. This is the class of PB-3 of the last review, on another way.
**Fix:** cut the name and the field before `says`.

### List B
PA-6 (no note when all `aegisq:summary.*` of a CBOM are deleted), PA-7 (a finding turned into a suppressed one by hand gives no note), PA-9 (a waiver by `family` covers fields that are not read; a sentence for docs/POLICY.md).

## Dissent

PA approves `beside.rs`. PA measured time with long names, but not with a long name and a long field together, and did not try the mode in the name. **Decision: changes requested**; both were repeated.

## Not checked

The format of data policies (unchanged, not in this round); reports near 256 MiB.
