# U9: policy rules on reports

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `51814f58459c8dfa985eb94c313ce973f59638e5b9ebd71bca26752f473594af` ("new"), compared with `6edadcd` ("old") and `b6f67ba` ("older"). Reports: [RA](reviewers/RA.md), [RX](reviewers/RX.md) (adversary), [V](reviewers/V.md) (lead).

## Verdict

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-policy/src/beside.rs` | `3d2613f1f9b66096c187ef67a205791707c46b0a0d941e0061eb3d12b9d5ed82` | **approved** | none | RX-6 = RA-3n low (list B) |

`rules.rs` and `evidence.rs` are unchanged and were approved earlier.

## Read and checked

RA and RX each read the whole file. RA ran 2,816 AES components under 7 deny and 12 waive patterns, RX 960 under three rules and 29 waivers. Nothing that a deny rule caught in old or older is missed, but for the invented names with `OTHER`, which are gone. The only waiver that covers more than in old is `AES-128-XTS`, and what it covers is AES-128 in XTS.

## List A

None.

## List B

**RX-6 = RA-3n, low, new.** `beside.rs:142-190` (`sized_by`). A number of another algorithm in the same field counts as a key size: `AES` with `SHA-256` is named AES-256. A deny rule can hit too much, and `diff` of `AES-CBC` from `256` to `SHA-256` is unchanged (exit 0; old 1, older 0). The later field no longer states a key size, so no weaker one is hidden. One sentence in `docs/POLICY.md` is enough.

RX names two forms that `AES-128*` still does not hit: `AES-FF1` and `AES CBC-CS3`.

## Old findings

RA-1: **fixed**; a waiver for `AES-128-OTHER` covers nothing now. RX-3: **fixed**. RA-7: the text in `docs/SECURITY_ASSUMPTIONS.md` is accepted.

## Not checked

The format of data policies (unchanged).
