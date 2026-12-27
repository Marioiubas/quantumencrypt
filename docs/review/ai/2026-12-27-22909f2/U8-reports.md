# U8: the CBOM reader

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `22909f2eacc2af5237e9392199fb362bd864a867c3d18e63b1f296ffcb9c21b9` ("new"), compared with `51814f5` ("old") and `6edadcd` ("older"). Reports: [A](reviewers/A.md), [X](reviewers/X.md) (adversary), [V](reviewers/V.md) (lead). Exit codes and results are given as new / old / older.

## Verdict

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-report/src/cbom_in.rs` | `9e96659f7774861cd37122d5385c5393be7ed8c6aec3de77ddb9839c8d43cd83` | **changes requested** | X approves the change and puts the finding on list B | list A: A-2 = X-7 medium. A2: A-3 low. List B: X-8 and part of A-7 low |

`diff.rs` and `json_in.rs` are unchanged and were approved earlier.

## Read and checked

A read the file whole, X lines 780-1160 and 1356-1640. A ran 20 kinds of key with 15 targets, 4 types of material and 3 users; X 17,680 keys under 12 rules and the three packs, and 6,000 random changes in `diff`. No rule misses in new what old or older catches, no new false alarm was seen, and CBOMs of AegisQ itself give the same bytes. No panic.

**The main part of the change is right.** For `RSA-1024`, `RSA-2048` and `ECDSA-P256` the lead saw rules, packs and `diff` answer 1 in new where old answered 0, for a library, an application, another key, the key itself, nothing, SHA-1, RSA, ML-KEM-1024, an unknown algorithm and no reference, each with and without `bom-ref`.

## List A

### A-2 = X-7, medium, older: a safe name with a small parameter set is dropped, and the rules about it pass
`cbom_in.rs:913-933` (`own_algorithm_of_key`, the condition with `is_pq_safe`).

A public key `ML-KEM-512` whose `algorithmRef` leads to a library:

| Check | with the reference (new / old / older) | without it (new) |
|---|---|---|
| the pack `cnsa-2.0`, as of 2036 | no violation / the same / the same | violation (`cnsa2-ml-kem-1024-only`) |
| a deny rule on `ML-KEM-512` | no violation / the same / the same | violation |

The lead saw the same with a reference to SHA-1, to an unknown algorithm and to nothing, and for `ML-DSA-44`; A and X also for the key itself, for `SLH-DSA`, for certificates and protocols, and in `diff --fail-on-new info` from `ML-KEM-1024` to `ML-KEM-512`. With a reference to `ML-KEM-1024` the rule hits. A rule on the status `unknown` hits, and a reference to nothing makes the report incomplete.

`docs/STABILITY.md` says "What a key says is safe by its own name only is left out", with the reason that it "can take nothing back". But the second finding is only added, so it cannot take anything back; and the packs have rules for just these names. `CHANGELOG.md` promises without exception that a key is read by its own name.

**Fix:** drop the own name only where it says nothing more than the reference. If a "safe" status is not wanted there, give the second finding the status `unknown` and keep its name. Not built.
**Why list A:** the tool has read the name, knows a rule for it, and reports no violation. That was the reason for RX-1 last time.

## A2: small, in the same candidate

- **A-3, low, older.** `cbom_in.rs:886-893`. A key `server key` with `size` 2048, then 1024, and a reference to a library or to itself: `diff` 0 / 0 / 0, without a reference 1. No rule can name such a key. A calls it low to medium.

## List B

- **X-8, with part of A-7, low:** time for many keys that refer to one component with many names: about 0.5 ms a key in the lead's run (10,000 keys: 5.0 s, old 3.3 s), in proportion to the number. A saw 123 s for 26 MB. Memory at most 660 MB.
- **Part of A-7, low, older:** a key `ECDH` with a reference to ECDSA-P256 passes a deny rule on the family `ecdh`. A test asks for it.
