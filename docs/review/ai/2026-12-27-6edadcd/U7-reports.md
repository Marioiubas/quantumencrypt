# U7: `diff` and the CBOM of other tools

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `6edadcd89b45b1300cdddece6585d4f21763fe262724ff4a622ca6cbc8620b46`, compared with `b6f67ba` ("old"). Reports: [RA](reviewers/RA.md), [RX](reviewers/RX.md) (adversary), [V](reviewers/V.md) (lead).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-report/src/diff.rs` | `5450bc98f6c41edcc47ca39549777b7a713413a2a0a72dd956f9099e8aee7ff1` | **changes requested** | none | RX-1 = RA-2 medium (list A); RA-3 = RX-4 medium, RA-4, RA-5 low (list B) |
| `crates/aegisq-report/src/cbom_in.rs` | `682c4b33882f1c56ac7a4dc71518c47d6f1785db2bd5f5d136167ff21bfb2f66` | **changes requested** | **RA approves** | RX-2 medium (list A); RA-6 low, RX-5, RX-6 = RA-8 info (list B) |

`json_in.rs` is unchanged and was approved earlier.

## Read and checked

RA read `diff.rs` to line 1,560 and `cbom_in.rs` to 1,930, RX to 1,720 and 2,016; the end of the Markdown output and most tests were not read. Both ran the old and the new program on the same input: 60,000 and 120,360 pairs of algorithms, about 87,000 pairs of keys and certificates, 12,000 files altered at random. No panic. For all 2,700 combinations of priority, status and size the order is the documented one (the old program differed in 435). Time and memory grow with the input.

## List A

### RX-1 = RA-2, medium, new: a size that is lost or makes no sense is "unchanged" when the new text has a larger number in it
`diff.rs:846-848`.
Input: one component `RSA`, `parameterSetIdentifier` `2048`, then `PKCS#1 v2.2 (RFC 8017)`; `DH` `3072`, then `RFC 7919`; `AES` `256`, then `512`; `RSA` `2048`, then `99999`. `diff --fail-on-new low`: old "worsened", exit 1. New: no change, exit 0 (repeated by the lead).
Cause: the number of a standard counts as a larger size, and a larger size excuses the loss of the known strength. This was made for `BLAKE2b` with 256. The comment of `weaker` says the opposite of what happens.
**Fix:** excuse it for digests only, and only up to 512; else a lost strength is a fall.

### RX-2, medium, older, the rest of XP-5: a key loses its own name and size when it has any `algorithmRef`
`cbom_in.rs:884-885` (`algorithm_of_key`).
Input: a public key `RSA-1024` with `size` 1024 and an `algorithmRef` to a component that is a library, an algorithm that is not known, or `AES-256`. A deny rule on `RSA-1024` and all three packs in `examples/policies`: exit 0 in both programs, with no note (repeated). Without the reference: exit 1. `diff` does not see 4096 become 1024.
**Fix:** read the key's own name, OID and size in any case, and take the worse of the two.

## List B

- **RA-3 = RX-4, medium, older:** a later CBOM without the mode `ecb`, the OID of SHA-1 or the version TLS 1.0 is "improved", exit 0. STABILITY.md names sizes and curves only. It is the same question as XP-1; one sentence in the docs would do for now.
- **RA-4, low, new:** SHA-1 with 4096 bits, then SHA-256 with 3072 bits, is "worsened" now. The safe side; STABILITY.md should say so.
- **RA-5, low, new:** a key called `RSA` without a reference that grows from 1024 to 2048 is "resolved" and "new", exit 1. Keys with a reference did so before.
- **RA-6, low, new:** a key called `Dilithium team TLS key` with 2048 bits counts as post-quantum, and a rule on `unknown` passes it.
- **RX-5, information, new:** 55,000 keys with long names take 49 s (2.2 s before). In proportion to the number.
- **RX-6 = RA-8, information:** a deny rule by `paths` sees no component without a place; documented. `[a-z]*/**` matches `bom-ref:` places too, which the text does not say.

## Old findings

| Finding | Result |
|---|---|
| XP-1 = PB-4 | **fixed** for sizes, curves and signatures; the fix brought nothing false, but see RA-3 |
| PB-2 = PA-1 = XP-7 | **fixed** |
| PA-2 | **fixed**; a change made beside it brought RX-1 |
| XP-5 | **partly**: fixed without `algorithmRef`, not with one that leads nowhere (RX-2) |
| XP-6 | **fixed**; answer accepted |
| XG-1 | answer accepted |
| XP-4 = PB-3, PB-1, PB-5, PB-6, PA-3, PA-5, PA-8, XP-8, XP-9 | open as limits |

## Dissent

RA approves `cbom_in.rs` and did not try a reference to something that is no algorithm. **Decision: changes requested.** The file claims to read such keys, and an RSA-1024 passes every pack in silence. For RX-1, RA says low and RX medium: medium, because it undoes a warning that a gate relied on.

## Not checked

Signed input, AI assets in `diff`, all pairs of protocols, uploads of SARIF.
