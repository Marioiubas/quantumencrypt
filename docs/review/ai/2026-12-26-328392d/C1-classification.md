# C1: classification of algorithms

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622`, compared with `cfbac69`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [CA](reviewers/CA.md), [CB](reviewers/CB.md), [X4](reviewers/X4.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | `a51a108bf968b5895adda05c6907284d072759e9605bbda062a463cf2f16b151` | approved | none | CA-3 low; CB-5 info. CA-2 and X4-2 have their cause in `algorithm/names.rs` |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | `0b5a41c9d0afbaf1b2490427b8cd63b3aa7fc6cda804f03cd20a57f0b425aebf` | approved | none | CB-5 info |

## Read and checked

Every row of `classification.txt` was judged by CA, and every row with a safe status by CB. In `spellings.txt` the changed rows and those with a safe result were judged. Both also read the code of the ungated `algorithm.rs` and `algorithm/names.rs`.

## Findings of this unit

### X4-2, medium, older: RSA below 1024 bits and unusual sizes are not read beside `rsaEncryption`
`crates/aegisq-core/src/algorithm/names.rs:880-890` (ungated), with `cbom_in.rs:631-650`. A CBOM with `rsaEncryption` and `parameterSetIdentifier` 512, 768, 1023 or 2047 is only "quantum-vulnerable", and the shipped NIST pack passes (exit 0). With 1024 it fails (exit 1). Repeated by the lead.
**Fix:** for a name of the RSA family, take any plain number from 256 to 16384 as its size.

### CA-2, low, new: a name with a too short digest reads as safe
`names.rs:1670-1676`. `SHAKE-128-HashSLH-DSA-...` and `SHA2-256-with-HashSLH-DSA-SHA2-256s` are "quantum-resistant, level 5" now; the version before was careful with them. Repeated by the lead. A false safe claim, so it is on list A although it is low.
**Fix:** compare a digest before the name with the parameter set, as is done for one behind it.

### Low and info

CA-3 = CB-1 = X4-6 (low, older): an unknown digest in the name of a TLS suite is dropped. CB-5 (info): what the snapshot test does not bind. X4-7, X4-9 (info).

## Dissent

None. CA and CB both note, as a question for the owner and not as a finding, that FN-DSA is rated resistant while its standard is, to their knowledge, not final.

## Not checked

The standards were not opened: facts are from memory. Unchanged rows of `spellings.txt` without a safe result.
