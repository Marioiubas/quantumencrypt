# C1: classification of algorithms

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2`, compared with `98982a7`. Reports of the reviewers, with inputs, lines and fixes for every finding: [CA](reviewers/CA.md), [CB](reviewers/CB.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | `710307adf2eda1c29ed71fff52115964c29562c6e3ff486ce6612fcadbfaa500` | approved | none | CA-4 low; CB-6, CB-7 info |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | `a51761fb209a5c135e579237034c83b49e8674b22a27faab96a50b58cd1e517e` | approved | none | CB-8 info |

## Read and checked

- Both snapshots: every changed row, and in `classification.txt` every row and KMS line that is quantum-resistant or hybrid. Not every row of an elliptic curve.
- All 1932 lines of `spellings.txt` against the built program: no difference in algorithm or status, except 58 lines `(none)` that print "unrecognised".
- 221,282 generated names, old against new: no name became safer.
- OIDs, levels and classical bits of the post-quantum families: from the reviewers' knowledge of the standards, not from the documents.

## Findings

| ID | Severity | Place | What |
|---|---|---|---|
| CA-3 = CB-3 | low | `algorithm/names.rs:1631`, `:1737` (ungated) | `HashML-DSA-87-with-SM3` and other digests without a rating are dropped, and the name stays quantum-resistant. The rule in the header of the file says otherwise. Run by the lead |
| CB-4 | low | `algorithm/names.rs:1287` (ungated) | Names read as a TLS suite skip the check for unread parts: `TLS_CHACHA20_8_POLY1305_SHA256` is quantum-resistant. Run by the lead |
| CA-4 | low, new | `algorithm.rs:265` (ungated) | Classical strength of DSA with large keys is higher than the truth |
| CB-6 to CB-8 | info | both snapshots | `AES-192-XTS` has a level; tag lengths of HMAC and UMAC are treated differently; two names for one SLH-DSA value |

**Fix for CA-3 and CB-4:** a digest or a part without a rating beside a post-quantum name makes the status `unknown`, also for names read as a suite.

**Question for the owner** (C-1 in the package): DSA at every size is called `classically-broken`. The direction is safe. As a statement about cryptanalysis it is wrong for DSA-2048 and DSA-3072, so the documents should say that the status means "broken or withdrawn".

## Not checked

The standards themselves were not opened. The snapshots are what the code prints; the code that makes them (`algorithm.rs`, `algorithm/names.rs`) is not gated, and only its changes were read.
