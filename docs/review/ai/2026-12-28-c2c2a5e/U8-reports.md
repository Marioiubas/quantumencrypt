# U8: CBOMs of other tools

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `c2c2a5e2e8f4c20e617528899ebcd86f115cbb5447d6b2654553a9ea82fc3855` ("pin"), compared with `97dccee` ("old") and `b6f67ba` ("base"). Reports: [R](reviewers/R.md) (reviewer), [X](reviewers/X.md) (adversary), [V](reviewers/V.md) (lead). No suggested fix was built.

| Path | SHA-256 | Verdict | Open findings |
|---|---|---|---|
| `crates/aegisq-report/src/cbom_in.rs` | `4c9af549f192babe5a5190d032adc0e16e28c44a5e677dc162d16937d1dbc4e0` | **approved** (R, V; X did not test it) | list B: R-7 |

## Read and checked

R and the lead read all of it but the tests. R ran 360 keys and about 60 comparisons with `diff --fail-on-new high`. The lead ran some 12,000 random checks with `policy check`. **No violation and no failed gate of old is gone in the pin.** Some that `b6f67ba` has are gone; they were gone in `97dccee` too.

## Old findings

| Finding | Result |
|---|---|
| C-1, a key with more in its name, or an unknown OID, beside an `algorithmRef` | **fixed**: `server-ML-KEM-512`, `ML-KEM-512 public key`, `ML-KEM-512` and `ML-DSA-44` with an unknown OID, each with several references |
| `AES-128 key`, found by the author | **fixed** |
| List B: a second finding `unknown` beside a hybrid | **answer accepted**: `docs/SECURITY_ASSUMPTIONS.md:101` says that one key can have two findings |

## Open, list B

- **R-7, info, older** (`MAX_CLASSIFIED_CHARS`): a key name of more characters than are classified, with `RSA-1024` at its end and a reference to ML-DSA-87, has no second finding and no note. Whoever writes the CBOM can choose another name as well. A note would do.

## Not checked

Memory, the largest files, the tests of the file. The adversary did not try this file, so there is one view less than for the others.
