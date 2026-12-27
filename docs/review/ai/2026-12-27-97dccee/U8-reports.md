# U8: the CBOM reader

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `97dccee2a2c90303b4ee8993548f062bebf993a1e3f2fd49a5ef43bdd372f68e` ("new"), compared with `22909f2` ("old") and `b6f67ba` ("base"). Reports: [A](reviewers/A.md), [X](reviewers/X.md) (adversary), [V](reviewers/V.md) (lead). Results are given as new / old / base. No suggested fix was built.

## Verdict

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-report/src/cbom_in.rs` | `ab1ce4731d48943a7c85e3d58d702cfe3f50cdfdbd0facb84ecb6eb4f4747172` | **changes requested** | none | list A: C-1 medium, in two forms |

## Read and checked

A read the file whole, the lead 850-1010. A ran 988 kinds of key, X 32,832: no violation of old is missing in new, and no waiver covers more. Five trees went from scan to CBOM to `diff` with themselves without a change. No error text quotes a value. For keys named exactly `ML-KEM-512`, `ML-DSA-44`, `SLH-DSA-SHA2-128s` or `X25519MLKEM768`, with eight references, the lead saw `cnsa-2.0` and a deny rule hit in each.

## List A

### C-1 (A9, X C1), medium, older: the own name of a key is still dropped in two cases
`cbom_in.rs:911-935` (`own_algorithm_of_key`). Checked with `cnsa-2.0` as of 2036:

| Key | no reference | reference to a library | reference to ML-KEM-1024 |
|---|---|---|---|
| `ML-KEM-512` with an OID that is not known (`1.3.6.1.4.1.22554.5.6.1`) | 1 / 1 / 0 | **0** / 0 / 0 | **0** / 0 / 0 |
| `server-ML-KEM-512`, `ML-KEM-512 public key` | 1 / 1 / 0 | **0** / 0 / 0 | **0** / 0 / 0 |
| control: `ML-KEM-512` | 1 / 1 / 0 | 1 / 0 / 0 | 1 / 1 / 0 |
| control: `server-RSA-1024` | 1 / 1 / 0 | 1 / 1 / 0 | 1 / 1 / 0 |

A deny rule on the name gives the same. `ML-DSA-44` with the OID does the same.

**Cause:** in the first case the unknown OID makes the status `unknown`, which the condition takes for a name that says nothing. In the second the name is not recognised as exact, while the policy does read it in the finding of a key without a reference.
**Fix:** the second finding is only added and can hide nothing. So keep it, with the status `unknown`, wherever the name names an algorithm in the way the policy reads names.
**Why list A:** this is A-2 of the last review in other spellings. Adding a reference makes a violation go away, and `docs/STABILITY.md` promises the second finding.

## List B

- **A10 = X C2, info, new, documented:** a key `ML-KEM-768` that refers to `X25519MLKEM768` or `Kyber768` has an extra finding `unknown`, on which a rule on `unknown` fails.

## Not checked

Certificates that refer to such keys; the pack `eu-pqc-roadmap` on generated keys.
