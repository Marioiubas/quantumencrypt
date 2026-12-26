# U7 and U8: test vectors and reports

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622`, compared with `cfbac69`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [U89A](reviewers/U89A.md), [X4](reviewers/X4.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-report/src/diff.rs` | `92d53e60ba871ae1f629a7af13586b011d0a093f3d42abf688f41357cec59be9` | **changes requested** | U89A approves | X4-4 = U89A-3 medium; U89A-2 low, new |
| `crates/aegisq-report/src/cbom_in.rs` | `3e2e4ade5da6147c571229c4a769ac8f4e028f69d3f472b8ec8937a7ff5ae646` | **changes requested** | none | U89A-1 = X4-3, X4-2 medium; X4-5 low |

## Read and checked

The three files of U7 are unchanged (`acvp.rs`, `external.rs`, `json_in.rs`). `diff.rs` and `cbom_in.rs`: all code but the tests, by one reviewer and one adversary.

## Findings of this unit

### U89A-1 = X4-3, medium, older, the rest of GX-1, GX-2 and GX-4: the size of a key is lost
`crates/aegisq-report/src/cbom_in.rs:756-787`. The size counts only when the algorithm is called exactly `RSA`, `DH`, `FFDH` or `DSA`. `dsaEncryption` with 1024 bits passes the shipped NIST pack. Repeated by the lead.
**Fix:** decide by the family that was read, not by the spelling.

### X4-2, medium, older: see [C1](C1-classification.md)
Half of the cause is in `cbom_in.rs:631-650`. X4-5 (low) belongs to it: size or curve beside an algorithm that only an OID names.

### X4-4 = U89A-3, medium, older, the rest of GX-4: a weaker curve is "unchanged"
`diff.rs:677-703`. In a CBOM of another program a change from P-521 to P-224 gives exit 0 with `--fail-on-new`; to P-192 it gives exit 1. Repeated by the lead. The text does say that an unchanged finding has another value.
**Fix:** compare the strength in bits, as for a size.

### U89A-2, low, NEW: a good or neutral change is "worsened"
`diff.rs:662`, `:677`. Adding TLS 1.3, removing TLS 1.0, or writing `TLSv1.0` for `TLSv1` gives exit 1; before 0. Repeated by the lead. It fails on the safe side, but the statement is false.
**Fix:** compare the sets of weak versions, after one spelling.

### Low and info

None besides these.

## Dissent

U89A approves `diff.rs` and calls X4-4 low. **Decision: changes requested**: a gate passes a weaker key, and GX-4 was fixed for its example only.

## Not checked

CBOMs that other programs really wrote; only made inputs and the example of the repository. `--require-signed`.
