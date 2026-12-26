# C1: names of algorithms (ungated code)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `7691e3bca1432dcc9927b1383cd8ef44b5518165d9bbf3425926f5df711ed456`, compared with `328392d`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [PB](reviewers/PB.md), [XG](reviewers/XG.md), [V](reviewers/V.md).

The three gated files of this unit (`classification.txt`, `spellings.txt`, `one_reading.rs`) are unchanged and were approved earlier. They were not read again. PB ran the test that compares the snapshot with the code in a copy: it passes. This report is about `core/src/algorithm.rs` and `core/src/algorithm/names.rs`, which are not gated and decide the same thing.

## Finding

### PB-2, medium, new: a number of an OID or RFC is read as the size of the key
`crates/aegisq-core/src/algorithm/names.rs:903-914`. `rsaEncryption (1.2.840.113549.1.1.1)` is read as RSA-840, "classically-broken"; `RSA (RFC 8017)` as RSA-8017. The version before read RSA without a size.
Repeated by the lead for the gate: with this name before and after, a key that falls from 4096 to 1024 bits is "unchanged" and `diff --fail-on-new low` exits with 0. The version before exits with 1.
**Fix:** a number with a dot directly before or after it, or behind `rfc`, is no size. List A.

## Low

V-4 (older): the OID of a curve with `urn:oid:` or `OID.` before it is not read as that curve, so P-192 written that way passes the NIST pack. `docs/POLICY.md` says that it is read. PB-5, XG-4, XP-3: spellings that are not known; list B.

## Not checked

The tables as a whole were not compared with the standards again.
