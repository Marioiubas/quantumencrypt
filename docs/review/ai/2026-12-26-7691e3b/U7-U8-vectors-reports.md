# U7 and U8: test vectors, reports and comparison

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `7691e3bca1432dcc9927b1383cd8ef44b5518165d9bbf3425926f5df711ed456`, compared with `328392d`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [PB](reviewers/PB.md), [XG](reviewers/XG.md), [V](reviewers/V.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-report/src/diff.rs` | `5d4c23e207d84276ac8f9a5eb3c15de708a513536d867e89c3bc4585c8e46f34` | **changes requested** | V approves the changes, without PB-1, PB-3, XG-1 | PB-1, PB-3, XG-1 medium; PB-4, PB-6, PB-7, XG-3, XG-7 low; XG-8 info |
| `crates/aegisq-report/src/cbom_in.rs` | `6f3504f6f7ad5bf1eb9f18af19fe7540324cc224df6bc3c2273b0acaee4e29d9` | **changes requested** | V approves the changes, without PB-1, XG-2 | PB-1, XG-2 = V-5 medium; PB-5, XG-5 low |

`acvp.rs`, `external.rs` and `json_in.rs` are unchanged and were approved earlier.

## Read and checked

PB read both files; XG gave the rules 338,790 weak names and values: none is caught by the version before and missed now. The size of a key counts under every name now (U89A-1), and an unusual size beside RSA is seen (X4-2).

## Findings of this unit

**Three of the four came with the fix of X4-4 and U89A-2.** For PB-1 and XG-1 the lead ran both versions: `diff --fail-on-new low` exits with 1 in `328392d` and with 0 now.

### PB-1, medium, new: a suite is read as a version of TLS
`diff.rs:663-673`, `cbom_in.rs:1043` (`weak_versions_of`). `TLS_RSA_WITH_3DES_EDE_CBC_SHA` contains a 3 and is read as SSLv3; every `SSL_...` name as "SSL". SSLv3 or further weak suites that are allowed beside such a suite are "unchanged".
**Fix:** use the versions only when the whole entry was understood as one.

### XG-1, medium, new: a smaller key is "unchanged" once the strength is rated
`diff.rs:705`, `:723`. 3DES 168 to 56, ECDSA 192 to 160, AES-CBC 256 to 128 beside a stated level that did not change.
**Fix:** with equal strength, compare the size within one family.

### PB-3, medium, new: the strength is worked out again for every occurrence
`diff.rs:731-755`. A CBOM of 2.2 MB with 100,000 occurrences: 42 s of CPU, before 1.2 s. The time grows in proportion.
**Fix:** keep it once for each algorithm.

### XG-2 = V-5, medium, older: SHA-3 with its size beside the name is compared the wrong way round
`cbom_in.rs:651`. 512 to 256 is "improved", 256 to 512 "worsened". Name and size in two fields is how CycloneDX writes a hash.
**Fix:** a size that was filled in as the default is not the name's own.

### Low, list B

PB-4 and XG-3 (new, false alarms), PB-5 to PB-7, XG-4, XG-5, XG-7, XG-8.

## Dissent

V calls XG-2 low, list B. **Decision: medium, list A**: "improved" for a decline is a false statement about an ordinary input.
