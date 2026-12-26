# U6: probe

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622`, compared with `cfbac69`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [U6A](reviewers/U6A.md), [CB](reviewers/CB.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-probe/src/lib.rs` | `ded4a986280432806c024bc9704a413621dcbbaef50b3d19d94ee66eef95ca56` | approved | none | none |
| `crates/aegisq-probe/src/tls.rs` | `4007d3e3a67cc6346994ac08745743f4862f4a5ce2dfe5dc4e6e4fec41546a97` | approved | none | U6A-1 = CB-3, U6A-2 low, new; CB-4 info |
| `crates/aegisq-probe/src/ssh.rs` | `8bf57ef2bcf4e44a57a5792a840e82350cc9db14baaa3271e4af46fa4ed790f4` | approved | none | none |
| `crates/aegisq-probe/src/legacy.rs` | `31e4aa3dbb79b74bb1a6dabc2e6d175cce429f40bcbfc2e085358b9126461c94` | approved | none | none |
| `crates/aegisq-probe/src/tls12.rs` | `e0115714d9b402308f1e52ae0b33ad96dab14365aaec00b95051c9636a055e7b` | approved | none | none |

## Read and checked

U6A read all code of the five files and ran the probe against local servers. CB read the TLS files as cryptographic code.

## Findings of this unit

No finding of high or medium severity.

### U6A-1 = CB-3, low, new: a server with TLS 1.0 or 1.1 only is not asked for a second certificate
`crates/aegisq-probe/src/tls.rs:548-550`. The probe says "complete" and exits with 0 although the server also has an RSA-1024 certificate; the version before said "incomplete". Confirmed by the lead by reading.
**Fix, or a sentence in the text:** ask, or count it as a gap.

### Low and info

U6A-2 (new): the answer `protocol_version` to the second question for TLS 1.2 counts as "no other certificate". U6A-3 (info): the threat model gives an old number of connections. CB-4 info.

## Dissent

None.

## Not checked

**No adversary tested the probe:** X2 had no budget left for it. STARTTLS and SOCKS, servers other than OpenSSL and simulated ones, IPv6.
