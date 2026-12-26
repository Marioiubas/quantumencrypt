# C2: signed reports

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622`, compared with `cfbac69`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [CA](reviewers/CA.md), [CB](reviewers/CB.md), [X4](reviewers/X4.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-report/src/attest.rs` | `a10258f0ce8e977c44b645438e4c6d7605e8228624a77eea2ab375c26c47e97d` | approved | X4 calls CA-1 medium | CA-1 = X4-1 low, new; CA-4 = X4-8 low |
| `crates/aegisq-cli/src/cmd/attest.rs` | `8fdec676b5636364886494a29b07b3e1820b5403443bc5dd7ec56d3d607fb764` | approved | none | none |

## Read and checked

Both files in full, without their tests, by two reviewers who did not see each other's work. No way around a signature was found.

## Findings of this unit

### CA-1 = X4-1, low, new: `verify` builds the schemas again for each line
`crates/aegisq-report/src/attest.rs:360`, `:369-389`. A signed JSON Lines file of 2,000 short lines takes 1.2 s (before: 0.0 s). Repeated by the lead. A trusted signer is needed, and it fails on the safe side.
**Fix:** build the schemas once.

### Low and info

CA-4 = X4-8 (low, older): a repeated key is accepted when the text starts with a scalar. CA-5 to CA-8 (info).

## Dissent

X4 calls CA-1 medium for its time per byte. **Decision: low**, for the reasons above.

## Not checked

`ssh-keygen` is not on this machine, so OpenSSH was compared from knowledge. The inside of the signature libraries. Windows.
