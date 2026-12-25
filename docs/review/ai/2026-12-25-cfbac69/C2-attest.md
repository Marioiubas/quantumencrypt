# C2: statements and signed reports

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2`, compared with `98982a7`. Reports of the reviewers, with inputs, lines and fixes for every finding: [CA](reviewers/CA.md), [CB](reviewers/CB.md), [GX](reviewers/GX.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-core/src/one_reading.rs` | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | approved | none | none of its own (CB-2 low touches it) |
| `crates/aegisq-report/src/attest.rs` | `853e17e76bd166abe613b4964a77180b2f04a1fb6c9076c7d69864a88eb8a454` | **changes requested** | on severity: CA says low, CB medium | CB-1 medium |
| `crates/aegisq-cli/src/cmd/attest.rs` | `4621f7bd4df698f3384a8078f12c044e66b5c541b2491b91c80110b5c225ae22` | **changes requested** | CA approves, CB does not | CB-2 low, a stated rule is false |

## Read and checked

Both files in full (of the unit tests in `report/src/attest.rs` only the start), and `one_reading.rs`. Tried with keys made for this: other signer, altered bytes, wrong namespace, bad versions, text around the signature, two signatures, about 45 forms of allowed-signers files and about 20 forms of statements. All forgeries were refused.

## Findings

### CB-1 = CA-1, medium: a member `runs` turns off the check for keys in another case
`crates/aegisq-report/src/attest.rs:320-338`. The rest of V5-2. Run by the lead.

A signed later report with `"complete": false`, for `diff --require-signed --fail-on-new low`:

| Later report | Exit |
|---|---|
| `coverage` | 1, incomplete |
| `Coverage` | 2, refused |
| `"runs":[]` added, and `Coverage` | **0, the gate passes**, with a note that the report does not say if the scan was complete |

- **Cause:** any `runs` makes the document SARIF, and then no field names are checked. `diff` itself reads the file as a native report.
- **Fix:** decide the kind as `Snapshot::from_bytes` does. In `verify`, take a file for SARIF only if it is no AegisQ report.
- **Limit:** a trusted signer must have signed such a document, and the feature is off by default.

### Low
- **CB-2 = CA-2 = GX-7**, `crates/aegisq-cli/src/cmd/attest.rs:209`: `verify` says nothing about repeated keys when `serde_json` cannot read the document (byte-order mark, `1e999`, lone surrogate). The stated rule is false there.
- **CB-5**: the documents do not say that only the first line of a JSON Lines file is checked.
- **CB-9**, info: `attest` and `diff` ask for the kind of a document in a different order.

## Dissent

- CA rates CB-1 low, CB medium. **Decision: medium**, because a gate passes that must not.
- CA approves `cmd/attest.rs`, CB does not. **Decision: changes requested**, because a stated rule is false. Correcting the text is enough.

## Not checked

The cryptographic libraries, side channels, and signatures made by `ssh-keygen` on other systems.
