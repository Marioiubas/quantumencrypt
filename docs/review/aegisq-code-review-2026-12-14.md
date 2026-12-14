# AegisQ code review input, received 2026-12-14

Source: provided by the owner (Marios Xenos) in the development session on 2026-12-14. The reviewer's name and independence are **not recorded here**. Until the owner records a named, independent human reviewer (and, for G-CRYPTO, a cryptographer) in `docs/reviews/LEDGER.toml` against exact file hashes, this document is review *input*, not a recorded review. Its disposition for the two G-CRYPTO files is **changes requested**: it approves nothing.

The review baseline is not stated; it was received when dev/2.x was at `2bddd9f`. Each finding is checked against the current code before any change (section 7).

The reviewer's own framing: some findings are directly visible implementation defects; others are security requirements for future integration, or candidates that need a regression test. They are not 16 confirmed exploitable vulnerabilities.

## 1. Most important findings

| ID | Priority | Finding |
|---|---|---|
| AQ-01 | High | Policy waivers can produce a transformation-required outcome without a complete transformation plan. |
| AQ-02 | High (candidate) | Policy decision ranking may discard distinct transformation obligations when combining decisions. |
| AQ-03 | High | Missing runtime counters do not trigger configured limits. Production enforcement needs authoritative counters. |
| AQ-05 | High | The external benchmark provider uses an unbounded response queue, creating memory-exhaustion risk. |
| AQ-06 | High | Incomplete CBOM imports and duplicate identities can undermine evidence comparisons. |
| AQ-12 | High (integration) | A valid report signature does not establish freshness, deployment authorization or the required signer role. |
| AQ-08 | Medium to high | Filesystem checks followed by separate file opens introduce race conditions. |
| AQ-11 | Medium to high | Attestation JSON parsing needs stricter duplicate-field handling and semantic validation. |

## 2. Policy engine (the reviewer's biggest concern)

Files: `crates/aegisq-policy/src/data/format.rs`, `resolve.rs`, `engine.rs`, `replay.rs`.

AegisQ is expected to take part in Noetform Trust's decisions about whether data may be transmitted, transformed or processed, so an incorrect policy decision could affect the whole platform.

Required enforcement behaviour: stop treating policy decisions as merely ranked outcomes. An authorization decision should carry its complete obligations: destination, transformation requirements, data classification, credential scope, limits and policy provenance. A decision must not become executable simply because its outcome is allow-with-transform.

## 3. Cryptographic review

| File | Assessment |
|---|---|
| `crates/aegisq-report/src/attest.rs` | Changes requested |
| `crates/aegisq-cli/src/cmd/attest.rs` | Changes requested |

Good choices noted: an established SSH signature implementation, namespace verification, allowed-signer checks, and verification against the exact report bytes. The reviewer did not establish a cryptographic primitive failure or a signature-forgery vulnerability in the inspected code.

The main concern is authenticity versus authorization:

| A valid signature can establish | It does not by itself establish |
|---|---|
| Integrity of the signed bytes | Accuracy of the report |
| Possession of an authorized signing key | Authorization to deploy a particular model |
| Authenticity relative to a configured trust store | Freshness of the evidence |
| Signature namespace | Compliance with the current policy |
| Cryptographic verification | Independent security approval |

For Noetform, evidence needs both cryptographic authenticity and contextual authorization before it can influence deployment decisions.

## 4. Remaining findings

| ID | Area | Required improvement |
|---|---|---|
| AQ-04 | Policy replay | Compare complete security obligations and fixture identities, not just outcome labels |
| AQ-07 | Network probing | Introduce absolute end-to-end deadlines |
| AQ-09 | OCI discovery | Verify content digests rather than relying on declared digest paths |
| AQ-10 | SSH discovery | Strengthen packet completeness and structural validation |
| AQ-13 | Allow-list parsing | Bound file sizes, entry counts and processing complexity |
| AQ-14 | MCP discovery | Distinguish mutable version tags from immutable dependencies |
| AQ-15 | Cryptographic benchmarks | Strengthen ACVP input validation and test-vector identity |
| AQ-16 | Key-material discovery | Eliminate potentially excessive parser work and improve malformed-input tests |

## 5. Practices the reviewer noted as sound

Private-key recognition does not record private key contents. Archive scanning generally works without extracting untrusted archives onto the filesystem. Several parsers have explicit resource limits. Network probing uses allow-listed targets. Experimental cryptographic functionality is marked as unreviewed. Most concerns are about composition, evidence integrity, resource exhaustion and enforcement boundaries, not a need to redesign AegisQ.

## 6. Remediation order (the reviewer's)

1. Policy correctness: AQ-01, AQ-02, AQ-03, AQ-04.
2. Evidence integrity and cryptographic authorization: AQ-06, AQ-11, AQ-12.
3. Resource exhaustion and filesystem safety: AQ-05, AQ-07, AQ-08, AQ-13, AQ-16.
4. Discovery and protocol accuracy: AQ-09, AQ-10, AQ-14, AQ-15.

## 7. Triage against the code

Pending: each finding is checked against `2bddd9f` and marked confirmed (with the code location and a failing test where one can be written), partly confirmed, or not reproduced (with the evidence).
