# P0a: privacy and vault design documents

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [P0A-r1](reviewers/P0A-r1.md) (security and cryptography, and the old findings), [P0A-adv](reviewers/P0A-adv.md) (adversary). Neither saw the other's result.

These are designs, mostly without code. The findings come from walking through the texts; nothing was reproduced in a running gateway. An approval here is of a text only and closes no G-CRYPTO item. The files are the same at the pin and at `352b820c682b`.

| Document | SHA-256 | Verdict |
|---|---|---|
| `docs/design/data-policy.md` | `a53d2785782954aa096448185743407e7d4c231a08423f2263bfcfd7ceaab73c` | **changes requested** (adversary; r1 approved) |
| `docs/design/pseudonymization-dlp.md` | `ebe6a1ba0897684529653c3f4b1520e77fd3c468629d370176ec8bdc2230e1c7` | **changes requested** (both) |
| `docs/design/privacy-architecture.md` | `49e820343a3cd887c821169215fdabbeae471514c3ea31884e82c62e54f16433` | **changes requested** (adversary; r1 approved) |
| `docs/design/vault-and-ledger.md` | `0f74c0892867ed48f573feab9a73391bbd7f26782740c807aa682bb95c2e39e8` | **changes requested** (both) |
| `docs/design/privacy-threat-model.md` | `b0154a5b5b2ca978cf133955575d5a48089029b90d786434ec09014043d38d0e` | **changes requested** (both) |
| `docs/review/P0A_ADVERSARIAL_TEST_PLAN.md` | `8ec8d5dd9e04dcbe87b9b530b97849eafd85187a2d34cee49b78c75cdefd8e1d` | **changes requested** (both) |
| `docs/review/P0A_TEST_VECTORS.md` | `05dde161f20cb93f45e145d8b1aa8839d866ba49e81b9f692eef6ff872984de5` | **changes requested** (adversary; r1 approved): it depends on definitions that are missing (P0Ab-12). No vector is computed yet |
| `docs/design/aibom.md` | `2254c42f9bd5e7b9901b28c94f74447c0ad9afee769aaf6178035336e2614949` | **approved** (both), low findings open |
| `docs/review/P0A_CRYPTO_SECURITY_REVIEW.md` | `53d5f9c16f740755c96683ee4c7503fff717ecf1d6989d125e51493ee6386ac5` | **approved** (r1 only) |
| `docs/review/P0A_REMEDIATION_MATRIX.md` | `ecbd52988af26e5e3bb3ae33579f2f0abad7d23a9ee4c7cb1737187b737820c9` | **approved** (r1 only); two rows need an update after the fixes |
| `docs/review/P0A_HANDOFF.md` | `c562830abe245853a5f3423363d252759fc68a36aa90a48e7037d406357c4ea6` | **approved** (r1; the adversary read it without objection) |

**What held:** no way was found for a project to loosen its organisation's policy by outcome, to move a ciphertext or surrogate between namespaces, to race the counters or single-use tokens, to roll back the signer while the anchor is intact, or to reuse a TLS connection across identities. The arithmetic on collisions and reservations is right.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| P0Ab-1 | high | **A transform that found nothing still lowers the class.** `data-policy.md:192` lowers the class when the flow may declassify, whatever the transform did; line 109 says that a part in which no detector fires keeps its class. W1 has no detector for names and addresses, so with `pseudonymize` and `declassifies_to = "internal"` they reach the external model unchanged. The offline engine follows line 192 (`engine.rs`, `declassified`, about line 1073). `restricted` data is not affected. The lead read both lines and the code and agrees | Lower the class only when the transform acted on every category of the part, by a field drop or a detector declared for it; correct line 192, line 109 and the engine | adv-1 |
| P0Ab-2 | medium | **A restore revives a revoked credential version.** The reconciliation revokes only versions that the old record does not list (`vault-and-ledger.md:113`, threat P127, AT-12). A version revoked after the backup is listed as good, and the newer good one is revoked | Keep every version unusable until it is checked against the ledger and the provider | r1-1, adv-4 |
| P0Ab-3 | medium | **The last DLP check redacts what was just restored**, or stops the answer (`pseudonymization-dlp.md:614-619, 684-697`, AT-05). This contradicts test 8 of its section 14 | Exempt values restored for this sink | r1-2 |
| P0Ab-4 | medium | "Canonical form" of a value is not defined, so a lookalike can share a surrogate with the genuine value and be restored in its place (`pseudonymization-dlp.md:261`) | Use the exact code points as the key | adv-2 |
| P0Ab-5 | medium | After a correct restore, a principal whose floor record is newer than the backup starts at `default_class` (`privacy-architecture.md:374`) | No record of the new incarnation means `restricted` for one floor period | adv-3 |
| P0Ab-6 | medium | Log probabilities, reasoning and error fields, JSON numbers and object keys are not inspected; no result is stated for an unknown response field (`pseudonymization-dlp.md:760`) | Inspect or drop each | adv-5 |
| P0Ab-7 | medium | Two flows with the same transform have no rule for merging `categories` and `rehydrate_to` (`data-policy.md:192`) | Union of the categories, intersection of the sinks | adv-6 |
| P0Ab-8 | medium | Secret detectors without a stated length do not run in the default streaming mode, and nobody is told (`pseudonymization-dlp.md:1002`) | Buffer the whole answer, and a lint | adv-7 |
| P0Ab-9 | medium | A deleted document returns with a restored snapshot (`pseudonymization-dlp.md:1226`) | A deletion journal outside the store, replayed first | adv-8 |
| P0Ab-10 | medium | A classifier time-out is both "continue at the default class" and "deny" (`privacy-architecture.md:188, 642`) | Deny | adv-9 |
| P0Ab-11 | medium | A label that is present but not mapped falls to `default_class` without a word (`data-policy.md:89`; the engine does so too, about line 603) | Treat it as `restricted` and report it | adv-10 |
| P0Ab-12 | medium | Signed and hashed ledger content is not fully defined: `stream_set_hash`, the order of lists, the first number, `policy_hash`, missing record fields. Two correct programs would disagree (`vault-and-ledger.md:540, 672, 723`) | Define each | adv-12; r1-3, 5, 8, 9 in part |
| P0Ab-13 | medium | The order of writing the version record and the freshness counter is not stated; a restore in between passes (`vault-and-ledger.md:112`) | Counter first; any difference denies | adv-13, r1-3 (low) |
| P0Ab-14 | medium | Object keys chosen by a caller, such as an e-mail address, enter the permanent ledger through `field_path` (`vault-and-ledger.md:558`) | Only names of the typed model | adv-11 |
| P0Ab-15 | low, info | About 20 smaller points: skew limit on a quiet ledger, a second checkpoint with the same number after a signer restore, single-use token ids and ordinary OIDC tokens, buffers missing in the memory reservation, one or two operators, time zones of dates, and others | See the reports | r1-3 to 16, adv-14 to 24 |

## The findings of 2026-12-23

| Finding | Result | Why |
|---|---|---|
| P0A-F1 to F7, F9 to F14, F16 to F19, F21 to F45 | fixed in the text, answers accepted | Each compared with the present text; some have a low remainder, listed in the table of P0A-r1. For F43 one test of the engine was run and passes |
| P0A-F8 | **partly**; answer not accepted in full | The reconciliation can lose a revocation (P0Ab-2) and the source of freshness is not fully defined (P0Ab-13) |
| P0A-F15 | fixed as raised | The new text brought in P0Ab-3 |
| P0A-F20 | open, by decision | Stated honestly in the documents |

## Dissent

- r1 approved three documents for which the adversary asked for changes. r1 did not raise these points; the lead checked P0Ab-1 in text and code, and read the adversary's quotations for the others. A document with a medium finding is not approved.
- P0Ab-13: r1 said low, the adversary medium. The lead takes medium, because a revocation can be lost.

## Not checked

Statements about vendors that the documents mark "to confirm"; most RFC citations; any implementation. No vector exists to compute. The adversary did not read the matrix and the cryptography review.
