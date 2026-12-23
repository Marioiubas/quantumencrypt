# P0a: privacy design review

AI review of design text. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. No human reviewed anything recorded here, and P0b is not part of it. Nothing in these designs is built, apart from the policy engine and `scan --ai`, so most findings rest on reading.

Reviewer reports: [P0A-s1](reviewers/P0A-s1.md) (security role), [P0A-c1](reviewers/P0A-c1.md) and [P0A-c2](reviewers/P0A-c2.md) (cryptography role, independent of each other), [P0A-adv](reviewers/P0A-adv.md) (adversary). [P0A-check](reviewers/P0A-check.md) then tried to refute the reports of c1, c2 and the adversary; it did not see P0A-s1, which finished later. All hashes match the handoff packet.

## Verdict per document

| Document | SHA-256 | Security role | Cryptography role | Result |
|---|---|---|---|---|
| `docs/design/privacy-architecture.md` | `4c9457da5dd21905adc9ea7c119cfc0ec87a546737d4e9cc0dc7d67f425be83e` | changes | c1 accept (section 11), c2 changes | **changes requested** |
| `docs/design/data-policy.md` | `ee37fff9817e012036a6866785876b1b87e8b50c7658d8b95f0ebe6e29aa57be` | changes | not in its scope | **changes requested** |
| `docs/design/pseudonymization-dlp.md` | `83fe0831105c1974b097c70c32742a6976aa276aaf0c37ec3604ba567ae6a8e5` | changes | accept for the parts it read (2.2.1, 2.2.2) | **changes requested** |
| `docs/design/vault-and-ledger.md` | `c2e06665b0cdc649a3801ea6dee7deb11746694ed384e6dfbc5be8e18dfb9652` | changes | changes | **changes requested** |
| `docs/design/aibom.md` | `2254c42f9bd5e7b9901b28c94f74447c0ad9afee769aaf6178035336e2614949` | accept as design | no question for this role | **accepted as design** |
| `docs/design/privacy-threat-model.md` | `1577bc7331361ebb7bc5f6159c6070c038cd1df912a80a3896c908d881256c63` | changes | changes | **changes requested** |
| `docs/review/P0A_ADVERSARIAL_TEST_PLAN.md` | `e20613c47e6a7683d86f14d6799cb39692a2b46d59fe58ea4c83ec3d6c5ae112` | tests to extend | changes | **changes requested** |
| `docs/review/P0A_REMEDIATION_MATRIX.md` | `729556c04a5f786a5fbc97696d8b73dc0af76266294d14803ee367ad0f02c332` | two entries do not match the text | c1 accept, c2 changes (info) | **changes requested** |
| `docs/review/P0A_TEST_VECTORS.md` | `b05e4b62ea925f1a18154ad799258a18ce0b3a4e292c5a75b2850d625c8f7d5c` | not checked | c1 accept, c2 changes (low) | **changes requested** (F36: byte agreement is asked for randomised outputs) |
| `docs/review/P0A_CRYPTO_SECURITY_REVIEW.md` | `5b5c27f1d0525aae984ee8bb97e7811644a79884ce490dd182c5d101d90c09f4` | read as context | c1 accept | **changes requested**, small: it names six result classes, the design has seven; its status should follow the table of the 23 findings below |

The review input `p0a-owner-design-review-2026-12-13.md` was read as input and not judged. No reviewer rated a finding high after the refutation.

## Medium findings

F1 to F14 are described with lines, scenario and fix in [P0A-check](reviewers/P0A-check.md).

| ID | Finding | Source |
|---|---|---|
| F1 | A revoked credential can become `valid` again, because revocation does not change the version record | adv-1 |
| F2 | Kill-switch state has no maximum age, so a replica that is cut off keeps sending | adv-2 |
| F3 | Taint can be lost when the taint store fails over or is restored | adv-4 |
| F4 | Velocity counters and the `jti` replay cache have no shared store or atomic check | adv-5 |
| F5 | `declassify` can overwrite a later taint raise | adv-6 |
| F6 | The checkpoint signer's commit order is undefined. After a lost KMS reply it can sign twice or stop | adv-7, c1-5, c2-10, s1-3 |
| F7 | A signer restored from a backup can sign a fork; the first checkpoint is undefined | c1-7, c2-9, s1-3 |
| F8 | The "rollback-resistant" version record may rest on a signature alone. Restoring the store and the record together passes | c1-4, c2-6, s1-4 |
| F9 | The erasure hierarchy leaves out the ledger's keys. A wrapped epoch key can be restored from a backup | adv-8, c2-7 |
| F10 | A replica lost with its disk leaves a silent gap in the ledger | adv-9 |
| F11 | Shortening the retention time lets an insider delete the evidence of the shortening | adv-10, c2-12 |
| F12 | Recipient E1 "beside" the KMS recipient is exactly the deferred E2 | c1-3a, c2-1 |
| F13 | Removing a recipient makes a dataset unreadable until it is wrapped again; AT-16 cannot be met | c2-4, c1-10a |
| F14 | The inbound TLS leg names no setting that turns resumption off; rustls servers have it on by default | c2-14 |
| F43 | **`redact` can declassify `restricted`.** pseudonymization-dlp.md says no transform can and that policy cannot relax it. data-policy.md leaves it open, and the built engine allows it in `transform` mode: `policy lint` exits 0 with warnings, and restricted data is allowed to a destination that fails its class. `fail-closed` denies it. The owner has to answer decision 6 of data-policy.md. Reproduced by the reviewer | s1-1 |
| F44 | The checks meant to keep an unverified TLS client out of the gateway (TLS-01) can be passed: a crate that sets rustls' public fields, client options such as "accept invalid certificates", SDKs with their own TLS, and dependencies behind features that are off. Partly tried, partly by reading | s1-2 |
| F45 | No limit on the size, ratio, depth or parts of a request body, although PS-04 asked for one | s1-5 |
| F32 | `InUse` has no failure transition in the TLS connection machine, so a connection cut in mid-response could return to the pool. The refuter rated it low. The lead takes the security role's medium: one tenant's bytes could reach the next request | s1-6, c1-15, adv-12.3 |

Low findings: F15 to F42 in P0A-check, and s1-7 to s1-17 in P0A-s1.

## G-CRYPTO items

"Accept" means as a direction for the design, not for an implementation.

| Item | Result | What is needed |
|---|---|---|
| C1 | changes requested | F8; a tag length of 16 octets; one message per data key |
| C2 | changes requested | AWS alone could be accepted; Azure wraps with RSA and has no context |
| C3 | changes requested | F12; a decision on key commitment; both reviewers prefer K1 |
| C4 | accept (c2 dissents because of E1) | E3 needs a published definition first |
| C5 | **cannot be decided** | No construction is given |
| C6 | changes requested (c1: cannot be decided) | F13 |
| C7 | changes requested (c1: accept, with items before implementation) | F9 |
| C8, C9 | changes requested; the open platform fields cannot be decided (P2) | The report-data formula and the text on Auth mode |
| C10 | accept | Wording F34 and F35; the claim in F9 |
| C11 | changes requested, small | Domain tags in their final form (F26) |
| C12 | changes requested | F6, F7, and checks of time and key fields (F19) |
| C13 | changes requested (c1: accept) | F11 |
| C14 | changes requested | F8, F13, F20, F21 |
| Surrogate randomness | accept | 128 random bits are enough; both checked the numbers |

## The 23 findings of the review input

The security role compared each with the text.

- **Resolved (15):** TLS-02 (outbound; F14 is open inbound), TLS-03, TLS-04, PS-03 (first release, plain text only), PS-05, LD-02, LD-03, LD-04, LD-05, LD-06, LD-07, VK-01, VK-03, VK-05, VK-07 (as design only).
- **Partly (8):** TLS-01 (F44), PS-01 (F43), PS-02, PS-04 (F45), LD-01 (F6, F7), VK-02 (F8), VK-04, VK-06.

The cryptography role is stricter on two of the first group: F9 leaves VK-03 incomplete, and F11 concerns LD-03. The lead counts TLS-02, VK-03 and LD-03 as not fully resolved, which gives 12 resolved and 11 partly.

## Questions of the handoff packet

| Question | Answer |
|---|---|
| Does the matrix match the text? | Yes, except PS-01 (`redact`) and PS-04 (input size) |
| Which "unverified" rows carry weight? | Closed here at the source: a hybrid-only rustls client sends no classical share (captured), rustls enforces the downgrade sentinel, the RFC 8785 errata change nothing. Still to verify before use: how each KMS reports destroyed keys, what Google Cloud and Azure log, the current-version marker outside AWS |
| State machines without a failure transition? | TLS connection, intent and outcome, checkpoint acceptance, credential cache, erasure. The mapping kill switch leads to two states |
| Are the planned tests sufficient? | Not AT-01, 02, 03, 05 to 09, 11 to 13, 16, 18, 19 and 22, for the reasons in the reports. The reviewers did not agree on all of them |
| Does the plan put work before a design it needs? | Yes: W1-10 depends on part 1 of the vault design and writes records of part 2 |
| Group list and no classical fallback (C) | Correct |
| Turning resumption off (C) | Removes the concern outbound; F14 inbound |
| Dependency ban and source checks (S) | Not enough: F44 |
| Customer CRLs and short-lived certificates without OCSP (S) | Acceptable for internal legs, and for provider legs as a recorded residual risk. An expired CRL must count on every profile |
| An application byte before `Verified`? (S) | Not in the machine as drawn |
| Intent before every provider leg (S) | Reroutes and tool calls are named, retries after a write are not |
| Can a detector hit loosen a decision? (S) | No way found, in the text or the engine |
| `uncategorised` and project waivers (S) | The gap is closed as described; a waiver from a project file is refused |
| Binding set and authorization age (S) | Nearly complete: no destination, and taint raises are not epoch events. 30 seconds is acceptable |
| Seven-step pipeline, plain-text first release (S) | Sufficient for text; tool arguments need clearer text |
| Streaming limits, `buffer-full` (S) | The default is right; the total memory of all buffers has no limit |
| One data key per unit (C) | Yes, it removes the nonce problem |
| Cache identity and `T_inv` (S) | Acceptable with F1, and with an exit from `stale` |
| Nine signer invariants (S) | Right for a signer with intact state; not enough after a restore |
| Offline and online verification (S) | Acceptable; keep `content_tag` off |
| RFC 8785 restrictions (C) | Sufficient |
| Ratchet text, independent epoch keys (C) | Right, and the right preference |
| Agility fields, archival path (C) | Needed and not sufficient: nobody checks them against a trusted time |
| `scan --ai` without network (S) | No network call in one traced run on a small tree |
| Threat rows P101 to P123, G51 to G74 (S) | Every finding has a row. F2 to F5, F44 and F45 lack an adequate one. The gaps name no owner |
| Cryptographic threat rows (C) | Most are fair. P92, P93, P97, P102, P111, P116, P118, P119 and P120 claim more than the text gives |

## Not checked

Test-vector content (no vector exists), most Google Cloud and Azure claims, CMS, CT and RFC 3161 texts for the security role, and the sources of the findings that P0A-check marks "plausible". The lead read the reports and the questions and did not repeat the reading of the designs. F43 was reproduced by one reviewer with the prebuilt binary.
