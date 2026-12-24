# Other work blocked on a review

An AI session read `docs/RELEASE_ACCEPTANCE_MATRIX.md`, `docs/REVIEW_STATUS.md` and `docs/AEGISQ_TRUST_MASTER_ROADMAP.md` at `63ed8187ff8c…` and listed what each says is waiting for a review. Reviewer and author are both AI models, possibly of the same family, so they can share blind spots. No human reviewed anything recorded here.

## Taken into this review

| Item (source) | Where the result is |
|---|---|
| R-16, 42 gated paths (matrix) | `SUMMARY.md` and the unit reports |
| Classification changes DA-4, DA-5 and the whole snapshot (review status, "Pending classification changes") | [C1-classification.md](C1-classification.md) |
| `experimental-signing`, AQ-11 and AQ-12 (matrix, section 6) | [C2-attest.md](C2-attest.md) |
| R-17, 15 timeline entries (matrix) | [policy-packs.md](policy-packs.md) |
| P0a design approvals (matrix, section 6; roadmap) | The P0a report |
| `experimental-ai`, `experimental-data-policy` source review (matrix, section 6) | The U5 and U10 reports |
| A-6, claims that a surviving mutant is equivalent (matrix, section 4) | The mutants report |
| FP-6, FP-7, C29 to C34 changes (review status, "Known gaps") | The reports of the paths they changed |
| Provider helpers, known-answer-test providers and the C harness: marked G-SEC in the review status, with no gated path (added by this session) | The provider-helpers report |

## Left out, and why

| Item | Why it is not done here |
|---|---|
| P0b | Left to the owner by the task. |
| Penetration test, external security assessment (matrix, section 9, item 7) | Needs an outside party. A source review does not replace it. |
| Accredited laboratory, any certification or validation | Only a laboratory can do it. |
| R-9, R-14, R-18: tags, release rehearsal, `gh attestation verify`; R-8: the `release` environment | Owner-only actions. |
| R-15, `1.0-signoff.md` | A signed statement by a named person. An AI session must not write it. |
| R-6, R-7, R-12, A-2: CI, scheduled jobs, release dry run | Blocked on repository settings and runs, not on a review. |
| R-4, A-3: 24 fuzz hours per target | Machine time, not a review. |
| R-5: performance on the named machine | A measurement on that machine. |
| R-3: rendering of the man page | A check with a tool, not a review. Not done here. |
| A-7: interoperability rerun by someone else | A rerun, not a review. This session did not rerun the interoperability suite. |
| Corpus version 2 labels, and the condition they put on `experimental-helpers` | Excluded by the task: the labelling rules bar AI agents, and the held-out sources must stay unread. |
| Labels of corpus version 1 and of the AI corpus | Not reviewed. Part of version 1 is the held-out split, which this session must not read, and a check of only the training split would not cover the published figures. |
| A-10: CodeProof side of the contract | Needs the other project. |
| Reviews for `release/1.0` (rc.1) | The pin is `dev/2.x`. An approval here counts for rc.1 only where the SHA-256 of the path is the same there; this session did not compare them. |
| Source of third-party libraries (AWS-LC, rustls, RustCrypto, libcrux, tree-sitter and others) | Only their use by AegisQ was read, except the vendored `hcl-edit` file that is gated. |
