# U9: policy rules

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U9-r1](reviewers/U9-r1.md), [U789-adv](reviewers/U789-adv.md) (adversary) and, for `evidence.rs` only, [U789-r1](reviewers/U789-r1.md). None saw another's result. U9-r1 read the author's answers for this unit before the re-runs of the old findings, but after its own findings were written.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-policy/src/rules.rs` (G-SEC) | `8546ed415d9843b13c8a31db8f731847bdc501515a16d3210aaf11eb47019fed` | **changes requested** (r1; the adversary approved the parts it read) |
| `crates/aegisq-policy/src/evidence.rs` (G-SEC) | `0dd838578294d0af25c04600a8f60d4739e0030fa04f3349e693f1b7b566cdef` | **approved** (3 of 3), low findings open |
| `crates/aegisq-cli/src/cmd/policy.rs` (not gated) | `f995e8a7767d597e4d7a8d648671c5a588c79db1163131409b25bf73f0b4794d` | **changes requested** |

The policy packs have their own report, [policy-packs.md](policy-packs.md).

**What held:** an incomplete scan no longer passes by default. A changed `aegisq.toml` is refused under a pinned rule file. Numbers of scopes, rules times matches, and memory are bounded. Errors and Markdown carry no text of the file.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U9b-1 | medium | Deleting `aegisq.toml` turns off a pinned rule that is limited to a scope: exit 0, no warning (`cmd/policy.rs`, `check_scopes`, the `_ => {}` arm; `rules.rs`, `PolicyCheck::new`). With the file the same report gives exit 2 or 1. A pull request can delete the file. Reproduced by the lead | Under a pin, a rule that names a scope the report does not define is an error; without a pin, a warning | r1-1 |
| U9b-2 | low | A report with a missing or unknown `policy_origin` is accepted under a pin, mostly without a note | Treat it as untrusted | r1-2 |
| U9b-3 | low | A report without coverage, and notes of the CBOM reader, show on stderr only; the JSON says `passed: true` | Put them in the JSON | r1-3 |
| U9b-4 | low | Rules that do not match still cost time without a limit: 4,096 rules (277 KB) and 20,000 findings take over 25 s. Threat T26 says this is bounded | Bound the product, or correct T26 | r1-4 |
| U9b-5 | low | `evidence.rs`: contradictions inside a report (complete, yet inconclusive; a summary that counts findings the list does not have) give no note | A note for each | adv-9 |
| U9b-6 | low | Some patterns that can never match still load without a hint | Hint for them too | r1-6 |

## The findings of 2026-12-23

| Finding | Result | Why |
|---|---|---|
| U9-F1, F3, F5, F6, F7 | fixed, answers accepted | Original inputs on both versions |
| U9-F2 | **partly**; answer not accepted in full | The original input is refused. Deleting the file has the same effect (U9b-1) |
| U9-F4 | **partly** | Memory is bounded, time is not (U9b-4) |

## Dissent

The adversary approved the parts of `rules.rs` it read and did not test the deletion. The lead reproduced it and follows r1. The missing check may be easiest to add in `cmd/policy.rs`, which is not gated; a gate there is suggested.

## Not checked

The author's tests were not run; the AI rule keys were read, and tested only lightly.
