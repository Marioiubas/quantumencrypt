# U10: data policy

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `7691e3bca1432dcc9927b1383cd8ef44b5518165d9bbf3425926f5df711ed456`, compared with `328392d`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [XP](reviewers/XP.md).

All six gated files (`format.rs`, `resolve.rs`, `engine.rs`, `flowset.rs`, `fixture.rs`, `replay.rs`) are unchanged and were approved earlier. **This time an adversary tested them**, which the last review could not do.

## Checked

XP resolved 16,984 random projects and made 960,000 decisions: none was looser than the policy allows. `--fail-on-change loosening` found all 1,307 weakened policies among 5,691 pairs. The slowest input, about 1 MB of policy and 1 MB of fixtures, took 43 to 66 s of CPU and was then refused; `docs/POLICY.md` states that bound.

## Findings of this unit

XP-2, info, older: a fixture may switch off a destination that the policy does not declare, without a note. List B.

## Not checked

`lint.rs` and `mod.rs` were not read; separate waiver files.
