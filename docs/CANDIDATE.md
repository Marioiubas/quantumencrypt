# The frozen implementation candidate

Status: frozen since 2026-12-22, on the owner's instruction of that day: "Freeze the current implementation for security qualification." This is the **sixteenth candidate**, of 2026-12-28. The eleventh AI review read the fifteenth, `97dccee`, and asked for changes in two of 59 gated files and in one that is not gated ([its summary](review/ai/2026-12-27-97dccee/SUMMARY.md)). This one holds the fixes ([RESPONSE.md](review/ai/2026-12-27-97dccee/RESPONSE.md)). The twelfth AI review read it on the same day and asked for no change before a long fuzz campaign ([its summary](review/ai/2026-12-28-c2c2a5e/SUMMARY.md), [RESPONSE.md](review/ai/2026-12-28-c2c2a5e/RESPONSE.md)). Written by the implementing agent. Freezing a candidate is not a review.

| | |
|---|---|
| Implementation commit | `c2c2a5e2e8f4c20e617528899ebcd86f115cbb5447d6b2654553a9ea82fc3855` (`dev/2.x`) |
| Implementation digest | `add0078d70e1ef3b495d3ae65e0147c286acc1fb8d7aca0c2fdc546ad5b304a0` |
| Files | 215 (51 of them the vendored HCL parser), listed with their SHA-256 in [review/CANDIDATE.sha256](review/CANDIDATE.sha256) |

This is the candidate that qualification evidence is about: fuzzing hours ([fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md)), and a review of its hashes. The [review packages](review/packages/) pin this one, `c2c2a5e`. It is not a release and has no tag. `release/1.0` and its candidate rc.1 (`f64be83`) are not touched by it.

## What is frozen

- Everything under `crates/`, except each crate's `tests/` directory: sources, manifests, embedded vectors and anything else a build could read.
- Everything under `vendor/`: third-party code that AegisQ builds with a change of its own ([vendor/README.md](../vendor/README.md)).
- The root `Cargo.toml` and `Cargo.lock`, and `.cargo/config.toml`.

Not frozen, because it is not part of what ships: integration tests, `fuzz/`, `xtask/`, workflows and documents. Work on evidence continues there, and it leaves the implementation digest as it is.

## The check

```sh
cargo xtask candidate
```

It compares every frozen file with the list, and exits 1 on a changed, added or missing one. `scripts/verify.sh` and the CI lint job run it, so a change to the implementation fails both.

The digest is the SHA-256 of the list's lines (`<sha256>  <path>`, sorted by path, without the comments). It was recomputed on 2026-12-28 without the tool, from the files as committed at `c2c2a5e`, with `git show` and `sha256sum` only, and is the same.

## Changing the implementation

1. A finding that needs a change (a crash, a review finding) is reported to the owner first.
2. If the owner approves, the change is made with a regression test, and a new pin is written:

   ```sh
   cargo xtask candidate --write --commit COMMIT
   ```

   For the fixes of the reviews since that of `cfbac69` the owner gave this approval in advance. Asked on 2026-12-25 whether the agent may fix whatever that review finds and pin new candidates without asking each time, the owner answered: "Fix and pin without me". This covers the signing and classification files, and a new AI review of what changed. It does not cover ledger entries, releases, messages to others, or decisions on design. On 2026-12-26 the owner also allowed it to publish the fix of the vendored Terraform parser ("publish the fix").

3. This page and the review packages then name the new candidate. **Fuzzing hours of the old one no longer count**, because they were spent on other code.

## Candidates so far

| Candidate | Digest | Why it was replaced |
|---|---|---|
| `f8f01a7`, 2026-12-22 | `698d3d53…` | Four problems found by fuzzing and two by a search for slow inputs ([fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md)). Its 325.38 qualifying hours no longer count |
| `6ee797e`, 2026-12-23 | `beafe75a…` | The AI review of 2026-12-23 ([its summary](review/ai/2026-12-23/SUMMARY.md)). Its 179.84 qualifying hours no longer count |
| `4cfb921`, 2026-12-24 | `f81f5077…` | Fuzzing found that a long line after a comment with non-ASCII characters ended the scan ([fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md)). No hours were lost: none had qualified |
| `00ebf5f`, 2026-12-24 | `259cd8f5…` | An interim one. The second AI review ([its summary](review/ai/2026-12-24/SUMMARY.md)). No hours were lost: none had qualified |
| `fac40d1`, 2026-12-24 | `696c98d0…` | CI failed on it: Rust 1.101, two days old, brought a stricter Clippy. No hours were lost: none had qualified |
| `98982a7`, 2026-12-25 | `6ccac709…` | The third AI review ([its summary](review/ai/2026-12-25/SUMMARY.md)), and the process for the C parsers. No hours were lost: none had qualified |
| `e2684ad`, 2026-12-25 | `0189ed8c…` | Fuzzing found two panics on characters of several bytes ([fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md)). No hours were lost: none had qualified |
| `cfbac69`, 2026-12-25 | `13cfc969…` | The fourth AI review ([its summary](review/ai/2026-12-25-cfbac69/SUMMARY.md)). No hours were lost: none had qualified |
| `328392d`, 2026-12-25 | `91f8f761…` | The fifth AI review ([its summary](review/ai/2026-12-26-328392d/SUMMARY.md)), and three targets that stopped in a short fuzz run. No hours were lost: none had qualified |
| `7691e3b`, 2026-12-26 | `99496d2a…` | The sixth AI review ([its summary](review/ai/2026-12-26-7691e3b/SUMMARY.md)), and two time tests that failed in CI. No hours were lost: none had qualified |
| `b6f67ba`, 2026-12-26 | `9ff79dff…` | The seventh AI review ([its summary](review/ai/2026-12-26-b6f67ba/SUMMARY.md)). No hours were lost: none had qualified |
| `6edadcd`, 2026-12-27 | `cdb5ceaf…` | The eighth AI review ([its summary](review/ai/2026-12-27-6edadcd/SUMMARY.md)). No hours were lost: none had qualified |
| `51814f5`, 2026-12-27 | `bab3e40d…` | The ninth AI review ([its summary](review/ai/2026-12-27-51814f5/SUMMARY.md)). No hours were lost: none had qualified |
| `22909f2`, 2026-12-27 | `eb8fab60…` | The tenth AI review ([its summary](review/ai/2026-12-27-22909f2/SUMMARY.md)). No hours were lost: none had qualified |
| `97dccee`, 2026-12-27 | `6ead7a8c…` | The eleventh AI review ([its summary](review/ai/2026-12-27-97dccee/SUMMARY.md)). No hours were lost: none had qualified |
| `c2c2a5e`, 2026-12-28 | `add0078d…` | Current |

## What is open in this candidate

**Every gated file has an AI review of exactly this content; none has a human one.** 59 files are gated. For 56 the review was between 2026-12-24 and 2026-12-27, and for `discovery/src/ai/mcp.rs`, `discovery/src/ast/mod.rs` and `report/src/cbom_in.rs` on 2026-12-28. Seven of these approvals are in the ledger; the other 52 are only proposed, and recording them is for the owner to decide. One of the reviewers of 2026-12-28 would have fixed a missed form of C# before the campaign (R-1); the review lead put it on the list of known limits.

Files that are not gated changed as well: `source.rs`, `source/lexical.rs`, `source/code.rs` and one line of `lib.rs` of `discovery/src`.

What was fixed, finding by finding, and what was not, is in [RESPONSE.md](review/ai/2026-12-27-97dccee/RESPONSE.md), under "Open" first. In short:

- One finding is not fixed here (EXT-F3), because it concerns published software of others.
- A file, or a member of an archive, that takes longer than 120 seconds is given up and counted, and the members of an archive share 10 seconds and 30 for each MiB. This is no hard limit: one long call into a library runs to its end.
- A fault while a file is read costs that file and is counted; it does not end the scan. This does not cover memory that runs out, a stack overflow, or code outside the discovery crate.
- Several findings are fixed in part, for the common forms. What stays silent is listed there and in [COMPLETENESS_MATRIX.md](COMPLETENESS_MATRIX.md).
- Gates can fail on what they passed before, and more scans are incomplete. [STABILITY.md](STABILITY.md) lists this as a proposed exception that the owner has not approved.
- The corpus gates, main and AI, pass with the default build. `experimental-helpers` is off by default and does not pass them.
- The mutation run of the policy engine was not repeated.

## Limits

- The check shows that the content is the pinned content. It says nothing about whether the content is correct, secure or reviewed.
- Anyone who can change a frozen file can also change the list. The list makes such a change visible in review; the owner's branch rules are the enforcement, as for the review gates ([REVIEW_GATES.md](REVIEW_GATES.md)).
- The compiler is not pinned. The minimum Rust version is, in `Cargo.toml`.
