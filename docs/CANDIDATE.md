# The frozen implementation candidate

Status: frozen since 2026-12-22, on the owner's instruction of that day: "Freeze the current implementation for security qualification." This is the **eighth candidate**, of 2026-12-25. The third AI review read the sixth, `98982a7`, and asked for changes in 19 of 52 gated files ([its summary](review/ai/2026-12-25/SUMMARY.md)); the owner approved fixing everything it found, and also a process of its own for the C parsers. The seventh, `e2684ad`, held both ([RESPONSE.md](review/ai/2026-12-25/RESPONSE.md)); this one differs from it in two places, where fuzzing found that a character of several bytes could end a scan. The changes have not been reviewed yet. Written by the implementing agent. Freezing a candidate is not a review.

| | |
|---|---|
| Implementation commit | `cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2` (`dev/2.x`) |
| Implementation digest | `13cfc9691905d389955587a55b3432de02289943f148377861404db527754a95` |
| Files | 204 (51 of them the vendored HCL parser), listed with their SHA-256 in [review/CANDIDATE.sha256](review/CANDIDATE.sha256) |

This is the candidate that qualification evidence is about: fuzzing hours ([fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md)), and a review of its hashes. The [review packages](review/packages/) pin this one, `cfbac69`. It is not a release and has no tag. `release/1.0` and its candidate rc.1 (`f64be83`) are not touched by it.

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

The digest is the SHA-256 of the list's lines (`<sha256>  <path>`, sorted by path, without the comments). It was recomputed on 2026-12-25 without the tool, from the files as committed at `cfbac69`, with `git show` and `sha256sum` only, and is the same.

## Changing the implementation

1. A finding that needs a change (a crash, a review finding) is reported to the owner first.
2. If the owner approves, the change is made with a regression test, and a new pin is written:

   ```sh
   cargo xtask candidate --write --commit COMMIT
   ```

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
| `cfbac69`, 2026-12-25 | `13cfc969…` | Current |

## What is open in this candidate

**The changes have no review yet.** 55 files are gated. Of the 33 that the review of 2026-12-25 approved, 17 are byte for byte the same here, so their approval still fits them. Nine of these are in the ledger, as AI reviews. The other eight are only proposed: `ast/python.rs`, `ast/go.rs`, `legacy.rs`, `mask.rs`, `acvp.rs`, `external.rs`, `json_in.rs` and `data/fixture.rs`. Recording them is for the owner to decide. The remaining 38 need a new review; three of them are newly gated: `ast/process.rs`, `binary/names.rs` and `kms/terraform/values.rs`.

What was fixed, finding by finding, and what was not, is in [RESPONSE.md](review/ai/2026-12-25/RESPONSE.md), under "Open" first. In short:

- Four findings are not fixed here (U4-F1 to U4-F3 and EXT-F3), because they concern software of others. A small crafted `.tf` file can still keep a scan busy.
- A crafted source file can no longer end a scan or take all memory: the C parsers run in a process of their own with limits. The parsers themselves have not changed. Such a file makes the scan incomplete.
- V5-5 is not fixed, and several findings are fixed in part by design.
- Gates can fail on what they passed before. [STABILITY.md](STABILITY.md) lists this as a proposed exception that the owner has not approved.
- The corpus gates, main and AI, pass with the default build. With `experimental-helpers`, which is off by default, the precision for TypeScript is 0.636 and the main gate would fail.
- A panic while a file is read by the line rules still ends the whole scan, with an error. Only the syntax analysis and the AI rules are guarded file by file.
- The mutation run of the policy engine was not repeated.

## Limits

- The check shows that the content is the pinned content. It says nothing about whether the content is correct, secure or reviewed.
- Anyone who can change a frozen file can also change the list. The list makes such a change visible in review; the owner's branch rules are the enforcement, as for the review gates ([REVIEW_GATES.md](REVIEW_GATES.md)).
- The compiler is not pinned. The minimum Rust version is, in `Cargo.toml`.
