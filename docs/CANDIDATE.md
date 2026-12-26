# The frozen implementation candidate

Status: frozen since 2026-12-22, on the owner's instruction of that day: "Freeze the current implementation for security qualification." This is the **ninth candidate**, of 2026-12-25. The fourth AI review read the eighth, `cfbac69`, and asked for changes in 20 of 55 gated files ([its summary](review/ai/2026-12-25-cfbac69/SUMMARY.md)). This one holds the fixes ([RESPONSE.md](review/ai/2026-12-25-cfbac69/RESPONSE.md)). The changes have not been reviewed yet. Written by the implementing agent. Freezing a candidate is not a review.

| | |
|---|---|
| Implementation commit | `328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622` (`dev/2.x`) |
| Implementation digest | `91f8f761b81266979ec719bcf5344756b68f09f35949ce1bc67457317086fbd1` |
| Files | 209 (51 of them the vendored HCL parser), listed with their SHA-256 in [review/CANDIDATE.sha256](review/CANDIDATE.sha256) |

This is the candidate that qualification evidence is about: fuzzing hours ([fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md)), and a review of its hashes. The [review packages](review/packages/) pin this one, `328392d`. It is not a release and has no tag. `release/1.0` and its candidate rc.1 (`f64be83`) are not touched by it.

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

The digest is the SHA-256 of the list's lines (`<sha256>  <path>`, sorted by path, without the comments). It was recomputed on 2026-12-26 without the tool, from the files as committed at `328392d`, with `git show` and `sha256sum` only, and is the same.

## Changing the implementation

1. A finding that needs a change (a crash, a review finding) is reported to the owner first.
2. If the owner approves, the change is made with a regression test, and a new pin is written:

   ```sh
   cargo xtask candidate --write --commit COMMIT
   ```

   For the fixes of the review of `cfbac69` the owner gave this approval in advance. Asked on 2026-12-25 whether the agent may fix whatever that review finds and pin new candidates without asking each time, the owner answered: "Fix and pin without me". This covers the signing and classification files, and a new AI review of what changed. It does not cover ledger entries, releases, messages to others, or decisions on design.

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
| `328392d`, 2026-12-25 | `91f8f761…` | Current |

## What is open in this candidate

**The changes have no review yet.** 57 files are gated. For 20 of them an AI review approved exactly this content, on 2026-12-24 or 2026-12-25. Seven of these approvals are in the ledger. The other 13 are only proposed: `ast/python.rs`, `ast/java.rs`, `ast/go.rs`, `ast/csharp.rs`, `ast/rust.rs`, `mask.rs`, `acvp.rs`, `external.rs`, `json_in.rs`, `one_reading.rs`, `data/fixture.rs`, `data/resolve.rs` and `data/flowset.rs`. Recording them is for the owner to decide. The remaining 37 need a new review; two of them are newly gated: `policy/src/beside.rs` and `policy/src/document.rs`. Files that are not gated changed as well, among them `discovery/src/lib.rs`, `source.rs` and `source/imports.rs`.

What was fixed, finding by finding, and what was not, is in [RESPONSE.md](review/ai/2026-12-25-cfbac69/RESPONSE.md), under "Open" first. In short:

- Four findings are not fixed here (U4-F1 to U4-F3 and EXT-F3), because they concern software of others. A small crafted `.tf` file can still keep a scan busy.
- A fault while a file is read costs that file and is counted; it no longer ends the scan. This does not cover memory that runs out, a stack overflow, or code outside the discovery crate.
- Several findings are fixed in part, for the common forms. What stays silent is listed there and in [COMPLETENESS_MATRIX.md](COMPLETENESS_MATRIX.md).
- Gates can fail on what they passed before, and more scans are incomplete. [STABILITY.md](STABILITY.md) lists this as a proposed exception that the owner has not approved.
- The corpus gates, main and AI, pass with the default build. `experimental-helpers` is off by default and does not pass them.
- The mutation run of the policy engine was not repeated.

## Limits

- The check shows that the content is the pinned content. It says nothing about whether the content is correct, secure or reviewed.
- Anyone who can change a frozen file can also change the list. The list makes such a change visible in review; the owner's branch rules are the enforcement, as for the review gates ([REVIEW_GATES.md](REVIEW_GATES.md)).
- The compiler is not pinned. The minimum Rust version is, in `Cargo.toml`.
