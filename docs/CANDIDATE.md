# The frozen implementation candidate

Status: frozen since 2026-12-22, on the owner's instruction of that day: "Freeze the current implementation for security qualification." This is the third candidate, of 2026-12-24. An AI review of the second one on 2026-12-23 asked for changes in most gated files, and the owner answered: "fix everything that the reviewer found". Written by the implementing agent. This candidate has not been reviewed, and freezing it is not a review.

| | |
|---|---|
| Implementation commit | `4cfb9218338a56154aec04c5b9b3787a27619890e1156a852be440da1fdd6785` (`dev/2.x`) |
| Implementation digest | `f81f5077e57279ac19b3dd9962665214e7af5265e87837cfb83859b37626c409` |
| Files | 191 (51 of them the vendored HCL parser), listed with their SHA-256 in [review/CANDIDATE.sha256](review/CANDIDATE.sha256) |

This is the candidate that qualification evidence is about: fuzzing hours ([fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md)), and the review packages that pin `4cfb921`. It is not a release and has no tag. `release/1.0` and its candidate rc.1 (`f64be83`) are not touched by it.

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

The digest is the SHA-256 of the list's lines (`<sha256>  <path>`, sorted by path, without the comments). It was recomputed on 2026-12-24 without the tool, from the files as committed at `4cfb921`, with `git show` and `sha256sum` only, and is the same.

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
| `4cfb921`, 2026-12-24 | `f81f5077…` | Current |

## What is open in this candidate

What was fixed, finding by finding, and what was not, is in [review/ai/2026-12-23/RESPONSE.md](review/ai/2026-12-23/RESPONSE.md). In short:

- Four findings are not fixed here (U4-F1 to U4-F3, EXT-F3), because they also concern software of others. A small crafted `.tf` file can still keep a scan busy. Fixing them changes `vendor/`, so it makes a new candidate.
- The corpus gate fails on two labels about the name `EdDSA`. Changing the labels or the baseline is for the owner.
- `scripts/verify.sh`, without `--full`, passed before this pin was pushed. It does not run the corpus gate.

## Limits

- The check shows that the content is the pinned content. It says nothing about whether the content is correct, secure or reviewed.
- Anyone who can change a frozen file can also change the list. The list makes such a change visible in review; the owner's branch rules are the enforcement, as for the review gates ([REVIEW_GATES.md](REVIEW_GATES.md)).
- The compiler is not pinned. The minimum Rust version is, in `Cargo.toml`.
