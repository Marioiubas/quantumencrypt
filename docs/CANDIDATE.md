# The frozen implementation candidate

Status: frozen since 2026-12-22, on the owner's instruction of that day: "Freeze the current implementation for security qualification." This is the **sixth candidate**, of 2026-12-25. It differs from the fifth, `fac40d1`, in two characters: two needless `&` in `source.rs` and `source/dynamic.rs`, which Clippy of the new Rust 1.101 rejects. The second AI review, of the third candidate, asked for changes in 28 of 48 gated files ([its summary](review/ai/2026-12-24/SUMMARY.md)); the owner approved fixing all of its findings, and the fifth holds the fixes ([RESPONSE.md](review/ai/2026-12-24/RESPONSE.md)). They have not been reviewed yet. Written by the implementing agent. Freezing a candidate is not a review.

| | |
|---|---|
| Implementation commit | `98982a780a3da629eafdc8ae5231f2ca05954d315bf7847005741dbe356940b9` (`dev/2.x`) |
| Implementation digest | `6ccac7093fbac0fc05b308b55ebcec16792c67c00ff2e185d1860401a9347d9f` |
| Files | 200 (51 of them the vendored HCL parser), listed with their SHA-256 in [review/CANDIDATE.sha256](review/CANDIDATE.sha256) |

This is the candidate that qualification evidence is about: fuzzing hours ([fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md)), and a review of its hashes. The [review packages](review/packages/) pin the fifth, `fac40d1`; all 52 gated files are byte for byte the same in both. It is not a release and has no tag. `release/1.0` and its candidate rc.1 (`f64be83`) are not touched by it.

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

The digest is the SHA-256 of the list's lines (`<sha256>  <path>`, sorted by path, without the comments). It was recomputed on 2026-12-25 without the tool, from the files as committed at `98982a7`, with `git show` and `sha256sum` only, and is the same.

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
| `98982a7`, 2026-12-25 | `6ccac709…` | Current |

## What is open in this candidate

**The fixes have no review yet.** Of the 20 files that the AI review of 2026-12-24 approved, nine are byte for byte the same here, so their approval still fits them: `ai/user_configs.rs`, and `allow.rs`, `ssh.rs`, `tls12.rs`, `socks.rs` and the four files of `starttls/` in the probe. The other eleven changed and need a new one: `ast/python.rs`, `ast/java.rs`, `ast/go.rs`, `binary/elf_pe.rs`, `mask.rs` (a comment only), `acvp.rs`, `json_in.rs`, `external.rs`, `evidence.rs`, `resolve.rs` and `fixture.rs`. The nine approvals are in the ledger since 2026-12-25, as AI reviews; the owner said that they may be recorded. An AI review of all 52 files of this candidate started the same day. Four new files are gated, because gated files depend on them for their decisions: `recognised.rs`, `one_reading.rs`, `material/shapes.rs` and `data/flowset.rs`. That makes 52 gated files.

What was fixed, finding by finding, and what was not, is in [RESPONSE.md](review/ai/2026-12-24/RESPONSE.md), under "Open" first. In short:

- Five findings are not fixed here (U4-F1 to U4-F3, EXT-F3 and U2b-4), because they also concern software of others. A small crafted `.tf` file can still keep a scan busy, and a crafted source file can end it.
- The corpus gate failed on two labels about the name `EdDSA`: the labels say Ed25519, and AegisQ no longer reads the name as Ed25519 alone, because it also stands for Ed448. The owner approved a new baseline on 2026-12-25 (exact names: Go 22 to 21, JavaScript 84 to 83; Python recall 0.824 to 0.853), and the gate passes with it. No label changed.
- Exit codes of several commands changed. [STABILITY.md](STABILITY.md) lists the exceptions; the owner approved them on 2026-12-25.
- `scripts/verify.sh`, without `--full`, passed before this pin was pushed. It does not run the corpus gate.

## Limits

- The check shows that the content is the pinned content. It says nothing about whether the content is correct, secure or reviewed.
- Anyone who can change a frozen file can also change the list. The list makes such a change visible in review; the owner's branch rules are the enforcement, as for the review gates ([REVIEW_GATES.md](REVIEW_GATES.md)).
- The compiler is not pinned. The minimum Rust version is, in `Cargo.toml`.
