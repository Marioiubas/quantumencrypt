# Vendored crates

Code by others that AegisQ builds from this repository instead of from crates.io, because it needs a change that no published version has. It is frozen with the implementation ([docs/CANDIDATE.md](../docs/CANDIDATE.md)).

## hcl-edit 0.10.1

The HCL parser behind the Terraform rules (`crates/aegisq-discovery/src/kms/terraform.rs`), used through `hcl-rs`. By Martin Ohmann, <https://github.com/martinohmann/hcl-rs>, under MIT or Apache-2.0; both licence texts are in the folder.

| | |
|---|---|
| Source | `hcl-edit-0.10.1.crate` from crates.io |
| SHA-256 of the crate file | `b90ff70648711bc9c1da61147a59f95f6b4649aadf188a30e7589d208b6cdbe9` (the checksum `Cargo.lock` held before) |
| Changed | `src/parser/expr.rs`, and nothing else |
| Added | `rustfmt.toml`, so that `cargo fmt --all` leaves the folder alone |
| Left out | `.cargo_vcs_info.json`, `Cargo.toml.orig` |

`UPSTREAM.sha256` holds the SHA-256 of every file as published. The test `vendored_crates_differ_from_upstream_only_where_the_readme_says` (`crates/aegisq-cli/tests/repo_hygiene.rs`) compares the folder with it.

### The change

Parsing some expressions took time that doubled with every nesting level, so a small `.tf` file could keep a scan busy without end. The cause was the same in two places: when a later part of a chain failed to parse, the parser went back and ended the chain there, and its caller then parsed that same part again, to the same error. Each place now returns the first error. The places are marked `AegisQ patch`.

The change is meant to alter the time and nothing else: the same input is accepted, with the same tree, or refused, with the same error at the same position. There is one exception: upstream counts the operators of a failed attempt towards its limit of 128 chained operators, so it refuses some nested chains, such as 70 operators within 70, that this copy accepts. The depth of the tree stays within the limit. What was checked, and how far, is in [fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md). Nobody independent has reviewed the change.

### What this costs

`cargo deny` checks the crates that come from crates.io against the RustSec advisories. It does not check this copy, so an advisory for `hcl-edit` has to be looked for by hand while the copy is here. Its dependencies are still checked.

### Removing it

When a published version has a fix: delete the folder, the `[patch.crates-io]` entries in `Cargo.toml` and `fuzz/Cargo.toml`, and this section, and keep the regression test `unclosed_nesting_parses_in_time_proportional_to_its_depth`. That is a change of the implementation and needs a new candidate.
