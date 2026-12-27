# Vendored crates

Code by others that AegisQ builds from this repository instead of from crates.io, because it needs a change that no published version has. It is frozen with the implementation ([docs/CANDIDATE.md](../docs/CANDIDATE.md)).

## hcl-edit 0.10.1

The HCL parser behind the Terraform rules (`crates/aegisq-discovery/src/kms/terraform.rs`), used through `hcl-rs`. By Martin Ohmann, <https://github.com/martinohmann/hcl-rs>, under MIT or Apache-2.0; both licence texts are in the folder.

| | |
|---|---|
| Source | `hcl-edit-0.10.1.crate` from crates.io |
| SHA-256 of the crate file | `b90ff70648711bc9c1da61147a59f95f6b4649aadf188a30e7589d208b6cdbe9` (the checksum `Cargo.lock` held before) |
| Changed | `src/parser/expr.rs`, `src/parser/template.rs` and `src/parser/nesting.rs`, and nothing else |
| Added | `rustfmt.toml`, so that `cargo fmt --all` leaves the folder alone |
| Left out | `.cargo_vcs_info.json`, `Cargo.toml.orig` |

`UPSTREAM.sha256` holds the SHA-256 of every file as published. The test `vendored_crates_differ_from_upstream_only_where_the_readme_says` (`crates/aegisq-cli/tests/repo_hygiene.rs`) compares the folder with it.

### The changes

Each place is marked `AegisQ patch`. Nobody independent has reviewed them since they were last changed.

1. **Failed chains** (`expr.rs`). Parsing some expressions took time that doubled with every nesting level, so a small `.tf` file could keep a scan busy without end. When a later part of a chain failed to parse, the parser went back and ended the chain there, and its caller then parsed that same part again, to the same error. Each place now returns the first error. The result is the same with one exception: upstream counts the operators of a failed attempt towards its limit of 128 chained operators, so it refuses some nested chains, such as 70 operators within 70, that this copy accepts. The depth of the tree stays within the limit.
2. **Heredocs** (`template.rs`, `expr.rs`). The same doubling, from a different cause: when the body of a heredoc failed to parse, the parser took the heredoc for an empty one and read the same text again as what follows it. An empty heredoc is now recognised first.
3. **Where a heredoc ends.** Upstream ends it at a line that starts with the delimiter. Terraform ends it only at a line that holds nothing else, white space aside. Upstream also reads on past the end of an empty heredoc when a later line starts with the same delimiter. A file could use either to hide a key from the scan. This copy does as Terraform does, so it reads such files differently from upstream.
4. **Object keys** (`nesting.rs`, `expr.rs`). Every key of an object is compared with all keys before it. A limit on that work for each file, `MAX_KEY_COMPARISONS`, refuses an object with more than about 5,700 short keys. What a key costs grows with its length, and sixteen times as fast for one that is an expression, which is compared part by part. Only the first key of an object may have an object in it, as in `(lookup({ a = "b" }, var.x)) = 1`: two such keys are never compared, and Terraform takes no object for a key. The scan then counts the file as not analysed. For this check `visit.rs` also visits the collection of a `for` in a template, which the published version leaves out.

What was checked for the first change, and how far, is in [fuzz/QUALIFICATION.md](../fuzz/QUALIFICATION.md). The others rest on their regression tests, the tests published with the crate, and the fuzz target `hcl`. The regression tests are in `crates/aegisq-discovery/src/kms/terraform.rs`.

### What this costs

`cargo deny` checks the crates that come from crates.io against the RustSec advisories. It does not check this copy, so an advisory for `hcl-edit` has to be looked for by hand while the copy is here. Its dependencies are still checked.

### Removing it

When a published version has a fix: delete the folder, the `[patch.crates-io]` entries in `Cargo.toml` and `fuzz/Cargo.toml`, and this section, and keep the regression tests `unclosed_nesting_parses_in_time_proportional_to_its_depth`, `nested_heredocs_parse_in_time_proportional_to_their_depth`, `an_object_with_very_many_keys_is_refused_in_time` and `a_heredoc_ends_only_at_a_line_with_nothing_but_its_delimiter`. That is a change of the implementation and needs a new candidate.
