# AX — adversary review: U3 (binary/) and U10 (data-policy)

> **Note of the review lead (read this first).** This report is an adversary's; its "approved" entries are not
> counted as reviews. **AX-1 is wrong as described below, and right in another form.**
>
> - Wrong: the Python view (`data.bin`) proves nothing. A normal zip with a member of that name is just as silent,
>   because a `.bin` member gets no source rules. Renamed to `data2.py`, the member is found (exit 1).
>   The stated cause (no member is visited, all bytes counted as structure) is wrong as well.
> - Right: Go's `archive/zip` was run on the 497-byte file. It lists `pad.txt` and **`app.py`**, and `app.py` has the
>   MD5 body. AegisQ (old and new) reports nothing, "complete", exit 0.
> - Cause, by reading: the archive has two directories, one found by the `size` field and one by the `offset` field. Both list the
>   same local entry, as `data.bin` and as `app.py`. In the overlap branch of `walk_zip` the closure `same`
>   compares method, sizes and CRC, **not the name**, so the second listing is dropped without a count, and
>   `disagreement` is never asked for it. A single directory with this difference of names is counted.
> - Fix: compare the raw name as well; when it differs, count the entry (or read it under both names).
> - Severity stays medium: a silent miss, but only in a hand-made archive and for readers that use the offset.

Role: adversary (attacker), units U3 and U10, phase 1 only. Commit cfbac69. This is an AI review.

## Files and verdicts

| File | sha256 | Read | Verdict |
|---|---|---|---|
| binary/archive.rs | 8ebb96acc37862ad03c84e783e60025c5068e5eced042bf84714fbdd04f7c5f2 | whole (non-test) + tests skim | changes requested (AX-1) |
| binary/oci.rs | 913f284aec1253c367eece56ddc095127b7babbd4138f77e5d3ebd6a7b08d0e1 | whole (non-test) | approved |
| binary/names.rs | 0fa74a76a982d125c3d40f02300d38262580c641d33f756eaddd8f3d2aa94ad1 | whole (non-test) | approved |
| binary/jar.rs | 30ca29f010257f7186d652aacaab758102e155119db2048922089551d11cdbd4 | whole (non-test) | approved |
| binary/elf_pe.rs | 19d74285a7abed07c32ded6f6bf8adba6dc868621320a1afb9aaa070f566c7ff | whole (non-test) | approved |
| binary/limits.rs | 47ec1b35bad1793049a964af9696909feb38312aa36d5283cbc1a2d61c525b9d | whole | approved |
| binary/mod.rs | 416666db3f7c08972d1abf24c1561eaf376e74be350a728061c99979cca0a5b4 | whole (non-test) | approved |
| policy/data/format.rs | fb6379f42d7a822e9d8f3e3f5ee030fa328f5c9c52a71d110b913d5fcf1a8b05 | header + diff | approved |
| policy/data/resolve.rs | 66eec7c42f203d16fafcb1af5e8238425c93dc3ea7712ea46c0c2a0c57d37323 | diff + search/narrow | approved |
| policy/data/engine.rs | 6ebc1c8ea27eaeb9cc7a9cda4b69bf9dbb6915e7da7c3d265b67b040bb71a0c0 | diff + CLI exercise | approved |
| policy/data/flowset.rs | 2e5d6e05d74aef7390aeef7ed895ecfb9fe6c29c147c2705c61f6c8b4723aa6d | whole + diff | approved |
| policy/data/replay.rs | b0ecc8d475b7c5b466fd449d24c669a6f70e07fec2c4cecedf334d1491362c78 | diff + CLI exercise | approved |

## Findings

### AX-1 — medium — archive.rs (directories / count_the_rest) — older than 98982a7 (same on old-all)
A crafted zip that Python's `zipfile` and Go's `archive/zip` both open and read a member from is scanned **complete, exit 0, no finding, no warning, nothing counted as not-analysed** — a false "complete".

Input: `work/AX/in/v2_size_vs_offset.zip`. It has an end record whose 32-bit `size` field designates one central-directory run (a header for `data.bin`) and whose `offset` field points at a different run (`pad.txt`,`app.py`). Member bodies hold `import hashlib; hashlib.md5(...)`.
- Real readers: `python3 -c "zipfile.ZipFile(f).namelist()"` -> `['data.bin']`; Go reads `pad.txt` and `app.py`; `unzip` lists `data.bin`. Members contain MD5 code.
- new-all `scan -f json --fail-on low`: `coverage.complete=true`, `findings=[]`, `warnings=[]`, `coverage_failures=[]`, gate `passed-for-declared-scope`, rc 0. `by_kind={zip:1}`, `files_scanned=1`.
- old-all: identical (so pre-existing, not a regression).
Control: ordinary single-entry zips with the same MD5 member are read correctly (`py.hashlib` finding), so the dispatch/rules are fine; the gap is zip structure reconciliation.

Cause (by reading): `directories()` enumerates the directory runs the `size`/`offset` fields name, but in this layout `walk_zip` visits no member, and because every byte falls inside a directory's computed `extent`, `count_the_rest` attributes it all to structure and reports nothing as not-analysed. This breaks the module's stated invariant ("every byte belongs to an entry ... or it is counted as not analysed"; "every directory that one of them follows is read"): Python's chosen directory (`data.bin`) is neither read nor counted.
Impact: a scanner that says the archive is fully analysed while a mainstream reader extracts an un-scanned member holding crypto. Contrived input (hand-built headers), hence medium, not high.
Suggested fix: when the `size`- and `offset`-named directory runs disagree, read each run a reader could follow (as the module already intends), or count any reader-reachable local entry not read as not-analysed so the scan reports incomplete.

## Checked and held (no finding)

- **Reader-divergence zips** (archive.rs): central-comment-vs-size end selection, two end records (Java/Python/Go/unzip differ), size-vs-offset (AX-1), zip64 locator. Labels never carry control chars / `!` / PEM bodies (member_label sanitises; verified traversal/absolute names are labels only, nothing written to disk).
- **ELF surgery** (elf_pe.rs): stripped section headers, dynamic `p_filesz=0`, dynamic offset past EOF, section/program-header disagreement, fake empty dynamic, retyped SHT_DYNAMIC/DYNSYM — every variant was either detected or emitted a `not_analysed` warning (incomplete), EXCEPT one truncated file (`p_filesz=0` + truncate) that scanned silent; but `ldd` reports it "not a dynamic executable" and it links nothing resolvable, so no real tool uses its crypto — not reported.
- **Images/tar** (oci.rs): docker-save with `/etc/ssh/ssh_host_rsa_key` PEM is found and labelled through the layer path. Tar signed/unsigned checksum header, gzip multi-member, PAX `size`/sparse rejection (stops + warns), over-cap members counted. No silent miss found.
- **Member path / untrusted text to output**: entry names, layer paths (docker manifest), digests all pass through `member_label`/`blob_path` sanitisation; control chars, `:` and `!` refused in docker layer paths. No raw member bytes in evidence.
- **Time/memory**: zip with thousands of END/LOCAL signatures and N central headers × M end records — bounded (~0.05s), directory dedup + tail window cap hold, no quadratic. gzip ratio floor/caps hold.
- **U10 loosening** (resolve/engine): project flow that `allow`s restricted->external resolves rc 0 but `policy test` still decides `reroute/would-be-deny` (rule `restricted-stays-internal`) — org wins under the "both, more restrictive" rule, no loosening. `narrow_destination` refuses widening `review_by`/`declared_on`, closing the lapse-window direction the `search` windows don't cover.
- **U10 resource**: `policy resolve` on large org (hundreds of destinations+flows) is bounded by MAX_RUN_STEPS (refuses rc 2 "nothing was resolved" past 100M steps); ~1.3s at 300/300. No DoS, no panic. 1 MiB file cap enforced.

## Not checked
- engine.rs date-window arithmetic beyond the allow/reroute/mode cases exercised via CLI; waiver-file application (policy test does not read pinned waivers).
- Deep whiteout/hard-link cross-layer `note_hidden` combinatorics (read, not fuzzed).
- Did not build; used lead binaries only.

## Ungated files that should be gated
- `binary/limits.rs` is noted as not gated (package U3). AX-1's cause is in gated `archive.rs`; limits themselves looked sound.
