# U3: archives, images and executables

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2`, compared with `98982a7`. Reports of the reviewers, with inputs, lines and fixes for every finding: [AX](reviewers/AX.md), [U3A](reviewers/U3A.md), [U3B](reviewers/U3B.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | `19d74285a7abed07c32ded6f6bf8adba6dc868621320a1afb9aaa070f566c7ff` | **changes requested** | lead: see the report on severity | U3A-1, U3B-2 medium; U3B-6 low |
| `crates/aegisq-discovery/src/binary/archive.rs` | `8ebb96acc37862ad03c84e783e60025c5068e5eced042bf84714fbdd04f7c5f2` | **changes requested** | U3A approves, U3B does not | U3B-1, AX-1 medium; U3A-3, U3A-4, U3B-5 low |
| `crates/aegisq-discovery/src/binary/jar.rs` | `30ca29f010257f7186d652aacaab758102e155119db2048922089551d11cdbd4` | approved | none | none |
| `crates/aegisq-discovery/src/binary/oci.rs` | `913f284aec1253c367eece56ddc095127b7babbd4138f77e5d3ebd6a7b08d0e1` | **changes requested** | U3A approves, U3B does not | U3A-2 medium (with `names.rs`); U3A-3, U3A-4, U3B-4, U3B-7 low; U3B-8 info |
| `crates/aegisq-discovery/src/binary/names.rs` | `0fa74a76a982d125c3d40f02300d38262580c641d33f756eaddd8f3d2aa94ad1` | **changes requested** | none | U3A-2 medium |

## Read and checked

All code of the five gated files, `limits.rs` and `mod.rs`, by two reviewers who did not see each other's work. 18,000 altered archives: no panic. Images and zips with up to 99,000 members: time is bounded.

## Findings

All are silent: no finding, no warning, complete, exit 0. All need a file made for the purpose. All were run by the lead except U3B-2.

### U3A-2 = U3B-3, medium: a hard link before a file of the same name
`binary/names.rs:119-193` and `binary/oci.rs:648`. New code; the old version missed every hard link. The rest of V3-3.
- **Input:** image; layer 1 has `store/ab.dat` (Python with MD5); layer 2 has first the hard link `src/a.py` to it, then a new `store/ab.dat`. GNU `tar` leaves the Python source in `src/a.py`; AegisQ looks at the later file.
- **Fix:** a link that is open when it is met is also asked for in the lower layers.

### U3B-1, medium, older: a zip member with another Unicode name
`binary/archive.rs:639`. Plain name `\x82.dat` or `a#u0041.dat`, Unicode Path field `s.py`: Python and `unzip` see `s.py`, AegisQ does not compare.
**Fix:** compare what decides about the rules (at least the extension) in every case.

### AX-1, medium, older: a second directory with another name for the same entry
`binary/archive.rs:783-788`. **Corrected by the lead; the adversary's own description is wrong** (see the note in [AX](reviewers/AX.md)).
- **Input:** a zip of 497 bytes whose end record gives one directory by `size` and another by `offset`. Go's `archive/zip` lists `app.py` with the MD5 code. The first directory calls the same bytes `data.bin`.
- **Cause:** `same` compares method, sizes and checksum, but not the name, so the second listing is dropped without a count.
- **Fix:** compare the name too, and count the entry when it differs.

### U3A-1 and U3B-2, medium, older: a program that runs hides its libraries
`binary/elf_pe.rs:804-808`, `:838`, `:849`. The rest of V3-5. The table is looked for by `p_offset` and `p_filesz`; the loader uses `p_vaddr`. The lead patched a program in both ways of U3A-1: it runs and calls libcrypto, and the scan finds nothing.
**Fix:** map `p_vaddr` through the PT_LOAD segments, read up to `DT_NULL`, and count a table that has no place.

### Low and info
U3A-3 (symbolic links in archives are not counted), U3A-4 (large JAR behind a script inside an archive), U3B-4 (false note about the final file system), U3B-5 (signing block of an APK), U3B-6 (data after an ELF file), U3B-7 (ordinary images called incomplete), U3B-8.

## Dissent

- `archive.rs` and `oci.rs`: U3A approves, U3B does not. **Decision: changes requested** for both; U3B-1, AX-1 and U3A-2 were run.
- The lead finds U3A-1 and U3B-2 less urgent than the others of medium severity: whoever controls the program can load a library with `dlopen` instead. Both reviewers say medium, and that is kept.
- "Approved" in the adversary's report AX is not counted as a review.

## Not checked

Containerd and Docker were not run. The list of symbols and the PE code were read by one reviewer only. No fuzzing of layers that combine deletions and links.
