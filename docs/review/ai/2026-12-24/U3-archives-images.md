# U3: archives, images and binaries

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U3-r1](reviewers/U3-r1.md) and [U3-r2](reviewers/U3-r2.md) (reviewers, all four files), [U3-adv](reviewers/U3-adv.md) (adversary). None saw another's result. All paths are G-SEC.

| Path (`crates/aegisq-discovery/src/binary/`) | SHA-256 | Verdict |
|---|---|---|
| `archive.rs` | `230cf59b118c6765573ec84c83cd946282c7134daffce8b40c60a3f6d32dec0d` | **changes requested** (3 of 3) |
| `jar.rs` | `6fcd880ba71bc1984ba94d3f3fb4ac8fa7c613bfcd192c2e5851b28c2f502809` | **changes requested** (r1 and r2) |
| `oci.rs` | `8b5ed9457b7e98d1bc8bd16eea776d7ab8fd29e9fdbe21292a672abcf381fc04` | **changes requested** (r1 and r2) |
| `elf_pe.rs` | `7d4003c5fb57c7917fff1f26e066e06a629a798d6a47e8e8906ba44183082cd3` | **approved** (3 of 3), low findings open |

**What held:** about 30 more crafted zip, tar, gzip, image and layout inputs were read or counted. No panic, no name used as a path, no link followed, no key body or control character in an output.

"Silent" means: no finding, no warning, coverage `complete`, and `--fail-on low` exits 0.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U3b-1 | **high** (r2: medium) | Ten bytes, `CAFEBABE 0000 0034 0001`, in front of a JAR hide all of it. It passes as an empty class file (`lib.rs:802`, `jar.rs:80,221-237`). `java -jar` runs it. Silent, also when nested or in an image layer. A key-store header has the same effect. Reproduced by the lead | Look for a zip end record before the key-store, class and DER returns; count what follows a constant pool | r1-2, r2-1 |
| U3b-2 | **high** | Entries hidden in the byte range that the directory gives to another entry are neither read nor counted (`archive.rs:229-283,370`). Four forms; Java's `ZipFile` reads the key in two of them. The module header promises the opposite. Reproduced by the lead (end record with a low count) | Count a member whose decoder leaves bytes over; compare method and sizes with the local header; use the same end record as the zip library | r1-3, r2-3 |
| U3b-3 | **high** (r1, r2: medium) | A zip with any byte before it and any byte after it is a "binary", out of scope without a warning (`archive.rs:206-221`, `mod.rs:203`). `python3 app.pyz`, unzip and Python read it. A 1 KB example with an RSA key is silent. A decoy end record in the comment does the same for a JAR behind a script, which Java runs. Reproduced by the lead | Search backwards for the end record as the zip library does, or count a file that holds one | all three |
| U3b-4 | medium | `path` in a global PAX header is ignored, so GNU tar and Python see another file name than AegisQ (`oci.rs:728`). Plain tar files only | Apply it, or count it | r2-4 |
| U3b-5 | medium | Time: whiteouts times found files is quadratic. A 0.8 MB image takes 25 s, one of 3.9 MB takes 202 s (`oci.rs:1311,1431`). Ratios multiply over nested levels, and empty gzip members cost nothing: a 51 KB zip took 270 s (`limits.rs:149`, `oci.rs:102,269-293`) | Test for a match without copying; charge every gzip member; check the ratio against the outer file | r1-5, r1-6, r2-5 |
| U3b-6 | medium | Size: 5.4 KB of input gave 5.4 GB of memory and 1.8 GB of reports with all formats, inside the new caps on findings (`limits.rs`) | Cap the bytes of all findings, and the length of a location | r2-6 |
| U3b-7 | low | A PEM key in a zip comment, an extra field or a gap is silent; a tar that starts with a zero block is a "binary"; "not in the final file system" is wrong when a hard link to the key remains; a second PAX header clears the note about a sparse file | See the reports | r1-4, 7, 8, r2-8 |
| U3b-8 | low | `elf_pe.rs`: a shortened `.dynsym` loses the imported RSA symbol without a trace (the library is still found); libraries renamed by auditwheel (`libcrypto-<hash>.so`) are missed | Compare the symbol count with the dynamic table; accept the suffix | r1-9, r2-7 |

## The findings of 2026-12-23

| Finding | Result | Why |
|---|---|---|
| U3-F1 to F4, F6 to F9, F12, F14, F15 | fixed | Original inputs and variants. A wrong manifest digest (F15) was not run |
| U3-F5 | **partly**; answer not accepted | "Local entries that the directory does not list are counted" is false (U3b-2) |
| U3-F10 | **partly** | A prefix and one trailing byte (U3b-3) |
| U3-F11 | **partly** | A JAR behind the class magic (U3b-1) |
| U3-F13 | **partly** | Hard links (U3b-7) |

## Dissent

- U3b-1 and U3b-3: some reviewers rated them medium, because they need a file made on purpose. The lead takes high: a key or a whole program passes the gate, with a change of ten bytes or two, and the scan says that it is complete. The old candidate missed the same files, so these are not regressions.
- `jar.rs` and `oci.rs`: the adversary found nothing of medium or higher in them. The lead follows the two reviewers, whose cases were reproduced.

## Not checked

Crafted PE files (the code was read only), zip64 beyond one case, 32-bit and big-endian ELF, a real container runtime, Windows and macOS, coverage-guided fuzzing.
