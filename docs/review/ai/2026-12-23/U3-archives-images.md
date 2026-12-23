# U3: archives, images and executables

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U3-r1](reviewers/U3-r1.md) (reviewer, four files), [U3-r2](reviewers/U3-r2.md) (format specialist: archives, JARs, images), [U3-adv](reviewers/U3-adv.md) (adversary, four files). None saw another's result. All paths are G-SEC.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-discovery/src/binary/archive.rs` | `6beb23b579c932c5c8179fc4158349925d34a194f6b017ea9903c36b8fe2da96` | **changes requested** (3 of 3) |
| `crates/aegisq-discovery/src/binary/oci.rs` | `0ef1f1db46f493d760ded0614e4f8fac5f8728bbcac054973ca7c6bda832530b` | **changes requested** (3 of 3) |
| `crates/aegisq-discovery/src/binary/jar.rs` | `5027f591bdfaa1025418a74802f77507818f8a226e04c6995d79080c6e7314ee` | **changes requested** (r1 approve, r2 and adversary changes) |
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | `61bde85ec0cc67272a4d4fb01e545fd0c91b26d371185453151679f7d6b0e66b` | **changes requested** (2 of 2) |

What held: links are never followed and member names are never used as paths. Traversal in digests and layer paths is refused. A digest check covers the same bytes that are analysed, and a wrong digest is labelled `unverified:`. Decompressed bytes and nesting are bounded on the input side. Key-store bytes reached no output. Several thousand mutated files gave no panic.

"Silent" below means: no finding, no warning, coverage `complete`, and exit 0 with `--fail-on-incomplete`.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U3-F1 | **high** | Private-key bytes reach the JSON report. With a damaged tar header or an understated member size, the `tar` crate's error text quotes the header, which is then key text (`oci.rs:499`, `archive.rs:107`). r1 got a whole key over several warnings. T32 is false. Reproduced by the lead | Fixed texts for reader errors; never pass a parser's message on | r1-1, adv-1 |
| U3-F2 | **high** (r1: medium) | Only the first gzip member is read, so the rest of a layer or `.tar.gz` is silent (`oci.rs:65,222,249,285,1132`). By its format description, eStargz uses several members, so ordinary images may be affected (no real one was tested). Reproduced by the lead | `MultiGzDecoder`; count bytes left over | r1-2, r2-1, adv-3 |
| U3-F3 | **high** | A directory, link or FIFO header with a non-zero size hides the members after it. GNU tar, Python and Go list them. Reproduced by the lead: `tar` lists `id_rsa`, AegisQ is silent | Stop with a counted failure on such a header | r2-2, adv-4 |
| U3-F4 | **high** (r1: medium) | A tar taken for an image hides everything its manifest does not name. An empty `index.json`, or `"manifests": []` beside `layers`, hides the whole tar (`oci.rs:259,704,812,851,968`) | No layer means no image: walk it as a tar. Follow both manifests. Count every member not used | r1-3, r2-4, r2-5, adv-5 |
| U3-F5 | **high** (r1: medium) | JAR members that Java loads are silent: a symlink mode, a name ending in `/`, or an entry count that is too low (`archive.rs:159,171`). Reproduced by the lead for the trailing `/` | Compare the end of the central directory; read such entries as ordinary members | r1-5, r2-3, adv-7 |
| U3-F6 | **high** (r1: medium) | Small files take unbounded time in the ELF reader: a 5,204-byte JAR was killed at 60 s (`elf_pe.rs:457,618-650`) | Count every header tried; merge section ranges; cap libraries; charge the budget | r1-4, adv-9 |
| U3-F7 | **high** (r2: medium) | Findings have no cap: an 80 KB JAR aborts under a 6 GB limit (`jar.rs:66-104`) | Cap findings per artefact and per scan, counted as not analysed; refuse overlapping entries | r2-6, adv-10 |
| U3-F8 | medium | Key text from JSON type errors in `index.json` or a manifest reaches warnings (`oci.rs:834`) | Position only | adv-2 |
| U3-F9 | medium | Other tar content is dropped without a count: unknown types, PAX sparse members, a global PAX `size`, data after zero blocks | Scan or count each | r1-6, r2-2, adv-6 |
| U3-F10 | medium | JARs with a prefix and v7 tars are called "binary, in no format AegisQ reads", and leave no trace inside an archive. Executables without section headers read as complete | Look for the end record; carry `skipped_binary` from members | r1-7, r1-8, r2-7, adv-8 |
| U3-F11 | medium | `CAFEBABE` in front of a PEM key hides the key (`jar.rs:68,201`); OpenSSL still reads it | Search for PEM headers after the constant pool | adv-13 |
| U3-F12 | medium | Three limits of T31 do not hold: 16 warnings per archive (99,000 seen), the 2 MiB text cap, and blobs of a layout directory are not charged. A class file can also force very many long comparisons | See the reports | r1-9, r2-9, adv-11, adv-12 |
| U3-F13 | low | The note "not in the image's final file system" can be false | Compute it per image | r2-8, adv-15 |
| U3-F14 | low | `scan --image` on a FIFO blocks for ever (`oci.rs:161,192`). A legacy layer path can imitate a verified digest; bidirectional characters pass in names | `open_regular`; mark legacy paths; clean names | r2-10, adv-14 |
| U3-F15 | info | COMPLETENESS_MATRIX C19 does not match the code, which is stricter | Correct the document | r2-11 |

F2 to F5 are the most serious together: each lets the author of an image or archive hide a private key from a scan that then says it is complete. D-2 is false for all of them.

## Dissent

- `jar.rs`: r1 approved, as the class and key-store parsing is sound. r2 and the adversary asked for changes for F7 and F11. The lead agrees with them.
- On severity, r1 was one step lower for F2, F4, F5 and F6. The lead takes high for F2, F4 and F5 because the scan claims to be complete, and for F6 and F7 because a tiny file stops the whole scan.

## Not checked

Real `docker load`, containerd or a real eStargz image; Docker's behaviour was inferred from Go's libraries and from knowledge. Coverage-guided fuzzing, the cost of PE files, `JarInputStream` views, Windows and macOS. Costs beyond 60 s are extrapolated. The image configuration blob is neither read nor counted, and no reviewer judged whether it should be.
