# U3-adv: adversary (G-SEC), binary/{archive,jar,oci,elf_pe}.rs

All runs: `$S/bin/aegisq-all`, `timeout 60`, `ulimit -v 6000000`. "Complete" below means exit 0 with
`--fail-on-incomplete`, no finding, no warning. Generators: `$S/work/U3-adv/*.py` (`h.py` runner; `t1.py` helpers `zp`, `hdr`, `f`, `END`, `GO`;
`K` = a throwaway RSA key generated for this test). Inputs were deleted; re-run `t1.py` first, `t6.py`/`t13.py` need a test binary `cbin` rebuilt.

## Read
SHA-256 | file | lines read
---|---|---
6beb23b579c932c5c8179fc4158349925d34a194f6b017ea9903c36b8fe2da96 | archive.rs | 1-215 of 404 (all but the tests)
5027f591bdfaa1025418a74802f77507818f8a226e04c6995d79080c6e7314ee | jar.rs | 1-684 (all)
0ef1f1db46f493d760ded0614e4f8fac5f8728bbcac054973ca7c6bda832530b | oci.rs | 1-1160 of 1714 (all but the tests)
61bde85ec0cc67272a4d4fb01e545fd0c91b26d371185453151679f7d6b0e66b | elf_pe.rs | 1-~790 of 1035 (all but most tests)
82170dc4e2f41f3beee19cf548475d0aa90defbfa7614d5b765024aad17462f6 | limits.rs | all
6b8ee14c7abb628814f17ddbd0dbd4937dffa1e16d7911ea5de0b8652e901286 | mod.rs | all
3b37c779cb4fbf3be97160a27fbdc1b16829bf7b1a09021d4c59f56192478779 | digest.rs | all

Also parts of lib.rs, material.rs, report/markdown.rs, and the crates tar 0.4.46, zip 9.9.0, object 0.41.0 where a conclusion needed them.

## Verdicts
path | verdict | reason
---|---|---
binary/oci.rs | CHANGES REQUESTED | key bytes in warnings and errors (1, 2); images and tars with hidden content pass as complete (3-6, 13)
binary/archive.rs | CHANGES REQUESTED | members Java loads are skipped silently (7, 8); no bound on findings or warnings (10, 12)
binary/jar.rs | CHANGES REQUESTED | 5 KB to 80 KB inputs run past 60 s or abort (10, 11); class-magic polyglot hides a key (13)
binary/elf_pe.rs | CHANGES REQUESTED | quadratic work (9); a runnable ELF without section headers passes as complete (8b)

## Findings

### U3-adv-1 Private-key bytes copied into the report from tar header errors (HIGH; invariant T1/T32 false)
- Where: oci.rs:499-500 (`clean(e)` on `entries.next()`), shown by the warnings of `walk_tar` (:612, :640) and `index_tar` callers (:255, :201). `tar` formats `numeric field was not a number: <8 bytes> when getting cksum for <100-byte name field>`. `archive::clean` only cuts to 160 bytes (its comment at archive.rs:104-106 knows the reader quotes header bytes).
- Input: `GO + hdr(b'x.txt',0) + pad(K[33:]) + END`: a member whose size field is too small, so its PEM body is read as the next header. A damaged archive can do the same.
- Observed: JSON `warnings`: `desync2.tar: stopped: numeric field was not a number: BgWzHf5g when getting cksum for IIEoAIBAAKCAQEArOMv...` (about 100 bytes of key body). Same in .tar.gz, in an image layer, with `scan` and `--image`. In JSON only: text, SARIF, CBOM and Markdown print a warning count or nothing. One gap per archive; a scan of many archives leaks more.
- Expected: no input bytes. Reproduced (t1.py, t4.py, t5.py).
- Fix: map tar errors to fixed texts (`archive header is not valid`); never format the crate's error.

### U3-adv-2 Private-key bytes copied from serde_json type errors (MEDIUM; same invariant)
- Where: oci.rs:834-836 `parse_json`; used at :271, :905, and as the exit-2 error from :183/:204.
- Input: `index.json` = `{"manifests":"<key body>"}`, or a manifest blob `{"layers":"<key body>"}`, or `manifest.json` = `["-----BEGIN PRIVATE KEY-----\n..."]` with `--image`.
- Observed: `invalid type: string "MIIEoAIBAAKCAQEArOMv..."` in JSON warnings (first two) and on stderr with exit 2, whatever the format (index.json and manifest.json with `--image`). Reproduced (t4.py `i_idxstr`, `i_blobkey`, `i_mstr`).
- Fix: report `e.classify()`, line and column only.

### U3-adv-3 Only the first gzip member is read: the rest of a layer or tar.gz is hidden (HIGH)
- Where: oci.rs:249, :285, :222, :1134 use `flate2::read::GzDecoder`, not `MultiGzDecoder`. The end of member 1 on a 512-byte boundary reads as the end of the tar.
- Input: `gzip(GO) + gzip(f('etc/ssh/ssh_host_rsa_key',K)) + gzip(END)`, alone or as a layer whose digest matches.
- Observed: complete, 0 findings; `--fail-on low --fail-on-incomplete` gives "Gate: passed for the declared scope". GNU tar, Python and Go `archive/tar`+`compress/gzip` all list the key. This is also the layout of eStargz layers and of `pigz`-style or concatenated gzip, so ordinary images can be affected (reasoned from the format; tested on a synthetic layer). Reproduced (t1.py `multigz`, t4.py `i_estargz`, g.go).
- Fix: `MultiGzDecoder` everywhere; count non-zero data after the end as not analysed.

### U3-adv-4 A link or directory header with a size hides the members after it (HIGH)
- Where: oci.rs:491-556 and :617: raw `tar` skips `size` bytes for every type; other readers take size 0 for types 1, 2, 5.
- Input: `GO + hdr('l', len(M), typ=b'1' or b'2' or b'5') + M + END`, `M = f('k.pem',K)`.
- Observed: complete, 0 findings, also as an image layer (link type 1). GNU tar, Python and Go list `k.pem`. Reproduced (t1.py, t3.py, t4.py `i_link`).
- Fix: a non-zero size on a link, directory, device or FIFO: stop with not_analysed.

### U3-adv-5 An archive that calls itself an image hides everything its manifest does not name (HIGH)
- Where: oci.rs:259-268 returns only `scan_layers`; :872 and :918 take a missing or empty `manifests`/`layers` as an image with no layers; :909-916 ignores `layers` when `manifests` is present.
- Inputs: (a) a tar with `manifest.json` = `[{"Layers":["l.tar"]}]`, a harmless `l.tar` and `k.pem`; (b) `oci-layout`, `index.json` = `{"manifests":[]}` or `{}`, and `k.pem` or real blobs; (c) a valid image manifest with an added `"manifests":[]`.
- Observed: complete, 0 findings, in `scan` for all three and in `--image` for (b), (c) and an extra `k.pem` beside a valid image. Reproduced (t1.py `manifest`, `oci_empty`, `oci_nokey`; t4.py `i_manlayers`, `i_emptyidx`, `i_cfg`). How runtimes treat (c) was not tested.
- Fix: scan, or count as not analysed, every member no manifest reached; an image with no layers, or a document with both keys, is not complete.

### U3-adv-6 Other tar content dropped without a count (MEDIUM)
All complete with 0 findings, reproduced (t1.py, t4.py, t11.py, t12.py):
- unknown type flag (`typ=b'Z'`), oci.rs:552: GNU tar extracts it as a file;
- a PAX 1.0 sparse member (`GNU.sparse.major=1`), oci.rs:530-535: the NUL-padded map makes the member "binary"; GNU tar restores the key byte for byte. The GNU `S` type is refused, this one is not;
- `.wh.key.pem` with content in a layer, oci.rs:1091;
- members after a lone zero block or after the end blocks (GNU tar and Python also stop there; Go gives an error);
- gzip of 1,024 zero bytes then a key (oci.rs:292 calls it an empty tar), so it is not counted as an unread gzip.
Fix: count each as not analysed when it has data.

### U3-adv-7 JAR members that Java loads are skipped silently (HIGH)
- (a) archive.rs:171 `entry.is_symlink()`: `external_attr = 0o120777<<16` on `A.class` and `k.pem`. (b) archive.rs:171 `entry.is_dir()`: names `A.class/`, `k.pem/` (and `k.pem\`). (c) archive.rs:156-159: EOCD entry count set to 1 while the directory holds 3: the walk trusts the count.
- Observed: complete, 0 findings. `java -cp x.jar A` runs the class (3DES) and reads `k.pem` (1671 bytes) in all of (a), (b), (c) (the backslash name was not run in Java). Reproduced (t2.py).
- (d) A ZIP64 end record that names the real directory beside a classic end record that names a decoy: AegisQ reads the decoy, complete; `unzip -l` and Python list the real members; Java refused the file (t12.py).
- Fix: read any such entry with a non-zero size; compare the directory's declared size and end with where the walk stopped; refuse disagreeing ZIP64 records.

### U3-adv-8 Runnable or readable artefacts not recognised, or half read (MEDIUM)
- (a) mod.rs:93, :108: a JAR with a prefix (`#!/bin/sh` stub as in executable JARs; `java -cp` runs it) and a v7 tar (no `ustar`; GNU tar, Python, Go read it) count as `skipped_binary`. Alone in a scan the exit is 1; beside one clean file the scan is complete.
- (b) elf_pe.rs:552-570, :630: an ELF with `e_shoff`, `e_shnum`, `e_shstrndx` zeroed still runs and calls libcrypto; library, symbols and PEM key vanish, complete. `object` finds `.dynamic` and symbols through sections only. With only `.rodata` typed NOBITS or marked writable the PEM key vanishes, complete.
- (c) A JAR appended to an ELF or PE: only the executable is read, complete; `java -cp plain.exe A` ran the class.
- Reproduced (t1.py, t2.py, t6.py, t11.py). Fix: find the zip end record and check a tar checksum before the binary skip; use PT_DYNAMIC and PT_LOAD when sections are absent; count overlays.

### U3-adv-9 Quadratic work on ELF files, outside every budget (HIGH)
- (a) elf_pe.rs:618-637, :650: each `-----BEGIN CERTIFICATE-----` without an END searches 64 KiB, and is not counted in `MAX_PEM_HEADERS` (`continue` comes before `seen`). CPU 6.2, 12.2, 25.5 s for 1, 2, 4 MiB: about 6 s per MiB, so roughly 400 s for one 64 MiB file (extrapolated).
- (b) elf_pe.rs:630: sections may overlap and are not limited, so (a) repeats per section. A JAR of 5,204 bytes (one ELF, 256 KiB of headers, 400 sections over it) was killed at 60 s.
- (c) elf_pe.rs:457: every symbol without a version tries every linked library. n libraries and n symbols: 0.2 s at 1,000, 2.5 s at 4,000 (231 KB). At the 200,000-entry cap: about 25 minutes (extrapolated).
- Reproduced (t8.py, t9.py). Fix: count every header tried, one forward pass for END, merge section ranges and charge the bytes to the budget, cap known libraries (for example 256).

### U3-adv-10 An 80 KB JAR aborts the process by memory (HIGH)
- Where: archive.rs:159-203: central entries may share one local file; nothing limits findings (jar.rs:103).
- Input: 100 central entries with 500-byte names over one 2 MiB text of `-----BEGIN PRIVATE KEY-----` lines, kept under 100:1.
- Observed: `memory allocation of 31247952 bytes failed`, SIGABRT after 37 s under the 6 GB limit; no report. 2 entries (27 KB) give 147,396 findings, 478 MB RSS and 217 MB of JSON. Without overlap the same needs about 2.7 MB (reasoned). T31 says a cap gives "a warning, never a panic".
- Reproduced (t15.py). Fix: cap findings per artefact and per scan, counted as not analysed; refuse overlapping local ranges.

### U3-adv-11 Class constant pool: 65,000 references to equal long strings (MEDIUM)
- Where: jar.rs:285-287, :392: a `BTreeSet<&[u8]>` compares 64 KiB slices for every reference. One class: about 0.5 s CPU from 10 KB. 700 overlapping entries (47,810-byte JAR): killed at 60 s. Reproduced (t7.py, t9.py).
- Fix: drop duplicate pool indices before resolving; only literals up to 64 bytes or holding `-----BEGIN ` need the set.

### U3-adv-12 Limits stated in T31 that do not hold (MEDIUM)
- (a) "at most 16 warnings per archive": jar.rs:70, :86 warn straight to the session. 99,000 broken 10-byte classes gave 99,000 warnings and 58 MB of JSON.
- (b) "2 MiB per member passed to the text rules": a text file that starts `PK\x03\x04` (`cap_a.py`) or has `ustar` at offset 257 (`cap_b.py`) is read to 64 MiB, its reader fails, and lib.rs goes on with the text rules. 8 MiB of Python: 42 s and 381,296 findings; the second was killed at 60 s. Tested on disk; members take the same path (reasoned; oci.rs:577, archive.rs:135).
- (c) A layout directory: each blob is read and hashed in full, never charged (oci.rs:1071, :1080). 1,000 hard links to one sparse 64 MiB file: killed at 60 s; 16 took 2.5 s CPU. RSS stays at 78 MB.
- Reproduced (t7.py, t9.py, t14.py). Fix: route member warnings through `Warnings`; re-check the text cap after a failed reader; charge blob bytes.

### U3-adv-13 Class-file magic in front of a PEM key hides it (MEDIUM)
- Where: jar.rs:68-72, :201-211 (and lib.rs for files on disk). Input: `CAFEBABE 00000034 0001 0A` + PEM as `server.key`.
- Observed: complete, 0 findings, on disk and in a tar; `openssl rsa -check` says "RSA key ok". A PEM after one NUL byte is hidden the same way in a tar (`nul.tar`), by the binary skip in lib.rs. Reproduced (t11.py, t16.py).
- Fix: search for PEM headers in the bytes after the constant pool, and in small binary members.

### U3-adv-14 Locations an attacker can choose (LOW)
- (a) oci.rs:958-964, :1116-1121: a `docker save` layer path `sha256:<64 hex>!usr/lib/x.jar` gives findings at `image.tar!sha256:<hex>!usr/lib/x.jar!...` with no digest check and no `unverified:`. The bare `sha256:<hex>` is caught.
- (b) archive.rs:87-101: `!` in a member name is kept (`lib.jar!in/k.pem` looks nested), and bidirectional controls (U+202E) pass to text output.
- (c) report/markdown.rs:11 escapes only `|`: a member name with a backtick closes the code span, so `<img src=...>` is raw HTML in the Markdown report. Outside my paths.
- Reproduced (t4.py `i_spoof`, t5.py). Fix: escape `!`, backticks and format controls in names; refuse `:` and `!` in legacy layer paths.

### U3-adv-15 False "not in the final file system" note (LOW)
- oci.rs:1067: a layer listed twice around a whiteout (A, W, A) is scanned once, so the key is noted as deleted although the last layer restores it. Reproduced (t10.py `i_reuse`). Two images that share a layer should give the same (reasoned).

## Questions answered
- (a) Key bytes in output: yes, findings 1 and 2.
- (b) Complete with hidden content: yes, findings 3-8 and 13.
- (c) Cost past the limits: yes, findings 9-12.
- (d) Path outside the target: not achieved.
- (e) Panic or crash: no panic; an abort by memory (10).
- (f) Wrong location or digest: 14, 15. Bytes that differ from a digest were always labelled `unverified:`.

## Considered and rejected
Failed attacks, all run:
- Path escape: `../`, absolute and `C:\` member names, layer paths `../../etc/hostname` and `/etc/hostname`, digests with `/`, `..` or dots: labels only, or refused and counted.
- Layout directory with a symlinked blob, `blobs/` or `index.json`, or a FIFO as blob or index: refused, no hang.
- Digest tricks: upper-case hex, hex cut by one, `md5:`, a wrong bare `sha256:` layer path: all `unverified:` and incomplete.
- Two end records with a decoy in the comment: the real directory was read. A multi-disk mismatch is counted (Java opens it).
- `PK` or `\x7fELF` in front of a PEM: key found, scan incomplete. ELF `.dynamic` and `.dynsym` typed NULL: warned and counted.
- PAX global `path` or `size`, duplicate tar names, a key named `terraform.tfstate`: found, or skipped with a warning (that last one still exits 0).
- Key bytes in SARIF, CBOM, Markdown or text through finding 1: not present.
- 2,400 mutated JAR, ELF, PE, tar, tar.gz and OCI files, 150 of the 2,400 also with `--image`: no panic, crash or key bytes.

## Not checked
- The unit tests in the four files; coverage-guided fuzzing; PE import or section cost; PE equivalents of finding 8b.
- Real eStargz, `docker load` or a registry image; other JVM versions; zstd layers; a swap race on a layout directory; `--ai`; Windows and macOS.
- Whether findings 9-12 scale as extrapolated past 60 s.
- Key fragments in evidence of source-code rules (`redact` keeps runs under 24 characters): outside these paths.
