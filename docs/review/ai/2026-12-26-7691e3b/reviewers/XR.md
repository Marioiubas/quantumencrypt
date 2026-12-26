# XR: adversarial review of the artefact readers and the clock (7691e3b)

## 1. Role and what was read

I am an AI reviewer. Reviewer and author may be the same family of model. My task was only to break things; I give no approval, only findings and what held.

SHA-256 (paths from the root of src-pin):

```
3338f7b6720f778ce0890029b82ebd64237da2262e6c1a8f8b42d257dba0af86  crates/aegisq-discovery/src/binary/elf_pe.rs
fac6f4a8e3b469b2e68e843b9f9d95672b991f5da26e381d9d861504b7149d2e  crates/aegisq-discovery/src/binary/names.rs
f90dcde705cb3c5c0726ea5ad796f11df03086cbab2d974b1e873f0e39e61a6b  crates/aegisq-discovery/src/binary/oci.rs
c12fad3b26d2929a04252e27dc0868a4ee7fe1fe93fb28699dffbafa0224d1fd  crates/aegisq-discovery/src/binary/archive.rs
ceaade839699272628806ca451732ca27fe09155ad7add9d5a99ac5c9634db85  crates/aegisq-discovery/src/binary/limits.rs
3f750004ae8c6d393af3126443f7627e90c785838081c4ad9e285d138b0b9194  crates/aegisq-discovery/src/binary/jar.rs
416666db3f7c08972d1abf24c1561eaf376e74be350a728061c99979cca0a5b4  crates/aegisq-discovery/src/binary/mod.rs
61ae1cb1809a87f6f1bb924bd390b5ef876be797411585ab9770fb410b51af86  crates/aegisq-discovery/src/lib.rs
cac7a037bd8a2981b659b092a451efcda518e97c0de7a6cf4481912c56b62f0d  crates/aegisq-core/src/clock.rs
2947d0f7107269c0782c41c6a089586deacb4acddceebcc3a237bb29652d1abf  crates/aegisq-discovery/src/ast/process.rs
```

- Read in full (non-test code): clock.rs, limits.rs, names.rs, binary/mod.rs, archive.rs.
- Read in part: oci.rs (nearly all non-test code), elf_pe.rs (lines 690-1490; the rest only through the difference with 328392d), jar.rs (1-560, not the class findings after that), lib.rs (about 780-1735 and the difference), ast/process.rs (the first 120 lines). Test code mostly not read.
- Not read: the grammars and the source rules.

The machine was loaded (load average 6 to 12 on 4 cores), so CPU time is given beside wall time where it was measured.

## 2. Findings

### XR-1: the parse time of many small members adds up without a limit. High, older, list A
- Place: `binary/limits.rs` (the `Budget` has no budget for syntax analysis) and `ast/mod.rs:98` (`PARSE_BUDGET`, 750 ms, is for one file).
- Input: `a/z6.py` writes `p140.zip`, 16,396 bytes: 140 members `m<i>.rs`, each `a=` 1,500 times and then `//<i>`.
- Command: `aegisq-pin scan p140.zip -f json`.
- Observed, wall time: pin 83.2 s, 78.9 s and 70.8 s (45.6 s of CPU in the last); old 99.4 s. With `--no-syntax`: 0.22 s. The first two pin runs gave 10 and 22 syntax fallbacks, so the report also differs from run to run.
- It grows with the number of members. 90 members (10,479 bytes) took 29 s of CPU. 1,000 members (119,037 bytes) were not done after 100 s, nor 6,000 (730,981 bytes) after 180 s; I stopped both. At about 0.3 s of CPU a member, 6,000 would need about half an hour (an estimate, not a run).
- Cause: a member of 3 KB takes a third of a second or more in the parser, below its 750 ms, so it counts as answered and "8 without an answer in a row" never applies. The 120 s clock is per member, and the text budget (16 MiB) counts bytes, not cost. Other patterns also do it: 20 members of 16 KB took 37 s (C#, `a<`), 21 s (Java, `a<`), 19 s (TSX, `a<b,`).
- Suggested fix: a total for syntax analysis per top-level artefact, for example 20 to 30 s of parser time. After it, members get line rules only and count as syntax fallbacks, as they do now for one file. A total for the whole scan would cover a directory of such files too.
- Why A: it is the brief's own definition of high, and the fix changes scan code. Two facts for the owner: T31 already says that the clock bounds each member, "not the total time of a scan", but it explains this with many large archives, not with 16 KB; and the archive fuzz targets run without syntax analysis, so the campaign itself would neither hit this nor be slowed by it.

### XR-2: a PE file whose PE header lies past the first 4,096 bytes is not read. Low, older, list B
- Place: `binary/mod.rs:87` and `:106` (`sniff` looks for `PE\0\0` only in `SNIFF_BYTES`).
- Input: `shift(PE, 0x1000)` in `b/t5.py`: the example `cng-keygen.exe` with 4,096 zero bytes put before its PE header and all file offsets corrected. I did not load it on Windows.
- Observed, pin and old alike: the unchanged file gives 6 findings, the same with 0xe00 bytes added. With 0x1000 the four library findings (advapi32, bcrypt, crypt32, ncrypt) are gone; only the PEM blocks are found. Inside a tar next to another file, without PEM blocks: `complete: true`, and the file is counted only as `skipped_binary`, "binary, in no format AegisQ reads", which is untrue. Alone on disk the scan is incomplete.
- Suggested fix: read `e_lfanew` against the whole slice; the bytes are in memory.
- Why B: the file is counted, and such a large DOS stub is uncommon. The fix is small if the file is opened anyway.

### XR-3: a PEM key in the data of a GNU `K` record, or after the NUL in an `L` record, is not said. Low, older, list B
- Place: `binary/oci.rs:1006-1015`: these data are cut at the first NUL and do not pass through `has_pem`, unlike PAX data (1017), padding (903) and headers (948).
- Input: `b/t1.py`, cases "K record symlink PEM", "K record hardlink PEM", "L record PEM after NUL".
- Observed, pin and old: 0 findings, `complete: true`, nothing about a PEM header. The same key in a PAX comment, in padding or in an `L` name makes the scan incomplete.
- Suggested fix: `self.pem |= has_pem(&data)` before the data are cut.
- Why B: no tool that I know of puts a key there.

### XR-4: ELF libraries named by `DT_AUXILIARY`, `DT_FILTER` or `DT_AUDIT` are not looked at. Info, older, list B
- Place: `binary/elf_pe.rs:1293` (only `DT_NEEDED` is read).
- Input: `b/t5.py`: libraries linked with `-Wl,--auxiliary,libcrypto.so.1.0.0` or `--filter`, and a program with `--audit`.
- Observed: 0 findings, `complete: true`. The module says that it reads `DT_NEEDED`, so nothing false is claimed. One line in the documentation is enough.

Nothing was found that 328392d reports and the pin does not. In the crafted cases of section 3 the only differences between the two were two improvements: a PEM header in a symbolic link's target and one in the owner field now make the scan incomplete.

## 3. What held

- (a) Memory: gzip layers of 60 MB of zeros, nested gzip, 90,000 empty members, 60,000 long names, 60,000 hard links, 2,000 hard links to one text, 50,000 weak calls in 2,500 members, 1,000 layers of whiteouts. At most 196 MiB and 4.5 s.
- (b) About 130 crafted archives, images and executables, most on pin and old: links (hard, symbolic, forward, chained, across layers), whiteouts with content, duplicate names, tar types 7, A, D, I, M, S, V and NUL, sizes in base 256, blank and negative, PAX path, size and comment, joined gzip streams, trailing data after tar, gzip, zip, ELF, class files, key stores and certificates, zip entries outside the directory, wrong offsets and sizes, layers that are missing, unlisted, doubled, or themselves a zip or JSON, a blob under a wrong digest, unread formats. Apart from XR-2 and XR-3, the key was reported or the scan was incomplete. Exceptions that are documented scope: Terraform state, Mach-O, a symbolic link with a source name, raw LZMA, zlib and brotli in an archive (counted as `skipped_binary`).
- (c) and (e) 352,200 mutated tar, zip, gzip, ELF and PE files (`c/fz.py`, seeds 1 and 2) through `aegisq-pin-checked`, in directories of 300: no panic, no overflow, no fault or time-out warning, every scan ended; slowest directory 1.6 s.
- (d) I could not make a member that really runs for 120 s. Instead I built a copy of the pin (`src-fast/`, `inj/`, input from `b/mkinj.py`) in which `tick()` ends a file at random, as time-up or as a panic. 197,064 scans of six nested artefacts, 131,208 with at least one cut, without syntax analysis: no finding that the full scan lacks, no missing finding without an incomplete scan, no cut that was not counted, nothing escaped the guard.

Not checked: `--ai` beyond a few timings, `--image` on OCI directories, state after a cut with syntax analysis on, Windows loading of the PE of XR-2, key stores beyond simple cases, long fuzzing.

## 4. Verdict per file

By my task I approve nothing. "No fault found" means only that.

| File | Verdict |
|---|---|
| binary/limits.rs | changes requested (XR-1) |
| binary/elf_pe.rs | no A finding (XR-4, B) |
| binary/names.rs | no fault found |
| binary/oci.rs | no A finding (XR-3, B) |
| binary/archive.rs | no fault found |
| binary/jar.rs | no fault found; read in part |
| binary/mod.rs | no A finding (XR-2, B) |
| discovery/src/lib.rs (clock and guard only) | no fault found; read in part |
| core/src/clock.rs | no fault found |
