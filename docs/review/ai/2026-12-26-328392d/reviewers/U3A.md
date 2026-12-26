# U3A: archives, images and executables (`crates/aegisq-discovery/src/binary`)

> AI review, one reviewer of several. No human reviewed anything recorded here. Reviewer and author are AI models, possibly of the same family, and can share blind spots. A clean result is not proof of security. Where reviewers differ, the summary of the lead decides.

This is an AI review. Commit 328392d, new and old binaries as given. Machine shared and loaded: times are `user` time.
Scripts: `work/U3A` (`elf.py`, `t3.py`, `t4.py`, `t8.py`-`t12.py`, `t1.py`, `t2.py`, `names2.py`, `z1.py`, `o1.py`, `o2.py`, `fz.py`, `lab.py`).
Every scan: `aegisq-new scan DIR --format json`, `ulimit -v 4000000`, `timeout 60`.

## Read

| File | SHA-256 | Read |
|---|---|---|
| elf_pe.rs | `f879b14801837af301297915941f0fa35d6b468adb7c2d93624dfb3a3a064e5c` | all code; tests not |
| archive.rs | `a938f3fb68729929fd4b45e607682e4ff8e12ade86ef48a19d5a484ab865ac9b` | all code; tests not |
| oci.rs | `e1b01c585e689c747e0b5bb7bfd02d23241ac02ad05f4eb6a74510ccb9fa8b63` | all code; tests not |
| names.rs | `aad6fa9e09bcbbeedd377e140a4c472a6dfbddbc34d2fd8fe1054591956977d5` | all code; tests not |
| jar.rs | `3f750004ae8c6d393af3126443f7627e90c785838081c4ad9e285d138b0b9194` | all code; tests not |
| limits.rs (not gated) | `47ec1b35bad1793049a964af9696909feb38312aa36d5283cbc1a2d61c525b9d` | all code |
| mod.rs (not gated) | `416666db3f7c08972d1abf24c1561eaf376e74be350a728061c99979cca0a5b4` | all code; tests not |
| digest.rs | `3b37c779cb4fbf3be97160a27fbdc1b16829bf7b1a09021d4c59f56192478779` | not read |

The code was read in its new state. Of the diffs only the first 420 lines of that of elf_pe.rs were read as a diff.

## Phase 1 findings

### U3A-1, high, older than this candidate, list A: a small ELF file holds the whole scan for minutes to hours
`elf_pe.rs:601` (`max_names`), `:860` (`MAX_VERSION_STEPS`), `:1191` (`version_steps`), `:1372` (call), `:644` (`file.imports()`).

The table of symbol versions is built inside `file.imports()`, before the first import is given. For each entry the reader searches for the
end of its name. The comment at `max_names` describes this danger ("would take hours") and limits it for symbols to 16 GiB of
work. For versions only the *number* of entries is limited (1,000,000 needed versions), not entries times length of the name. For *defined*
versions (type 0x6ffffffd) `version_steps` counts nothing at all.

Input a, `elf.verbomb(L)`: sections `.dynstr` (one name of L letters), `.dynsym` (one symbol), `.gnu.version`, and
`.gnu.version_r` with 15 entries that say `vn_cnt` 65,535 and share one `vernaux` with `vna_next` 0 and `vna_name` 1.

| File | Result, new | Old |
|---|---|---|
| L = 160,000 (161 KB) | 2.8 s, complete, no warning | 2.9 s |
| L = 300,000 (301 KB) | 7.8 s, complete, no warning | - |
| L = 1,000,000 (1 MB) | 17.7 s, complete, no warning | 17.6 s |
| L = 2,000,000 (2 MB) | stopped by `timeout 60` after 50.6 s of `user` time | - |
| L = 1,000,000 in a `.tgz` of 14,532 bytes | 17.9 s, complete | - |
| L = 2,000,000 in a `.tgz` of 33,402 bytes | stopped by `timeout 60` | - |

With 4, 8 and 15 entries (L = 1,000,000): 4.75, 9.44, 17.7 s: linear in the entries. A name of 60 MB with only 500 and 1,000 steps took
4.9 and 5.9 s. From these numbers the 1,000,000 steps that are allowed take about an hour or more at 60 MB (calculated, not run).

Input b, `elf.verbomb(L, 0, n)`: n `verdef` entries of 20 bytes that share one name:

| n, L, file | new | old |
|---|---|---|
| 50,000, 1 MB, 2 MB | 0.46 s | 0.46 s |
| 100,000, 2 MB, 4 MB | 2.2 s | 2.5 s |
| 200,000, 4 MB, 8 MB | 27.6 s | - |

Four times and more for each doubling, and no limit but the size of the file (64 MiB).
Expected: counted as not analysed, like 200,000 symbols with a long name (0.16 s, "stopped after 17179 library and import entries").
Refutation tried: the ratio limit and the limits on steps, imports and artefact size do not stop it (runs above); one such member in an archive is enough.
Fix: count the steps of both tables, and leave the imported symbols unread (counted) when `steps * (longest_name + 1)` is over the same 16 GiB,
or better a smaller figure. This work should also come off the budget for the names of symbols. Add both inputs to the time tests of the fuzz targets.
A fuzz campaign will otherwise meet it as a timeout.

### U3A-2, low, older, list B: libraries that the loader takes from other tags are silent
`elf_pe.rs:1218` (`dynamic_tags`), `:613`. Only DT_NEEDED is read. Inputs: `gcc -shared -Wl,-f,libcrypto.so.3` (DT_AUXILIARY), `-Wl,-F,libcrypto.so.3`
(DT_FILTER), a program with `-Wl,--audit=libcrypto.so.3` (DT_AUDIT). `LD_DEBUG=files` shows that glibc 2.39 loads libcrypto for all three.
Observed: no finding, no warning, complete, old and new. The control with DT_NEEDED is found. DT_DEPAUDIT is also silent; that it loads was not checked.
Refuted in part: the finding is named after DT_NEEDED and nothing false is claimed; such files are rare.
Fix: read tags 0x7ffffffd, 0x7fffffff, 0x6ffffefc and 0x6ffffefb like DT_NEEDED, or name them as a limit.

### U3A-3, low, older, list B: two forms of PE file hide what they import
- `elf_pe.rs` (section mapping of `object` is used as it is). `round.exe`: a section with PointerToRawData 0x5f0. Windows rounds this down to 0x400, where the
  import table for `bcrypt.dll` is; AegisQ reads the table at 0x5f0, which names `kernel32.dll`. Observed: complete, no finding, no warning, old and new.
  Windows was not available: its rounding is from documentation. Fix: count a section whose raw pointer is not a multiple of 512.
- `mod.rs:95-107` (`sniff`): `lf_big.exe` has its PE header at 0x1100, after the first 4,096 bytes. It is then no PE file but "binary", a scope
  exclusion. With an `a.py` beside it the scan is complete, exit 0. Fix: read the four bytes at `e_lfanew` where it lies in the file.

### U3A-4, low, older, list A (small): the module says that all of a tar header is searched for PEM headers; it is not
`oci.rs:47-49`: "What a header holds beside names, and what fills a block up, is searched for PEM headers only." `has_pem` is called for the padding (`:903`)
and for PAX data (`:1016`), not for the block of the header. Input `v7pem.tar`: a v7 header (no `ustar`) with an Ed25519 PEM key in bytes 257 to 512.
`openssl pkey -in v7pem.tar` reads the key. Observed: complete, no finding, no warning, old and new. The same text in a PAX comment is counted (new).
Refuted in part: no tar program gives these bytes to anyone, so this is not medium. Fix: also call `has_pem` for the 512 bytes, or correct the sentence.

### U3A-5, low, the limits are new, list B: 280 links and 1,000 layers take half a minute
`names.rs:158` (`MAX_LOOKS`), `:341`. Image with N layers that each hold a small file `x`, and a last layer with 250 hard links to `x` whose own names have 60,000
bytes. N = 250: 7.0 s; N = 500: 13.3 s (2.0 MB); N = 1,000: over 25 s, stopped by `timeout 60` (3.3 MB, 631 KB with gzip). Linear in N, and N ends at
1,024 layers; with 500 links the budget for names stops and counts the rest (15.1 s). So it is bounded. The old version ended with "memory allocation failed"
under the same 4 GB, so the new one is better. Fix: find the rules of a link's name once, not for each layer.

### U3A-6, info, older, list B: `docker save` without its only layer is an ordinary tar
`nolayer.tar`: `manifest.json` names `b/layer.tar`, which is not there. `scan DIR`: kind tar, complete, no warning. With one other layer present the missing one is counted.
`scan --image` refuses the file with exit 2, which is right. Fix: the warning that an OCI layout without layers already gives.

## Verdict

| File | Verdict |
|---|---|
| elf_pe.rs | **changes requested** (U3A-1) |
| archive.rs | approved |
| oci.rs | approved; correct the sentence of U3A-4 |
| names.rs | approved (U3A-5 is low) |
| jar.rs | approved |
| limits.rs, mod.rs (not gated) | read; U3A-3 is partly in mod.rs |
| digest.rs | not reviewed |

## Phase 2

The original files were not available; the inputs were made again from the reports. O = original form, V = variation.

| Id | Result | Run (old -> new) |
|---|---|---|
| U3A-1 (old), ELF table by `p_offset` | fixed | O a) both offsets to zeros, V `p_filesz` 0: both programs run; silent -> library found and 2 parts counted. V section headers removed: found and counted |
| U3B-2, `.dynstr` copy and short PT_LOAD | fixed (counted, library not named) | O: runs, silent -> 2 parts counted. V copy inside the file, not at its end: the same |
| U3A-2 = U3B-3 c, early hard link | fixed | O: silent -> found. V three layers, target given twice, `./` in the link: found |
| U3B-3 a, names not UTF-8 | fixed | O: silent -> found |
| U3B-3 b, link through a symbolic link | fixed (counted) | O: silent -> counted. V without the older `d/s`: counted |
| U3A-3, symbolic links | fixed | O tar, V zip and hard link to a symbolic link: -> `link-or-special` |
| U3A-4, large JAR behind a script | fixed | O in tar, V in zip, V with a byte after it: 0 -> 1 finding |
| U3B-1, Unicode name | fixed | O `\x82.dat`, `a#u0041.dat`; V to `requirements.txt` and `pom.xml`: silent -> counted. V same extension: complete, as it should be |
| AX-1, two directories | fixed | O form by `size` and `offset`, V names exchanged, V `requirements.txt`: the second name is now counted. My files also had one part that the old version counted, so the full silence of the original was not reproduced |
| U3B-4, false note | fixed | O three cases, V file and link in different layers: note -> no note. Control with an ordinary whiteout keeps the note |
| U3B-5, APK signing block | fixed | O v2, V v3 block: complete -> counted |
| U3B-6, data after ELF | **partly** | O size past the end of the file: silent -> counted. V size exactly to the end of the file, and V `.comment` pointed at the data: still complete, no warning. The code says that "a section is what its name says is not checked". Low, list B |
| U3B-7, ordinary images incomplete | fixed | O JSON layer of 1.2 MB, V with white space around it; O symbolic link to a layer: incomplete -> complete |
| U3B-8, PEM in PAX and gzip comments | fixed; the rest is U3A-4 above | O both: silent -> counted |

## Checked and found sound

- ELF: 250,000 and 500,000 section headers 0.02 and 0.04 s; 200,000 symbols with a name of 1 or 8 MB 0.16 and 0.63 s, counted (old 1.8 s for 1 MB). A second,
  empty PT_DYNAMIC is refused by glibc. 1,160 files of `/usr/bin`: 142 findings in old and new, no new warnings.
- PE: 50,000 and 400,000 import descriptors on one table 0.03 s, counted. Directory of size 0, delay imports, imports in the header, low alignment: found or counted.
- Zip: member without a directory entry, unknown method, encryption, false sizes, data in a directory entry, names in other case or with `\`, duplicate names,
  text in comments and extra fields, two archives in one file, entries after the end, bytes before the start, a local header with sizes 0, xz and gzip members: found or counted.
- Tar: types 7, D, V, S, data on links and directories, no end marker, entries after it, other checksum and size forms, several gzip members, bytes after gzip, xz; hard
  links before and after the target, absolute, in a chain, to nothing, to a file that is replaced later: found or counted.
- Images: nested indexes (5 deep: counted), one manifest twice, OCI and docker in one file, blobs that no manifest names, zstd and xz layers (counted), several gzip members,
  missing layers, a layer that is a hard link, one name twice, a zip as a layer: found or counted.
- 18,000 altered ELF, PE, zip, tar, gzip, image, class and key-store files: no panic, no "fault in AegisQ" warning, 2.7 s for each 6,000.
- Names with escape codes, line breaks, back quotes, HTML, text direction marks, PEM text and 3,000 letters in text, Markdown, SARIF and JSON: no control characters, no forged
  line, no key text; HTML stands inside a code span.

## Not checked

Windows, containerd and Docker were not run. 32-bit, big-endian and MIPS ELF by reading only. Bound imports: not read by the code. Zip64 and PAX `size` by reading only.
OCI layout as a directory by reading only. Peak memory was only limited to 4 GB. Test modules and `digest.rs` were not read. The hour in U3A-1 is calculated.

## Doubts/dissent

- U3A-1 is high because one file of a few MB, or 33 KB compressed, holds the whole scan past a minute and larger ones much longer, with nothing said. Who counts only a hang
  without end as high will say medium; the file needs a change in both cases.
- Input b of U3A-1 was run on the new version only for the largest size.
