# V3: archives, images and binaries (commit 98982a7)

This is an AI review. Author and reviewers are AI models and may share blind spots. Findings V3-1 to V3-7 were drafted before the old reports were opened (phase 1); V3-8, the final wording and severities, and the comparison with the old findings came after.

## Files and verdicts

| File (`crates/aegisq-discovery/src/binary/`) | SHA-256 | Verdict |
|---|---|---|
| `archive.rs` | `abf89a37cfa281e1a5b3290c664e44bbf3589ecdd6b524f0f1ff14325ba8cfed` | **changes requested** (V3-1, V3-2, V3-4) |
| `jar.rs` | `c40053eec227a3479a0b88c7fe895a47c3450035f98e141462b6fc8a6ffc3722` | **approved** (only low and info in it) |
| `oci.rs` | `dce20cb2b5c27c1d734def59196bb131c6fc7bcb6fa7be6b961c422d9b832304` | **changes requested** (V3-2, V3-3) |
| `elf_pe.rs` | `300de045fefeb78d99c163f325301fe9dd507b756b66e07fb1aba72bf0d6c628` | **changes requested** (V3-5: severity low, but a rule stated in the file is false) |
| `mod.rs` (read, not gated) | `8a90de108089684d6b0f7dff3fb7eb688a257c7d1a6965ded607e8665b12f4f0` | none given |
| `limits.rs` (read, not gated) | `b094f9fe6577c37ae23d4db89388fef3eac01441b39f98a842c8e548f38822ae` | none given; V3-4 is partly here |

**Read:** all code outside the test modules of the six files, and the callers in `lib.rs` (`scan_bytes_xref`, `add_member_failures`, `unread_archive_format`). Of the test modules: those of `limits.rs`, most of `jar.rs` and `mod.rs`, and in `archive.rs`, `oci.rs` and `elf_pe.rs` only the tests that belong to the changes discussed here. The names, not the bodies, of the tests in `hidden_content.rs`.

## Findings

"Silent" means: coverage complete, no warning, and `scan --fail-on low` exits 0. All inputs are in `w6/V3/`; the scripts `mk*.py`, `elf.py` and `bomb.py` there make them. `aegisq-pin` gives the same silent result for V3-1 (these files), V3-2, V3-3 and V3-5, so none of those is a regression.

| ID | Severity | Place | Finding | Since |
|---|---|---|---|---|
| V3-1 | medium | `archive.rs:140` (label), used at `lib.rs:786-789` | A zip whose names have backslashes loses all rules that go by the file name | older; partly repaired for SSH configuration |
| V3-2 | medium | `oci.rs:862` (long name), `oci.rs:615` (PAX), `archive.rs:140` (zip) | A NUL in a member's name hides its extension, while other readers cut the name there | older; the new "names that the readers give" rule misses it |
| V3-3 | medium | `oci.rs:936`, `walk_members`, `scan_layers` | A tar hard link that gives a file its real name is neither scanned under that name nor counted | older |
| V3-4 | medium | `limits.rs`, `archive.rs:695` (`walk_zip`: goes on after the cap on findings) | A zip below 1 MB keeps the scan busy for more than 60 s; the new ratio rule does not help | older; two cases are slower now |
| V3-5 | low | `elf_pe.rs:~780` (`elf_tables`), `scan_with` | A `.dynamic` section header with size 0 hides the linked libraries | older |
| V3-6 | low | `archive.rs` `read_member`, `limits.rs` `check_ratio` | A 2 KB member of zeros makes an ordinary JAR incomplete: no floor for zip members, unlike gzip (64 KiB) | older |
| V3-7 | low | `jar.rs` `scan_prefix`; `mod.rs` `sniff` | JDK `.jmod` files are incomplete; some archives are only "a binary" | older |
| V3-8 | low | `lib.rs:1479-1485` (`reads_large_artefact`) | A zip behind a prefix is not read at all above 2 MiB, only counted | older |

### V3-1. Backslashes in zip names
Input: `t/bs_<name>.zip`, one member `app\<name>`. Older .NET Framework versions and the PowerShell 5.1 `Compress-Archive` are known to write such names (from general knowledge, not tested here). Control: the same with `app/<name>`.

| Member | `app/...` | `app\...` |
|---|---|---|
| `package.json` (`node-rsa`, `elliptic`) | 2 findings | **0, silent** |
| `pom.xml` (Bouncy Castle) | 1 | **0, silent** |
| `Cargo.toml`, `go.mod` | 1 each | **0, silent** |
| `authorized_keys` (`ssh-dss`) | 1, and incomplete | **0, silent** |
| `sshd_config`, `main.tf` | found | found |

Command: `aegisq-6 scan t/bs_package.json.zip --fail-on low`, exit 0.
Cause: `file_name` is what follows the last `/` or `!`, so it is `app\package.json`. `keeps_file_name` and `walk_zip` do treat `\` as a separator, so the module is not consistent with itself.
Fix: use `/` for `\` in the label of a zip member (or split on it in `lib.rs` when the depth is above 0). Test each rule that goes by a name.

### V3-2. A NUL byte in a member name
Python source with MD5 and RSA-1024 under the name `ab.py\0.txt`:

| Input | GNU tar 1.35 / unzip | Python | Go | AegisQ |
|---|---|---|---|---|
| `t/longnul.tar` (GNU `L` header) | `src/ab.py` | `src/ab.py` | `src/ab.py` | reads `src/ab.py?.txt`: **0 findings, silent** |
| `t/img.tar` (the same tar as an image layer, `--image`) | | | as above | **0, silent** |
| `t/nul.zip` | `ab.py` | `ab.py` | `ab.py\0.txt` | **0, silent** |
| `t/paxnul.tar` (PAX `path`) | `src/ab.py` | `src/ab.py\0.txt` | refuses the archive | **0, silent** |

The control `t/p.tar` gives 2 findings and exit 1. In the first case all three tar readers agree, and AegisQ alone sees another name, against the rule in the module header and at `Names::resolve`. The input must be crafted.
Cause: only trailing NULs are taken off a long name; PAX and zip names keep theirs, and the label replaces them with `?`.
Fix: cut a GNU long name at the first NUL; for PAX and zip names cut there and count the member, since readers differ. Add these cases to the 14 mixes of the test.

### V3-3. Hard links in a tar
Input `t/hard.tar`: `src/store.dat` holds Python source, and `src/ab.py` is a hard link to it. Result: 0 findings, silent; the same as an image layer (`p2/hardimg.tar`). After `tar xf`, `aegisq-6 scan x` gives 2 findings in `src/ab.py`.
This needs no attacker: stores that keep files under their hash and link them into place (pnpm, OSTree) give such tars when the store comes first. That is reasoned from their layout; no real one was scanned.
Cause: links are recorded for the "final file system" note only. `docs/SECURITY_ASSUMPTIONS.md` says that such a file "is reported at its own path once"; here it is not reported.
Fix: when a hard link's file name leads to other rules than its target's, scan the target's bytes under the link's name too (charged to the budget), or count the link as not analysed.

### V3-4. Time
`bomb.py` makes zips of 40 members of 2 MiB, each just below 100:1. Limit 60 s, on a shared machine (load 3 to 4), so the times are rough:

| Input | Size | new | previous |
|---|---|---|---|
| `b/js.zip` | 1.02 MB | > 60 s (`--no-syntax`: 42 s) | > 60 s |
| `b/js10.zip` (10 members) | 255 KB | 15.8 s | 13.7 s |
| `b/py.zip` | 0.95 MB | > 60 s (`--no-syntax`: > 60 s) | > 60 s |
| `b/c.zip` | 0.88 MB | > 60 s (`--no-syntax`: > 60 s) | 36 s |
| `b/conf.zip` | 0.97 MB | 49 s, 42 s | 22 s, 22 s |
| `b/java.zip` | 0.98 MB | 53 s (`--no-syntax`: 27 s) | > 60 s |

Memory stayed below 330 MB. The time grows with the inflated size (80 MB from under 1 MB), and most of it is not syntax analysis. Where a run finished, it had reached 50,000 findings; from the code, the members after that point are still scanned in full although nothing from them can be kept. The threat model does say that "a scan of many large archives is slow by design", but this is one small file. The slower `conf` and `c` cases come from rules outside this unit; the owner should look at them.
Fix: once an artefact is at its cap on findings, stop and count the rest; add a time budget per artefact, or charge text for the rules above its inflated size.

### V3-5. ELF
`c/app_dyn0`: a program linked to a (stub) `libsodium.so.23`, with `sh_size` of `.dynamic` set to 0. It still runs, and `readelf -d` shows the library. AegisQ: 0 findings, silent; the control `c/app` has 2. Only the offset of the table is compared (`loaded_dynamic != section_dynamic`), not its size. With versioned libraries (OpenSSL) the library is still found through its symbols (`t/elf_dynshort`).
The module header says that "a dynamic table ... that only the program headers lead to" is counted. Here it is not.
Fix: compare the size as well, and `sh_link` with `DT_STRTAB`.

### V3-6 and V3-7
- `t/small.jar` (one source file and 2,048 zero bytes), `t/zeros.jar` (8 KB) and `t/spaces.jar` (16 KB of blank lines): "inflates past 100:1", incomplete, so `--fail-on` fails. Fix: the same 64 KiB floor as for a gzip stream.
- 63 of the 69 `.jmod` files found are incomplete for "4 bytes before the first entry" (`JM\x01\x00`). Fix: know this magic.
- `t/self.run` (shell script with a `tar.gz` behind it, as makeself writes) and v7 tars whose checksum field starts with NUL (GNU tar reads it) or is in base 256 (Python reads it) are "binary, in no format AegisQ reads": shown as out of scope, no warning, coverage complete when the directory holds another file (`d/`). An archive behind an ELF file is counted, one behind a script is not.

### V3-8. Large archives behind a prefix
`p2/bigboot.jar`: a start script and a 3 MB JAR, as an executable Spring Boot JAR has. Result: 0 findings, "1 file over the size limit", incomplete (not silent). The same JAR without the script gives 2 findings. The six `.jmod` files that V3-7 does not count are left out the same way. The size decision looks at the first 4 KiB only, so the fix for U3b-3 reaches files up to 2 MiB. Fix: look for the end record in the last 66 KB of a large file too.

## The new 100:1 rule on ordinary files
712 archives on this machine (364 JAR, 251 crate, 69 jmod, 11 wheel, 13 zip, 4 gz) were scanned with both versions. **None passed the ratio, per member or per artefact**, and none lost a finding. Three changed from complete to incomplete: `test-prefix.zip` of the Go sources (data before and after, correct) and the project's own `bank-payments.jar` (two copies), whose invented key store has 38 bytes behind it (the author says so). A layout made of real directories of this machine (18 MB, two gzip layers) gave 811 findings against 804, with no cap reached. A real image from a registry was not available. So the artefact rule looks safe for ordinary files; the per-member rule without a floor (V3-6) is the one that small files can meet.

## Old findings

| Old finding | Result | Checked with |
|---|---|---|
| U3b-1 magic in front of a JAR | fixed | class and JKS magic, nested, with a trailing byte: read, and the rest counted |
| U3b-2 entries hidden in others | fixed, by reading | every byte is attributed or counted; the original inputs were not run again |
| U3b-3 prefix and trailing byte, decoy end record | fixed | `p2/pre_post.pyz`, `p2/decoy.jar` |
| U3b-4 global PAX path | fixed; the claim that names agree is incomplete (V3-2) | `p2/gpax.tar`: read and counted |
| U3b-5 time | **partly** | nested ratios and empty gzip members stop at once; the whiteout image reached the ratio cap first (0.7 s), so the quadratic case was checked by reading only; text just below 100:1 is still slow (V3-4) |
| U3b-6 size of the findings | fixed for the variant tried | 24,000 findings with long names in nested zips: 165 MB, 1.6 s; the original input was not run |
| U3b-7 PEM outside members, zero block, hard-link note, second PAX header | fixed; the last two by reading only | `p2/comment.zip`, `p2/extra.zip`, `p2/zero.tar` |
| U3b-8 `.dynsym`, renamed libraries | fixed by reading; the same trick on `.dynamic` is open (V3-5) | code and its test |

**What did the fixes break?** Nothing of medium or higher was found in this unit. A key found in an extra field is reported twice, from the local and the central header (`p2/extra.zip`), info. A secret OpenPGP key in front of a zip now gives one finding for the key, and the members, read before, are only counted (`lib.rs` returns before `dispatch`), low.

## What held
Real JKS, JCEKS and PKCS#12 stores from `keytool`, with private, secret and trusted entries, and the system `cacerts` are complete, with no false trailing data. 99,000 empty entries take 0.8 s. Two zips one behind the other are both read. An `sh_link` that points elsewhere, and a `PT_DYNAMIC` offset near 2^64, are counted without a panic. No key body appeared in the output that was looked at.

## Not checked
PE files (code read only), 32-bit and big-endian ELF, zip64 inputs, a container runtime (Go's `archive/tar` stood in for it), real registry images, Windows and macOS, memory at the 64 MiB limits, fuzzing. No unit test was run.

## Lead's check
V3-1 and V3-3 are confirmed with the lead's own files: a zip with `app\package.json` gives 0 findings and the same zip with `/` gives 2; a tar in which `ab.py` is a hard link to `store.dat` gives 0 findings and the extracted folder gives 1. Both misses are silent. Zips with backslashes in names are made by some older Windows tools, so V3-1 needs no attacker. V3-2, V3-4 and V3-5 were not run again.
