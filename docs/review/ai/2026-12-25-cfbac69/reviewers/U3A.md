# U3 archives, images and binaries: reviewer A

Role: G-SEC unit U3 reviewer A. Commit under review: `cfbac69` (compared with `98982a7`). **This is an AI review.**

Binaries: `bin/new-all`, and the corrected `bin/old-all` (sha256 `9bea46d3...`). The first `old-all` was a copy of
`new-default`; every old/new comparison below was run with the corrected one.

## Files

(paths under `crates/aegisq-discovery/src/binary/`)

| File | SHA-256 | Read | Verdict |
|---|---|---|---|
| names.rs | `0fa74a76a982d125c3d40f02300d38262580c641d33f756eaddd8f3d2aa94ad1` | whole | **changes requested** (U3A-2) |
| archive.rs | `8ebb96acc37862ad03c84e783e60025c5068e5eced042bf84714fbdd04f7c5f2` | all code, part of the tests | approved (only lows) |
| oci.rs | `913f284aec1253c367eece56ddc095127b7babbd4138f77e5d3ebd6a7b08d0e1` | all code; tests not read | approved (only lows; U3A-2 shows in it, its cause is in names.rs) |
| jar.rs | `30ca29f010257f7186d652aacaab758102e155119db2048922089551d11cdbd4` | diff and all code; most tests not read | approved |
| elf_pe.rs | `19d74285a7abed07c32ded6f6bf8adba6dc868621320a1afb9aaa070f566c7ff` | whole diff, ELF table code, end of `scan_with`; not the symbol lists or the PE code | **changes requested** (U3A-1) |
| limits.rs (ungated) | `47ec1b35bad1793049a964af9696909feb38312aa36d5283cbc1a2d61c525b9d` | all code and diff | no finding |
| mod.rs (ungated) | `416666db3f7c08972d1abf24c1561eaf376e74be350a728061c99979cca0a5b4` | all code; diff only through it | no finding |

## Findings (phase 1)

### U3A-1, medium, elf_pe.rs:804-808 (`elf_tables`), older than 98982a7: an ELF program that runs hides its libraries in silence

The place of the dynamic table is taken from `p_offset` and `p_filesz` of `PT_DYNAMIC`. The kernel and glibc use `p_vaddr`,
and for a main program do not look at `p_filesz`. So the check "the section headers do not give the table that the loader uses"
compares two decoys.

Input: a small C program linked with libcrypto.so.3 that calls `EVP_sha1`, made with gcc, then patched in one of two ways:
- a) `p_offset` of PT_DYNAMIC and `sh_offset` of `.dynamic` set to a run of zero bytes, both sizes 16, `sh_size` of `.dynsym` 24;
- b) `p_filesz` 0, `.dynamic` header to zero bytes with size 16, `sh_size` of `.dynsym` 24.

Both still run and call libcrypto (glibc 2.39). `scan --fail-on low`: old and new give 0 findings, `complete: true`, exit 0.
Before the patch: 2 findings, exit 1. Control, only the `.dynsym` size patched: counted, exit 1.
Fix: map `p_vaddr` through the PT_LOAD segments, read entries up to DT_NULL and not to `p_filesz`, and count a PT_DYNAMIC that is
empty, or whose offset is not where its address maps to.

### U3A-2, medium, names.rs:177-193 (`Links::close`) with oci.rs `scan_links`, new code (old missed all hard links): a link before a file of the same name in its layer

Where a link comes before its target in one layer, `close` takes the file that comes later in the same layer. The lower layers are
asked only for links whose own layer has no such file. But an extractor makes the link when it meets it: to the file of the lower
layer. That name of that file is neither read nor counted.

Input: OCI image; layer 1 `store/ab.dat` (Python with MD5 and RSA-1024); layer 2, in this order: hard link `src/a.py` to `store/ab.dat`,
then a file `store/ab.dat` with `nothing here`. Observed: old and new 0 findings, `complete: true`, exit 0.
GNU tar, extracting both layers into one directory, leaves `src/a.py` with the Python source (run). For containerd and Docker the same is
expected from how they apply a layer in order; not run.
Without the last entry the new binary reports 2 findings, so the documented rule ("also when its file is in another layer",
SECURITY_ASSUMPTIONS) does not hold here.
Fix: keep links that were open when met in the list for `across`, also when `close` finds a file for them.

### U3A-3, low, oci.rs `walk_tar` and archive.rs `walk_zip`, older than 98982a7: symbolic links in archives are not counted

Input: tar with `store/ab.dat` (Python source) and symbolic link `src/a.py -> ../store/ab.dat`; also `nix/store/abc-sshd.conf-final` with
weak ciphers and `etc/ssh/sshd_config` as a link to it, as NixOS lays files out; also as an image, and in a zip.
Observed, old and new: 0 findings, `complete: true`, `scope_exclusions: []`, exit 0. The same tree on disk lists `link-or-special: 1`.
That links are not followed is documented (SECURITY_ASSUMPTIONS, the report's scope text), so this is only low, but the
report gives no sign that there was one. A hard link to such a symbolic link is silent as well.
Fix: count them as `link-or-special`; better, treat a link inside the archive as names.rs treats a hard link.

### U3A-4, low, oci.rs:1038 and archive.rs:668 (`read_member`), older than 98982a7: a large JAR behind a start script is not read inside an archive or image

(Found during phase 2, as a variant of V3-8.) The new look at the end of a large file is only for files on disk. For a member only the
first bytes decide. Input: `boot.jar` = `#!/bin/bash`, `exit`, then a 3 MB JAR with a weak `a.py`. On disk: 2 findings (old: 0). As a member of a tar or a zip:
old and new 0 findings, counted as over the 2 MiB cap, exit 1. Not silent, but an executable JAR in an image is ordinary.
Fix: in both `read_member`, also ask `may_end_as_zip` of the last bytes.

## Checked and held

- names.rs against the rules: 399 files (examples, fuzz corpus, docs) in a tar under their own names, and as `ab.dat` with a hard link of the
  right name: no finding of the first scan was missing in the second.
- New and right where old was silent: hard links (also early, across layers, to a member given twice), links to nothing (counted), a chain of
  links longer than four in reverse order (counted), backslash in zip names, NUL in zip names (counted), JMOD without a false gap, an ELF
  `.dynamic` header cut short (counted).
- Old and new alike and right: duplicates, `..` and absolute names, upper case, prefixed zip, streamed zip, zip64, encrypted members, a zip behind an
  `MZ` file, several gzip members, data behind gzip, two tars in one file, zstd and plain gzip (counted), nesting past 3 (counted).
- Bounds: 25k/50k/99k empty tar members 0.20/0.30/0.94 s; 25k/50k/90k early links 0.31/0.49/0.92 s; links to different rules stop at the cap on
  findings (2.9 s for 90k); 4000 links to one 1 MB file 5.3 s, then counted; JARs of 10/20/40/160 full class files 0.16/0.49/0.79/1.98 s; images of
  100/200/400 layers grow about linearly; 0.25 to 1 MB of PEM headers, end records or zip64 locators below 0.1 s. Shared machine, so rough.
- 18,000 mutated zip, tar, gzip, OCI and ELF files (tar checksums repaired in most): no panic, no scan ended.

## Not checked

PE parsing, big-endian and MIPS ELF, legacy `docker save` inputs, the symbol lists of elf_pe.rs, the content of nested certificates. No image was
loaded in Docker and no JAR in Java: statements about them are from documented behaviour. Peak memory was not measured, only limited to 6 GB.

## Ungated files that should be gated

`binary/limits.rs`: it holds all caps, and now the text budget that decides what of an archive is read. `binary/mod.rs` chooses the reader and
the `full` state; it is worth a gate for the same reason.

## Old findings (phase 2; `U3-archives-images.md` and its lines in `RESPONSE.md`)

The original input files were not available, so they were made again from their descriptions. "Old" is the corrected `old-all`.

| Id | Result | Evidence (old -> new) |
|---|---|---|
| V3-1 backslash | fixed | `app\` with package.json, Cargo.toml, go.mod, pom.xml, authorized_keys: 0 findings -> the same number as with `/`; also mixed separators, and a zip in a tar |
| V3-2 NUL in names | fixed | GNU `L`: silent -> 2 findings, also in a layer; PAX `x`: silent -> 2 findings and counted; global PAX: counted, name wrong -> 2 findings and counted; zip: silent -> 2 findings and counted |
| V3-3 hard links | **partly** | original, early link, other layer, link to nothing: silent -> read or counted. A link before a file of its target's name in the same layer is still silent: U3A-2 |
| V3-4 time | **partly**, as RESPONSE says | zips of 40 members, about 1.1 MB. js 79 s -> 2.2 s, py > 115 s -> 5.1 s, c 108 s -> 4.6 s, conf 63 s -> 2.1 s (all at the cap on findings). Text without findings still takes 15 to 16 s (274 KB: 9 to 11 s), then the text budget stops it and the rest is counted |
| V3-5 ELF `.dynamic` | **partly** | section size cut: silent -> counted. The table of the loader is still taken from the wrong fields of the program header: U3A-1 |
| V3-6 ratio floor | fixed | 8 KB of zeros and 16 KB of blank lines: incomplete -> complete; 64 KiB + 1 byte: still over the ratio, as intended |
| V3-7 jmod, script, checksums | fixed (a script's archive is counted, not read) | `JM` prefix: incomplete -> complete; makeself with gzip and with xz: no warning -> counted; v7 checksum with NUL or in base 256: not read -> 2 findings |
| V3-8 large zip behind a prefix | fixed on disk; members open | 3 MB JAR behind a script, with and without bytes after it: 0 -> 2 findings. In a tar or zip: U3A-4 |

Answers in RESPONSE.md:
- V3-4 rest (about 18 s): accepted. True (15 to 16 s here), bounded by size, and counted.
- V3-7, counted and not read: accepted. The scan is incomplete, so no gate passes.
- Open remarks: a key in an extra field twice, and members behind an OpenPGP key: described truthfully; both run, unchanged (2 findings for one key; 1 finding, incomplete).
- V3-3 "targets in other layers" and V3-5 say more than holds: see U3A-2 and U3A-1. The two cases are not listed as open.

Of phase 1, none of U3A-1 to U3A-3 is listed as known. U3A-1 is a rest of V3-5 and U3A-2 a rest of V3-3. For U3A-3, that symbolic links are not
followed is documented; that they are not counted is not.
