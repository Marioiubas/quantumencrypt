# U3 reviewer B, phase 1: archives, images and binaries

This is an AI review. Role: G-SEC, unit U3, reviewer B, phase 1 (independent). Commit `cfbac69`, compared with `98982a7`.
Binaries used: `new-all` (8112d57d...), `old-all` (9bea46d3...). All inputs were made in `work/U3B`.

| File | SHA-256 | Read | Verdict |
|---|---|---|---|
| `binary/oci.rs` | `913f284aec1253c367eece56ddc095127b7babbd4138f77e5d3ebd6a7b08d0e1` | all code; its tests not read | changes requested (U3B-3) |
| `binary/names.rs` | `0fa74a76a982d125c3d40f02300d38262580c641d33f756eaddd8f3d2aa94ad1` | whole | changes requested (U3B-3) |
| `binary/archive.rs` | `8ebb96acc37862ad03c84e783e60025c5068e5eced042bf84714fbdd04f7c5f2` | all code; its tests only in the diff | changes requested (U3B-1) |
| `binary/jar.rs` | `30ca29f010257f7186d652aacaab758102e155119db2048922089551d11cdbd4` | all code; its tests only in the diff | approved |
| `binary/elf_pe.rs` | `19d74285a7abed07c32ded6f6bf8adba6dc868621320a1afb9aaa070f566c7ff` | all code, whole diff; other tests not read | changes requested (U3B-2) |
| `binary/limits.rs`, `binary/mod.rs` (not gated) | `47ec1b35...`, `416666db...` | whole | read, no finding |

## Findings

The first three are silent: nothing found, no warning, `coverage.complete: true`, exit 0 with `--fail-on low`. They need a crafted
file. All three contradict D-2 ("everything ... not analysed is a coverage failure"). None is a regression.

### U3B-1, medium, `archive.rs:639` (`disagreement`), older: a zip member with another Unicode name is not counted
Input: a zip with one stored member, Python source with `rsa.generate_private_key(..., key_size=2048)`. The plain name in both headers
is `\x82.dat` (one byte that is not ASCII), and a valid Info-ZIP Unicode Path field (0x7075, right CRC) gives `s.py`.
A second input has the plain name `a#u0041.dat` and the same field.
- Python 3.13 `zipfile` lists `s.py`, and `unzip` extracts `s.py`, for both inputs.
- new and old: no finding, complete, exit 0.
- Control, plain name `a.dat`: counted ("its Unicode name is another name"), exit 1.

Cause: the comparison is skipped when the plain base name is not ASCII or has `#u` in it, whatever the other name is.
Fix: compare what decides the rules (for example `NameRules::of` of both names, or at least the extension) in every case, and count a
difference. An escaped name normally keeps its extension, so ordinary archives stay complete.

### U3B-2, medium, `elf_pe.rs:838` and `:849`, older; the check extended at this pin does not catch it: a running ELF hides its libraries
Input: a program built with `gcc` that imports `RSA_generate_key_ex` from `libcrypto.so.3`. Three edits:
1. a copy of `.dynstr` is appended in which `libcrypto.so.3` reads `libcrypta.so.3`;
2. `sh_offset` of `.dynstr` points at the copy;
3. `p_filesz` and `p_memsz` of the first PT_LOAD are cut to the offset of the real `.dynstr` (0x480).

Observed:
- The program still runs; `LD_DEBUG=libs` shows it loads `libcrypto.so.3`. The kernel maps whole pages.
- new and old: no finding, complete, exit 0.
- Unedited: `binary.imported-symbol` (RSA, low) and `binary.linked-library`, exit 1 with `--fail-on low`.
- With edits 1 and 2 alone: counted (2 parts), exit 1.

Cause: `in_file` takes only addresses inside `p_filesz`. DT_STRTAB then has no place, and `names.is_some_and(..)` reads "not known" as
"no difference". `loaded_symbols` returns `None` for the same reason, so `symbols_missing` is false too.
Fix: when the loaded table has DT_STRTAB or DT_SYMTAB and its address has no place, set `dynamic_differs`. Also look segments up in
page-rounded ranges, the last one that covers the address first (a later PT_LOAD is mapped over an earlier one; by reading).

### U3B-3, medium, `oci.rs:648` (`normalize`), `names.rs:119-171` (`entry`, `link`, `close`), new code: a hard link is resolved to the wrong file
The module says that the file is read under the link's name too where that leads to other rules. In three cases another file is read
and nothing is counted. `PY` is Python source with an RSA-2048 key generation, `BEN` is one harmless line, `x.py` is the hard link.

| Case | Input, in archive order | What extraction gives | new and old |
|---|---|---|---|
| a, plain tar or layer | `store/s\xff`=PY, `store/s\xfe`=BEN, `x.py` -> `store/s\xff` | GNU tar 1.35: `x.py` is PY | silent, exit 0 |
| b, layer | `d/s`=BEN, `store/s`=PY, symlink `d` -> `store`, `x.py` -> `d/s` | `tar --recursive-unlink`: `x.py` is PY | silent, exit 0 |
| c, two layers | layer 1: `s.dat`=PY; layer 2: `x.py` -> `s.dat`, then `s.dat`=BEN | both extracted in order with `tar`: `x.py` is PY | silent, exit 0 |

Controls: `s.dat`=PY and `x.py` -> `s.dat` in one tar is found by new and silent in old; so is the link in a second layer without a new `s.dat`.
For b and c no container runtime was run: that one resolves them the same way is by reading.

Causes:
- a: names become keys through `from_utf8_lossy`, so different names that are not UTF-8 are one key.
- b: an entry that is no directory does not remove what was under its path.
- c: `close` gives an early link the later file of its own layer and never asks the layers below.

Fix:
- a: use the bytes as the key, or count an entry whose name is not UTF-8 when a link or another entry has the same key.
- b: when a file or link replaces a path, drop the names under it.
- c: in a layer, also pass early links to `across`, or count them.

### U3B-4, low, `oci.rs:1706`, `:648`, `:1092`, older: a false note "not in the image's final file system"
The finding stays and the gate still fails, but the note is safer than the truth. Reproduced in new and old:
- layer 1 has `etc/k.pem`; in layer 2 `etc/.wh.k.pem` stands after the end-of-archive blocks, which most readers never reach;
- layer 1 has `k\xff` (a key), layer 2 has `.wh.k\xfe`: the two names are one key, as in U3B-3 a;
- layer 1 has directory `real`, symlink `link` -> `real` and file `link/k.pem` (stored in `real`), layer 2 has `.wh.link`.

Fix: give no note for layers with entries after the end marker, with names that are not UTF-8, or with a file under a symlink.

### U3B-5, low, `archive.rs:921`, older: an APK Signing Block is not read and not counted
Input: a zip with a v2 signature block (id 0x7109871a, 1,024 bytes of value) before its directory. New and old: one warning ("its
certificates and signatures were not analysed"), but complete and exit 0. This is on ordinary input: the block of a signed APK holds
certificates. A warning that says "not analysed" should go through `skip`, or COMPLETENESS_MATRIX.md should list it (a search of `docs/` for it gave nothing).

### U3B-6, low, `elf_pe.rs:946` (`overlay`), by the code older; run on new only: a section header hides data after an ELF file
125 bytes of Python source after `examples/artefacts/bin/plain` are counted. With `sh_size` of the last PROGBITS section set to
1,000,000 (past the end of the file) they are not: complete, exit 0. The module header itself calls the section table "only a claim".
PEM headers there are still found. Fix: count a section that ends past the end of the file, or that no segment holds and is not a known kind.

### U3B-7, low, `oci.rs` `is_document` and `docker_layers`, older: ordinary images are called incomplete (false alarm)
- A JSON layer over 1 MiB (an SBOM attestation can be) gives "skipped a layer: not a tar", exit 1; 0.9 MB is read. It is not scanned
  as a file either.
- A legacy `docker save` where `b/layer.tar` is a symlink to `../a/layer.tar` gives "b/layer.tar is not in the image", exit 1, though
  that layer was read. That old Docker versions write such links is from memory, not checked.

### U3B-8, info, older: PEM text in tar and gzip headers
A PEM private key in a PAX `comment` record, or in the comment of a gzip header, is neither found nor counted (exit 0). In a zip,
comments and extra fields are searched. No reader delivers this text as a file.

## Checked and held
- Image model, by running: opaque directories; two manifests of which one deletes the file (no note, right); two entries of one name in
  a layer (both read); a blob that no manifest names (read); zstd layers (counted); a directory replaced by a file (no note: the safe side).
- By reading: nested indexes and their limits, manifest and layer digests, docker manifests with several images, a layer listed twice,
  hard links in the notes. The media type is not asked; a layer is read by what it holds.
- Tar: sizes on links and directories, long names, a name with PEM text (counted), a v7 directory entry with data (read as a nested tar),
  names with backslashes and a hard link to one (read).
- Paths that end without content (caps on entries, bytes, ratio, depth, text and findings; short or corrupt data; encrypted members):
  each goes through `skip` or `not_analysed`, except the findings above.
- Arithmetic: no slice found that can panic. `dynamic_tags` can overflow at `at + word` only near 2^64; a `p_offset` of 2^64-4 gave no
  crash and was counted.
- Limits: sizes, entries and text are charged per top-level file, decompressed bytes per scan; a second reading for a link is charged again.
- Time: 60 manifests that share a layer with n keys and a layer with n whiteouts: n = 5,000 / 10,000 / 20,000 / 40,000 took
  0.9 / 2.2 / 4.2 / 7.5 s (370 KB to 1.18 MB), about linear. 2,000 / 8,000 / 32,000 hard links with different names: 0.1 / 0.2 / 0.8 s.
- Regressions: `/usr/lib/x86_64-linux-gnu` (2,651 files seen) gives the same number of findings, counts and kinds of warnings in old and new.

## Not checked
PE files beyond reading; MIPS and 32-bit ELF; `--ai --image`; peak memory; a real container runtime; the known 18 s of a small zip;
the class-file rules against real JARs; layout directories, by reading only.

## Ungated files that should be gated
`binary/limits.rs` and `binary/mod.rs`: they hold the caps and the counting that the gated files rely on. `binary/digest.rs` (17 lines) decides whether a layer is verified.
