# Review RA: archives, images, binaries (AegisQ, commit 7691e3b)

I am an AI reviewer. The author of the code and this reviewer may be of the
same family of model, so this is not a review by an independent person.

## 1. Files

All paths are under `crates/aegisq-discovery/src/`. SHA-256 at the pin:

| File | SHA-256 | Read |
|---|---|---|
| binary/elf_pe.rs | 3338f7b6720f778ce0890029b82ebd64237da2262e6c1a8f8b42d257dba0af86 | all code; tests in part |
| binary/archive.rs | c12fad3b26d2929a04252e27dc0868a4ee7fe1fe93fb28699dffbafa0224d1fd | lines 600-730 and the diff (comments only); the rest not read |
| binary/names.rs | fac6f4a8e3b469b2e68e843b9f9d95672b991f5da26e381d9d861504b7149d2e | in full |
| binary/oci.rs | f90dcde705cb3c5c0726ea5ad796f11df03086cbab2d974b1e873f0e39e61a6b | all code (about lines 60-2400; the header comment only by diff); tests mostly not |
| binary/limits.rs | ceaade839699272628806ca451732ca27fe09155ad7add9d5a99ac5c9634db85 | in full |
| binary/digest.rs | 1b633354cf5a1329c738129ea5569a1e558cd9466a7a7d4ccad712ee4f1e2310 | in full |

Read in part: `lib.rs` (the guard, the clock, `Before::restore`, member
scanning), `binary/mod.rs`, `binary/jar.rs`, and the ELF version, section and
import readers and the PE import reader of the `object` 0.41.0 crate.
`core/src/clock.rs` was read in full.

## 2. Findings

### RA-1 (low, list A): a PEM header in a GNU long name or long link record is dropped without a count

- Older than 328392d. The pin closed part of it (the header block itself).
- `binary/oci.rs:1006-1016` (the `L`/`K` branch) against line 1017 (PAX).
- AegisQ's rule: a PEM header in the headers of an archive that no reader
  gives as a file is counted (`PEM_IN_HEADERS`). It is applied to header blocks
  (948), PAX records (1017), padding (903) and gzip header fields. The data of
  `L` and `K` records are never tested, and are also cut at the first NUL.

Input made with GNU tar only. A symbolic link `l` has a target of 120 `x`, a
newline and a PEM private-key block; `a.txt` holds `hi`:

    tar --format=gnu -cf gnu_link2.tar l a.txt
    tar --format=pax -cf pax_link2.tar l a.txt
    aegisq scan <file> --fail-on low

| File | 328392d | pin | pin, checked build |
|---|---|---|---|
| gnu_link2.tar | complete, exit 0 | complete, exit 0 | complete, exit 0 |
| pax_link2.tar | counted, exit 1 | counted, exit 1 | counted, exit 1 |

The same content passes the gate in one format and fails it in the other.
Files: `in/func/gnu_link2.tar` (SHA-256 c64bc09381776ccb41d0d67e0002ea1210bed33c29acb12256da482fe25befbe),
`in/func/pax_link2.tar`. `in/func/L_nul.tar` (`gen/lk.py`, SHA-256
056db58f533914236e5e8673d06854705abd4dbe89d78416a0f3313d9bc5f72c)
has the key after the NUL of a long *name*; it also gives "complete", 0 findings.

Fix: move `self.pem |= has_pem(&data);` above `if matches!(kind, b'L' | b'K')`,
so that it runs before the cut, with a test for `L`, `K` and text after the NUL.

Why low: a key in a link target or behind a NUL is contrived. Why A: the scan
says "complete" where its own rule says it is not, the last fix for this rule
missed it, and it is one line in a gated file. If the owner prefers to write it
down as a known limit, no security control beyond this rule depends on it.

### RA-2 (info, list B): `--image` has no panic guard and no time limit of its own

- Older. `binary/oci.rs:198` (`scan_image_inner`) runs outside `guarded_file`;
  only the members of layers go through it. Outside it `tick()` does nothing.
- I found no input that panics or that takes long. The worst was 6.3 and 6.8 s
  (3 s of processor time) on a loaded machine: `in/p2/I.tar`, 61 MB, 64 images
  that share a layer of 24,000 findings and a layer of 24,000 whiteouts.
  An earlier run under more load took 17 s.
- THREAT_MODEL T31 says "each file, and each member of an archive, has 120
  seconds". One sentence should say that the walk of an image given with
  `--image` is bounded by the budgets, not by the clock, and that a panic there
  would end the scan.

### RA-3 (info, list B): one executable can use up the name budget of those after it

- New (the budget is new). `binary/limits.rs`, `binary/elf_pe.rs`.
- `in/func/p_bad.tar` (`gen/poison.py`) has a crafted ELF of 1 MB and then the
  example `openssl-keygen`. The library and symbol findings of the second are
  lost. Both files are named in a warning and the scan is incomplete, so nothing
  false is said. This is the documented design. With the order reversed all
  findings are given. No executable in `/usr/bin` or
  `/usr/lib/x86_64-linux-gnu` reaches the limit, and the reports of pin and old
  are byte-identical there.

## 3. What was tried and held

**Charged before it is read.** By reading: the ELF version tables are measured
by `VersionTables::fit` before `object` reads them, and it charges at least what
`object` reads; needed libraries, dynamic symbols and PE imports and delay
imports are charged per entry. A symbol's own name is charged just after it is
read, one at a time. PE exports are not read at all. By running
(`gen/perf.py`, `gen/dyn.py`): 200,000 needed entries or 200,000 symbols that
lead to a 1 MB name, overlapping and empty version chains, 199,000 needed
entries seen only through program headers, and tar.gz files of 1,200 and 3,000
such ELF files. The slowest took 1.0 s. All were counted.

**Exhausted budgets.** Names, entries, bytes, ratio, hard links and extended
headers each gave a counted gap and an incomplete scan in every case run.

**Links, duplicates and blobs with several names** (`gen/func.py`):
one blob under a right, a wrong and a SHA-512 name, in both orders; duplicate
names with other content; a link to a name that is later replaced; empty layers;
an attestation as a layer, small and over 2 MiB; a zip behind a layer; hard
links that come early, point nowhere, to themselves, through a symbolic link or
to another layer; whiteouts of one of two names; symbolic links between layers.
Every result had the right label and path, `unverified:` only where the digest
was wrong, and no finding was lost. The blob cache is keyed by the place in the
tar, so it cannot give the result of other content; digests are kept per
algorithm; link rules are kept per name, long names by SHA-256.

**Time** (`gen/perf2.py`): 1,000 names of one blob (plain, gzip with 60,000
empty members, JSON, with a zip inside), 45,000 to 48,000 hard links, 700
symbolic links with 60 KB targets, 64 images. All at most 6 s, except I.tar (RA-2)
and its directory scan (12 s, 24,000 findings). A zip of 40,000 empty entries
took between 2.3 and 13 s of wall time but under 2 s of processor time, and
was no different from old: this was the load of the machine.

**Overflow and panic.** 9,000 mutants of ELF, PE and tar files (`gen/mut.py`)
in one scan with the checked build: no panic, no fault, 2.5 s. 1,640 further
single runs on the mutated tars that gave a report, with and without `--image`
(`gen/oracle.py`): no crash. Apart from RA-1,
three of these said "complete" with a source line not reported. In two a
hard link had become an unknown type, which `tar` reads as an empty file, so
there was nothing to find. In the third the checksum and magic of the first
header were both destroyed, so the file is no longer a tar by any mark; GNU tar
skips to the next header and exits with an error. I do not count it.

**Clock.** By reading only: after an unwind, depth, prefixes and per-file
counters are restored, warnings and gaps stay, the file is counted, and the
budget is set anew at the next top-level file. At most one unsynchronised
chunk of charge is lost. No wrong cache was found.

**Comments in archive.rs and elf_pe.rs** that changed are true.

**Not checked:** a real run into the 120 s limit; the unchanged code of
archive.rs outside lines 600-730; most tests of oci.rs; behaviour of a real
container runtime (compared from knowledge of it, only GNU tar and Python's
tarfile were run); memory use.

## 4. Verdict

| File | Verdict |
|---|---|
| elf_pe.rs | approve |
| archive.rs | approve, for the comment change only; the rest was not reviewed |
| names.rs | approve |
| oci.rs | changes requested (RA-1, one line and a test) |
