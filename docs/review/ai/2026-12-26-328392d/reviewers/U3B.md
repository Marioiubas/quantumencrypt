# U3B: archives, images and executables (`crates/aegisq-discovery/src/binary`)

> AI review, one reviewer of several. No human reviewed anything recorded here. Reviewer and author are AI models, possibly of the same family, and can share blind spots. A clean result is not proof of security. Where reviewers differ, the summary of the lead decides.

Candidate `new` (328392d) compared with `old` (cfbac69). This is an automated review; no human checked it.
Inputs and scripts: `work/U3B` (`lib.py` runs both programs; the script for each finding is named). Times are `user` seconds on a busy machine.

## Read

| File | SHA-256 | Read |
|---|---|---|
| archive.rs | `a938f3fb68729929fd4b45e607682e4ff8e12ade86ef48a19d5a484ab865ac9b` | all code, whole diff, part of the tests |
| oci.rs | `e1b01c585e689c747e0b5bb7bfd02d23241ac02ad05f4eb6a74510ccb9fa8b63` | all code, whole diff; tests only in the diff |
| names.rs | `aad6fa9e09bcbbeedd377e140a4c472a6dfbddbc34d2fd8fe1054591956977d5` | whole |
| elf_pe.rs | `f879b14801837af301297915941f0fa35d6b468adb7c2d93624dfb3a3a064e5c` | whole diff, all ELF table code, library and symbol lists; the PE code only in part |
| jar.rs | `3f750004ae8c6d393af3126443f7627e90c785838081c4ad9e285d138b0b9194` | all code, whole diff; tests only in the diff |
| limits.rs (ungated, unchanged) | `47ec1b35bad1793049a964af9696909feb38312aa36d5283cbc1a2d61c525b9d` | all code |
| mod.rs (ungated, unchanged) | `416666db3f7c08972d1abf24c1561eaf376e74be350a728061c99979cca0a5b4` | all code, part of the tests |

Also read: `guarded_file` and the counting in `lib.rs`.

## Phase 1 findings

### U3B-1, medium, NEW, list A: symbolic links in an image tarball take unbounded text work
`oci.rs`, `TarIndex::follow` (about line 1378) and its call for every symbolic link in `scan_rest` (`index.symbolic.keys().filter(..follow..)`).
- **What:** each link is followed up to 8 steps, and each step splits and joins the whole target again. A PAX `linkpath` may be 64 KB. Nothing is charged to a budget and no result is kept.
- **Input** (`t3.py`, `t3b.py`, `t14.py`): a docker-save tar with one small layer, links `z0`..`z6` whose targets are `a/../` repeated to 60,000 bytes and then the next `z`, and n links `s<i>` to `z0`.
- **Command:** `aegisq scan DIR --format json`, or `scan --image i.tar.gz`.

| n | tar | gzip | old | new |
|---|---|---|---|---|
| 1,000 | 0.96 MB | 8 KB | 0.05 s | 0.98 s |
| 2,000 | 1.5 MB | 15 KB | 0.05 s | 1.87 s |
| 4,000 | 2.5 MB | 27 KB | 0.04 s | 3.7 s |
| 8,000 | 4.5 MB | 52 KB | 0.05 s | 7.2 s |
| 20,000 (`--image`, gzip) | 10.7 MB | 127 KB | 0.06 s | 18.0 s |

  A zip of 157 KB with three such images of n = 8,000 takes 21.7 s (old 0.07 s). The scan then says complete, without a warning. At the limit of 100,000 entries this extrapolates to more than a minute per image (not run).
- **Refutation tried:** half the target length gives about half the time, one step instead of seven about a seventh, so the cause is this function. The entry limit bounds n, but not the product.
- **Fix:** do not follow a target longer than a path can be (4,096 bytes), and remember the result for each link, or charge the bytes to a budget and count what is left.

### U3B-2, low, partly new, list A (small change): names of hard links are parsed again at every look
`names.rs`, `resolve` calls `read_as(.., path, ..)` at each look, which computes `NameRules::of(path)` again although the key it iterates over already holds the rules. `MAX_LOOKS` (500,000) counts looks, not bytes.
- **Input** (`t4.py`, `t4b.py`, `t15.py`): layer 1 has 220 hard links `<60,000 bytes of directories>/requirements-<i>.txt` to `t`; 1,000 more layers each have `t`.
- **Observed:** plain tar of 24 MB: new 29.6 s (complete), old 5.4 s. As a gzip of 503 KB with `--image`: new 25.8 s, then counted as incomplete. 100/200/400 names with paths of 20,000 bytes and 200 layers: new 0.7/1.5/3.6 s, old 0.7/1.4/2.8 s, so linear in names, layers and length.
- **Why low:** older in kind, needs a large hand-made file, and is bounded.
- **Fix:** pass the known rules in; or charge looks by the length of the name.

### U3B-3, low, NEW (one of two places), list A: integer overflow in the ELF tables, a panic in builds with overflow checks
`elf_pe.rs:1194` (`version_steps`: `at + 2`, `at + 12`) and `:1222`, `:1228` (`dynamic_tags`: `at + word`, `at += 2 * word`).
- **Input** (`t8.py`): a gcc program where `sh_offset` of `.gnu.version_r` is 2^64-2, -6 or -12 and its size 100; or where `p_offset` of the last PT_LOAD puts the dynamic table at 2^64-4 or -8.
- **Observed:** a debug build says "the analysis failed (a fault in AegisQ)" for that file and goes on with the others. The release build wraps, finds nothing there and counts the file: right.
- **Why it matters:** `fuzz_targets/elf_pe.rs` leads here, and fuzz builds have overflow checks by default, so a long campaign would stop on this. (That the fuzz build fails was not run.) `version_steps` is new; `dynamic_tags` had `at + word` before.
- **Fix:** `checked_add` or `saturating_add`, as elsewhere in the file.

### U3B-4, low, NEW, list B: certificates in the rotation record of an APK are dropped without a word
`archive.rs:666-685` (`signer_certificates`). Only the certificates after the digests are taken; what follows in the signed data (v3 attributes, among them the proof of rotation with the earlier certificates) is ignored. The comment on `apk_signature` says "anything else is counted".
- **Input** (`t5.py`): v3 block with certificate A and attribute 0x3ba06f8c that holds B and A. **Observed:** new: only A, no warning, complete, exit 0. Old: no finding, but the warning "its certificates and signatures were not analysed" (also complete).
- **Refutation tried:** PEM text in the attributes is still found, and an app with a rotated key usually has the old certificate in its v2 block as well, which is read. So the ordinary loss is small. The block here was hand-made after the format's description, not by `apksigner`.
- **Fix:** count attributes that are not known to be harmless, or say so in the comment.

### U3B-5, low, older, list B: a `!` in a member's name hides the names of hard links to it
`names.rs` `NameRules::of` splits the name at `!`; the label of the member has `?` in its place, so the rules see another name than the one compared.
- **Input** (`t6.py`): tar with `store/a!authorized_keys` (an SSH public key) and the hard link `home/authorized_keys` to it. **Observed:** old and new: nothing, complete, exit 0. The same with `store/a!requirements.txt`.
- **Control:** with `store/a_authorized_keyz` the link is read and the key found.
- **Fix:** compare the names as the label gives them, without `!` as a separator.

### U3B-9, low, the miss is older, the claim is new, list B: a PGP private key in an executable is quiet when it has a header line
`elf_pe.rs:699` (`has_pem_data`, asked at `:771`). A block of another kind is counted only if the first line after its header is 40 characters of base64. An armour header such as `Version: GnuPG v1`, which older GnuPG writes, is not, and neither are short lines. The module says that a block of another kind is counted.
- **Input** (`t7.py`): a gcc program with a `BEGIN PGP PRIVATE KEY BLOCK` text in `.rodata`. **Observed:** without the `Version:` line new counts it (old: silent); with the line old and new: nothing, complete, exit 0. The same for an `X509 CRL` block with lines of 32 characters.
- **Fix:** skip armour header lines (`Name: value`) up to the empty line before looking for data.

### Info (list B)
- **U3B-6**, older: `scan_rest` does not use `keep_new`, so a private key in the tarball beside the layers that has a second name by a hard link is reported twice (`t6.py`; a plain tar reports it once). By reading, it does not ask `session.full` either.
- **U3B-7**, new: a symbolic link beside the layers whose target is a member is not in `link-or-special`, "gives nothing that is not read", although its name may lead to other rules: `s.py -> s.dat` with Python source (`t13.py`): nothing, complete, no exclusion listed. In a plain tar the same link is counted.
- **U3B-8**, new, by design: a program with any section that is not loaded and has an unlisted name is incomplete. 17 more libraries in `/usr/lib/x86_64-linux-gnu` of this machine are, for a note of 85 bytes that a vendor added. No finding changed. Text of such a size could be left out of the count.

## Verdict

| File | Verdict | Reason |
|---|---|---|
| oci.rs | **changes requested** | U3B-1 |
| names.rs | approved | U3B-2, U3B-5 low |
| archive.rs | approved | U3B-4 low; correct the comment |
| elf_pe.rs | approved | U3B-3, U3B-9 low; U3B-3 to be fixed before fuzzing. PE code read only in part |
| jar.rs | approved | none |
| limits.rs, mod.rs (ungated) | no finding | |

## Phase 2: old findings

Inputs were made again from the descriptions. "Silent" = no finding, complete, exit 0 with `--fail-on low`. Scripts: `p2.py`, `p2b.py`, `p2c.py`, `p2d.py`.

| Id | Result | Original (old -> new) | Variation (new) |
|---|---|---|---|
| U3A-1 | fixed | a) and b): silent -> library found and 2 parts counted; the patched programs load libcrypto | sections retyped, no section table, sizes 16 only: found and counted |
| U3A-2 = U3B-3c | fixed | silent -> found | link in the third layer, chain of two links, whiteout before the link: found |
| U3A-3 | fixed (U3B-7 above is a rest) | tar, image, zip: silent -> `link-or-special` 1 | FIFO, and hard link to a symbolic link: 3 counted |
| U3A-4 | fixed | in a tar: counted only -> found | zip stored and deflated, image with bytes behind the JAR: found |
| U3B-1 | fixed | `\x82.dat`, `a#u0041.dat`: silent -> counted | field in only one header, `\x82x` -> `requirements.txt`: counted; ordinary `\x82.py` -> `é.py`: still complete |
| U3B-2 | fixed | all three edits: silent -> 2 parts counted | cut inside the names, only the segment cut: counted |
| U3B-3a | fixed | silent -> found | `\xff` against U+FFFD: found |
| U3B-3b | fixed | silent -> counted | link in another layer: counted |
| U3B-4 | fixed | three false notes -> none | same bytes, opaque directory: note kept, right; link in a lower layer: no note |
| U3B-5 | fixed (U3B-4 above is a rest) | warning only -> certificate found; junk value counted | v3.1 read, unknown id counted, padding quiet |
| U3B-6 | **partly** | size 1,000,000: silent -> counted | segment past the end: counted. `.comment` or a string-table section that ends exactly at the end of the file and covers the added source: still silent (`t9.py`). The code says that names of sections are not checked; info |
| U3B-7 | fixed | JSON layer of 1.2 MB: incomplete -> complete; link `../a/layer.tar`: incomplete -> complete | JSON over 2 MiB: still counted (text cap); dangling or absolute link: counted |
| U3B-8 | fixed | PAX comment, gzip comment: silent -> counted | global PAX, gzip name and extra field: counted |
| AX-1 (as corrected by the lead) | fixed | the second name was dropped -> "read under the name that another directory of the archive gives it", counted | names swapped, `notes.txt`/`requirements.txt`: counted. My file was not silent in old for another reason (one listing was unreadable), so the silent original itself was not rebuilt |

## Checked and found sound

- **Regressions:** same findings in old and new for `/usr/bin` (116), `/usr/lib/x86_64-linux-gnu` (101), `/usr/lib/jvm` (800), `/opt/gradle` (464), `/usr/sbin`, Go and Rust tool directories, `/usr/lib/debug`, a browser directory. 22 files made with gcc and objcopy (static, PIE, stripped, sysv hash, lld, gold, packed relocations, LTO, separate and compressed debug data) give no new warning; without section headers the new version also finds the library. GNU and PAX tar, tgz, `zip`, JAR, JAR behind a script, nested tar, docker-save with a whiteout: equal findings and notes.
- **Time, old and new alike or linear:** tar members 5,000/10,000/20,000; hard links to one file, with different rules, and before their files; symbolic links with short targets; zip entries 10,000/20,000/40,000; ELF sections 100,000/200,000/400,000; PT_LOAD entries 15,000/30,000/60,000; needed libraries 100,000/200,000/400,000 (stopped and counted at 200,000).
- **Memory:** 80,000 distinct certificates in a signing block: 1.3 s, 360 MB, then counted at the cap. 480 names of 60,000 bytes over 1,000 layers: old ran out of 4 GB and ended, new stops and counts.
- **PEM in executables:** blocks of other kinds or without an end are now counted (old: silent). For the exception see U3B-9.
- **Altered files:** 20,100 with the release build and 22,200 with the debug build (ELF, tar, zip, APK, changed fields): the program never ended early. For the message of the panic guard only 14,100 of the debug runs were checked: none.
- By reading: the panic guard restores the session's state; each budget is charged before the work; each path that drops content is counted, but for the findings above.

## Not checked

PE beyond reading in part and one program with bytes added; 32-bit, big-endian and MIPS ELF; `--ai --image`; layout directories (by reading only); real container runtimes, `apksigner`, Java or Go as readers; `/opt/google-cloud-sdk` (stopped by the time limit) and Python and Node trees. No unit test was run: the test build needs a crate that is not on this machine, so a debug build of the program was used. Several scripts ran longer than the minute that the rules ask for.

## Doubts

- U3B-1 is medium by the rule "seconds to minutes from a few KB"; it does not hide anything.
- U3B-4 would be medium if signing tools often leave the earlier certificate out of the v2 block; I could not check that.
