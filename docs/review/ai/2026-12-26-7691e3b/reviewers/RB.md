# Review RB: archives, images, binaries (tenth candidate, 7691e3b, against 328392d)

## 1. Role and what was read

I am an AI reviewer. Reviewer and author may be the same family of model, so this is not a fully independent human review. I did not read other reviewers' work, earlier reports or RESPONSE.md. A grep in the package document showed me some commit subject lines of its history list; I ran no `git log`.

| File (crates/aegisq-discovery/src/binary/ unless given) | SHA-256 | Read |
| --- | --- | --- |
| elf_pe.rs | 3338f7b6720f778ce0890029b82ebd64237da2262e6c1a8f8b42d257dba0af86 | the difference in full; lines 1 to 1500 (long lines cut in 1-380); the tests only in the difference |
| names.rs | fac6f4a8e3b469b2e68e843b9f9d95672b991f5da26e381d9d861504b7149d2e | in full |
| oci.rs | f90dcde705cb3c5c0726ea5ad796f11df03086cbab2d974b1e873f0e39e61a6b | the difference in full; the program code to about line 2385; the tests only in the difference |
| archive.rs | c12fad3b26d2929a04252e27dc0868a4ee7fe1fe93fb28699dffbafa0224d1fd | the difference (one comment), and the functions that comment describes (lines 600-690). Not the rest |
| limits.rs | ceaade839699272628806ca451732ca27fe09155ad7add9d5a99ac5c9634db85 | the difference in full |
| digest.rs | 1b633354cf5a1329c738129ea5569a1e558cd9466a7a7d4ccad712ee4f1e2310 | the difference in full |
| ../lib.rs | 61ae1cb1809a87f6f1bb924bd390b5ef876be797411585ab9770fb410b51af86 | the difference in full, and the guard and scan code around members |
| aegisq-core/src/clock.rs | cac7a037bd8a2981b659b092a451efcda518e97c0de7a6cf4481912c56b62f0d | in full |

Also read in part: mod.rs, jar.rs, THREAT_MODEL T31/T32, COMPLETENESS_MATRIX C25-C36, and the version-table, string and PE import code of `object` 0.41.0.

## 2. Findings

No finding needs a change before the fuzz campaign (list A is empty).

### RB-1. An older PGP private key inside a program is passed over, and the scan says "complete"
- Severity low; list B; older than 328392d (both programs do the same). elf_pe.rs:780-795 (`has_pem_data`), stated in the header comment, lines 26-32.
- Input: `t/pgp.c`, a C program with a constant `-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v1\n\n...`. The body is not a real key. `gcc -DVER -o ver t/pgp.c; aegisq-pin scan --fail-on low ver`.
- Observed: exit 0, no finding, no warning, "Coverage: complete for the declared scope". Without the `Version:` line the same program gives the warning "a PEM block at offset 0x2020 is of another kind ... not analysed", and exit 1. The same text in a `.txt` file, or between other bytes in a file that is no program, gives a private-key finding.
- Cause: a block of another kind counts only if a full line of base64 follows its header at once.
- Why B: it is deliberate, stated in the code, uncommon (a key of that age, linked into a program), and nothing of the key is shown. The user documents say it only in general (C29: a block in the text of a file that is not PEM is not counted).
- Suggested: name it in C29 or C35. Later, count a label that ends in `PRIVATE KEY BLOCK` also when armour header lines (`Word: text`) and an empty line come first.

### RB-2. The reason given for a very large JSON blob named as a layer is less clear
- Severity info; list B; new. oci.rs, `is_document` (limited to 2 MiB).
- Input: `bigdoc` in `t/gen3.py`: a JSON document of 50 MiB, named as a layer 1,024 times.
- Observed at the pin: "skipped a layer: not a tar (archive header checksum mismatch at byte 0)", counted for each name, in 0.3 s. The old program did not end within 60 s. From reading, the old text for such a blob was that it is over the text cap.
- Nothing is lost: the scan is incomplete in both. The change is a clear gain. A clearer text would be enough.

### RB-3. `scan --image` has no clock of its own around the image, only around its members
- Severity info; list B; older; by reading only (lib.rs, `scan_image_inner`): `clock::tick` does nothing outside a member there. The image is bounded by the byte, entry, manifest and layer limits. I found no image that takes long: the worst of mine took under 1 s. Suggested: one sentence where the 120-second limit is described.

### RB-4. Earlier certificates in an APK's version 3 signature are neither read nor counted
- Severity info; list B; older; by reading only (archive.rs, `signer_certificates`). The new comment says it correctly. Suggested: also put it in the matrix, since the scan can be called complete.

## 3. What I tried

Held, with old and pin giving the same findings, counts and warnings unless noted:
- Real files: /usr/bin (116 findings), /usr/lib/x86_64-linux-gnu (101), a tar.gz of libraries (52), a zip of programs (101), 20 Windows programs.
- 3,600 generated images and 3,000 generated layers, some gzip-compressed: `docker save` and OCI form, shared blobs by hard and symbolic link, wrong digests, empty, zero-filled, cut, zstd-marked, JSON and zip blobs, trailing zips, whiteouts, links before their target, replaced members. 240 of the images were also tried with `--image`; 217 of them gave a report, all the same. 150 layout directories with `--image`: the same.
- Link chains: 7 links are followed, 8, 9 and 10 are counted as "not in the image"; loops end; a link to a directory is counted; a member replaced later, and a hard link across layers with a whiteout on either name, are right.
- One blob under several names with right and wrong SHA-256 and SHA-512 and with an unknown algorithm, right one first or last: each name has its own finding and label.
- Budget used up during repeats of one blob: each later name has its own "stopped" warning.
- Names that differ only in a byte that is not UTF-8, or only after 200 characters: not confused.
- ELF in 32 and 64 bits, both byte orders, with symbol versions: the right library each time. 54,000 altered ELF and PE files (header, section and version fields; values 0, all ones, sign bits, short chains, overlaps): the same findings, and no fault caught by the guard.
- Work: ELF and PE files of 50 to 60 MB with very long, unended or shared names, and version tables that chain or overlap, all end in under 2 s at the pin with a warning. Two of these inputs (`longlib` in `t/genpe.py`, `H_defs` in `t/gen2.py`) did not end within 30 s with the old program. 11 images that name one blob 1,024 times end in under 1 s.
- One intended difference: a table of versions with very long names (300 KB, 2,000 times) is no longer read. The linked library is still reported, its symbols are not, and the scan is incomplete. No real file of this machine reaches that limit.
- aegisq-pin-checked (overflow checks, debug assertions) on all generated inputs except the last small set (bytes that are not UTF-8, digests) and the PGP programs: no fault, reports identical to the pin's.
- By reading: each early return, `break`, `continue` and default in the changed code leads to a count or loses nothing; a saturated position ends its loop and is not taken for a range; the version tables are charged for the same tables and strings that `object` then reads; the blob cache cannot join two blobs, and goes with the function on a time-out.

Not checked: a member that really runs into 120 seconds or panics (by reading only); real images from a registry; 32-bit builds of AegisQ; big-endian hosts; the tests of these files beyond the difference; the rest of archive.rs. I ran no test suite.

The generators are in `t/`; the large inputs were deleted and can be made again.

## 4. Verdict

| File | Verdict |
| --- | --- |
| elf_pe.rs | approve |
| names.rs | approve |
| oci.rs | approve |
| archive.rs | approve, for the changed comment only; the rest of the file was not reviewed in this round |
