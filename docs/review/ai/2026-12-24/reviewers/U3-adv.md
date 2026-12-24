# U3-adv — adversary review of archives/images/binaries

Role: ADVERSARY for unit U3. I only tried to break the archive/image/binary readers.
Reviewer and author are AI models, possibly of the same family. Synthetic key only.

## Files read
Full: `binary/archive.rs` (230cf59b118c6765573e), `binary/mod.rs` (369add407aeebc7fb923),
`binary/limits.rs` (18c7590ffcfc8483ca40), `binary/jar.rs` (6fcd880ba71bc1984ba9),
`binary/oci.rs` (8b5ed9457b7e98d1bc8b), `binary/elf_pe.rs` (7d4003c5fb57c7917fff).
In part: `lib.rs` `scan_bytes_xref` + `ScanStats` (5c9b40070af3e76feef4). Also read the
vendored `zip-9.9.0` EOCD finder and `tar-0.4.46` number fields, and compared against
`unzip`, `jar tf`, python `zipfile`/`tarfile`, GNU `tar`.

## Verdict per gated path
- `binary/archive.rs` (zip dispatch / `ends_with_zip`): **CHANGES REQUESTED** (U3-adv-1, high).
- `binary/oci.rs`, `binary/elf_pe.rs`, `binary/jar.rs`: no medium+ finding; the ELF/tar
  trailing-data and after-end cases I tried were all counted as `not_analysed` (gate trips).

## Findings

### U3-adv-1 — high — `binary/mod.rs:sniff` + `binary/archive.rs:214 ends_with_zip` (dispatch in `binary/mod.rs:dispatch`, fallthrough `lib.rs` scan_bytes_xref ~903–906)
A zip/JAR is recognised only if `sniff` sees `PK\x03\x04` at **offset 0**, or `ends_with_zip`
finds an end-of-central-directory record ending **exactly at EOF**. A zip that has (a) any
non-archive bytes before the first local header AND (b) any bytes after the EOCD (comment
included, even one trailing 0x00) matches neither: `dispatch` returns `None`, the file is
classified as an opaque binary (`skipped_binary`, a documented *scope exclusion*, **no
warning, no `not_analysed`**). A deflated member is never surfaced to `pem_in_binary`
(the bytes are compressed), so a private key inside is neither found nor counted.
Real zip readers locate the central directory by scanning backwards for the EOCD signature
within the last 64 KiB and tolerate both leading and trailing bytes, so they extract the member.

Input that fails (245 bytes): `\x00` + a normal DEFLATE zip holding `id_rsa` (a synthetic
PEM RSA private key) + `\x00`. Placed in a repo with one ordinary `.py` file:
```
# build
python3 -I -c 'import zipfile,io;b=io.BytesIO();z=zipfile.ZipFile(b,"w",zipfile.ZIP_DEFLATED);z.writestr("id_rsa",open("key.pem","rb").read());z.close();open("repo2/lib.jar","wb").write(b"\x00"+b.getvalue()+b"\x00")'
unzip -l repo2/lib.jar        # -> lists id_rsa  (jar tf, python zipfile agree)
aegisq-pin scan --fail-on low repo2 ; echo $?
```
Observed: `Coverage: complete for the declared scope`, `Gate: passed`, **exit 0**, the only
note is `1 file: binary, in no format AegisQ reads`; the key appears in no output format
(`scan -f json | grep -c "private key"` = 0). The identical key in a plain `baseline.jar`
(PK at offset 0) is reported `critical … private key (PKCS#1 RSA)`.
Expected: either the member is read (as `unzip`/`jar`/python read it), or the file is counted
as a coverage failure so the scan is incomplete and `--fail-on low` exits 1.

Why not refuted: `ends_with_zip`'s own doc says it exists to catch "a JAR behind a start
script or an executable, which Java runs as a JAR" — but it only does so when the zip ends
at EOF; one trailing byte defeats it while `java`/`unzip` still run/read the archive. The
prefix defeats `sniff`. Nothing downstream counts the bytes. This is a silent miss of a
private key (baseline proves the tool finds it) from a <1 KiB input, with coverage reporting
complete and the gate passing — goal (A).

Note: the appended-zip path via ELF/PE (`elf_pe.rs` overlay) and a recognised zip with only a
suffix are **not** vulnerable: both count the extra bytes as `not_analysed`, so the gate trips.
The hole is only the plain prefix+suffix zip that `sniff`/`ends_with_zip` jointly miss.

Suggested fix: in `dispatch` (or `unread_archive_format`), detect a zip by a backward EOCD
scan (as the `zip` crate's `ZipIterable::try_new` already does) rather than only magic-at-0 /
exact-EOF; failing that, when a file holds a `PK\x05\x06`/`PK\x06\x06` EOCD but is not
dispatched, count it as `not_analysed` (a coverage failure) instead of `skipped_binary`.

## What held (attacks that failed to produce a silent pass)
- prefix+comment zip with EOCD at EOF: read correctly, prefix bytes counted incomplete.
- recognised zip + trailing data: found + "bytes after end of archive" incomplete.
- ELF with appended zip + trailing byte: overlay counts it `not_analysed`, gate trips.
- zstd layer, xz/bzip2/7z/etc.: counted as unread-archive / skipped layer (incomplete).
- encrypted zip member, ratio bomb, 200k entries: skipped+counted, scan incomplete.
- tar needs a header (magic@257 or checksum) at offset 0; a prefix is not read by GNU tar,
  so the zip-style prefix trick does not transfer to tar.

## Not checked / limits
- Finding-cap eviction (goal E): dropped findings are counted `unreported`→incomplete, so a
  gate pass needs `--allow-incomplete`; not reproduced (would need a >50k-finding artefact).
- No memory/hang (goal B) reproduced under 1 MiB; budgets/ratio floors looked sound on read.
- No path-escape or secret/control-char leak (goals C/D) found; `member_label`/`normalize`/
  `read_layout_file` (cap-std nofollow) handled the cases I tried.
- Did not build the crate; all results are from `aegisq-pin` on crafted inputs.
