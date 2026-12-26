# SR: small changes (archive time, tar names, lexical and dynamic quick looks, imports)

> **This is an AI review. No human reviewed anything recorded here.** Reviewer and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security. This is the report of one reviewer as it was given; the lead's decisions are in the report of the unit.

Candidate b6f67ba compared with 7691e3b. All changes read in full; the code around them as noted.

| file (crates/aegisq-discovery/src unless said) | SHA-256 | read | verdict |
|---|---|---|---|
| binary/jar.rs (gated) | f934e5668ae6043433c15f122529aa6e05fd6a0876cc6ca3097572c62c318f64 | changes, walk/prefix/member code | approve |
| binary/oci.rs (gated) | a2394dc48e3fd6fe4a0b7500a14635159e937120f1491c7197060f3ccfa8f137 | changes, tar reader, layers, links, image entry | approve |
| ast/csharp.rs (gated) | 0ca585336489d0564acc9f48c23f3927943255c66181e798899d22b04ceb93a7 | changes only | approve |
| ast/rust.rs (gated) | 62ed77c5984a10dff3e5cecdb50736372efc812fff1f374f1f0c0215b2357f4b | changes only | approve |
| binary/limits.rs | ea794ce0d96852974c1579629ec5906ae06e386c5914a2b849579467a8a69ec5 | changes | approve |
| binary/mod.rs | 97d4ce4bb8e705ef0bb83355a28d10fbdab6e78f90f7771272c8584287992fda | changes, dispatch, scan_behind | approve |
| lib.rs | 3aec41e00ea54ead4982dfad7ce2152cf5a87cc9985a798f8906cbebb68271d5 | changes, guards, scan loop | approve |
| source/lexical.rs | 4d9db5c65a8213bfa482d7c8d2a82e9c21ba8dc017d2cbb23db83edfa602ab0c | changes, quoted/joined/tight/java_escapes | approve, with SR-1 and SR-2 as follow-up |
| source/imports.rs | 4dcb50cad4f97ed119df942acbb7f64d23c2228f57dc6df1712da491804c4bf9 | changes, reader, may_name/render | approve |
| source/dynamic.rs | 2bdbdc7f7a41fa6e71a7083b9f1a805e5813316c08984b88839b762d16857745 | nearly in full | approve |
| aegisq-core/src/clock.rs | b1d925f70397594b0b7f728b763e93ce92be9ed1e91fc0e3075060b70a39a615 | product code in full, tests in part | approve |

## Findings

### SR-1, low, NEW: a JavaScript regular expression with `/*` in it stops the comment at the end of its line from being removed (list B)
lexical.rs:1130 (`quoted`, `?` on an unclosed `/*`), used by `without_tail` (1245). Input, with `--no-syntax`:

    const k = url.replace(/\/*$/, "") + crypto.createHash( // node
      "md5").update(x).digest("hex");

Old: MD5, `--fail-on high` exits 1. New: no finding, only "runtime-selected" (node:crypto), exit 0, coverage complete.
With syntax analysis (the default) both find it. If the analysis falls back for a file, the same loss is expected, but that
file is counted as incomplete (that case was not run).
Cause: the `/*` of `/\/*$/` is taken for a block comment that never closes, so `quoted` returns `None` and `// node` stays.
Old cut at the first `//` outside quotes. Fix: where `/*` does not close on the line, fall back to the first `//` outside
quotes, or skip regular expressions in JS as `Lexer::run` does.

### SR-2, low, older for C and PHP; one part NEW for PHP `#`: a wrapped call on the line where a block comment closes, with a line comment behind it, is not reported at all (list B)
lexical.rs:1378 (`let next = if inside { raw.trim_end() } else { without_tail(..) }`; cause found by reading, effect by running). Input:

    <?php
    $n = 1; /* note
      second line */ $h = hash( # digest
      "md5", $y);

Old: no MD5, but listed as "hash() selects its algorithm at run time". New: nothing, "Coverage: complete", gate passed.
The same with `//` in PHP, and `g(EVP_get_digestbyname( // digest` / `"MD5"));` in C, gives nothing in old and new.
`RSA_generate_key_ex(r, // small` / `1024, ...` there gives RSA without its size.
Fix: when the comment closes on that line, apply `without_tail` to what follows it.

### SR-3, low, older: UTF-16 PEM behind the NUL of a GNU long name is not counted (list B)
oci.rs:310 `has_pem` looks for ASCII only. A tar with an `L` entry `a.py\0` + UTF-16LE of `-----BEGIN RSA PRIVATE KEY-----`:
no warning, complete. ASCII is now counted (old did not). Other text there (source code) is not counted either; the code
comments say only PEM is looked for. Nothing a normal tar writer makes.

### SR-4, info: limits of the shared time worth writing down
- What stands in front of a zip (`scan_prefix`, jar.rs:101) has the time left of the file, not of the archive: up to 120 s
  more for each of at most 4. By reading.
- A file that is read as two formats (`scan_behind` at depth 0, mod.rs) starts the archive's time again. By reading.
- A long call that does not look at the clock runs to its end, as clock.rs says.
All are bounded by a constant.

### SR-5, info, NEW: lines of about 9 KB full of short calls take about twice as long
Ten generated Python files of 9 KB: 2.1 s old, 5.4 s new; other languages 1.3 to 1.9 times. It grows in proportion
(72 KB: 2.3 s to 4.1 s). `redact` alone is about 3 times slower on that text, so that is the likely cause, outside this
unit. Real source trees were not generally slower. The machine was shared, so times are rough.

## (a) Time
Read: every member goes through `scan_member` -> `guarded_member`: zip, nested zip, tar, tar.gz, layers, unlisted blobs,
hard links read again, class files and key stores (`claim` is inside the guard). The only other path is the prefix (SR-4).
Run: neither the ordinary limits nor my inputs let the real 10 s + 30 s/MiB be reached (ratio, text and findings limits came
first), so I built a copy in work/SR/patched with ONE change, a budget of 1.5 s and 0 s/MiB. It is not the reviewed binary.
Twenty slow members each in: zip, zip in zip, tar.gz, tar.gz in zip, zip behind a zip, docker/OCI tar as file and with
`--image`, layout directory with `--image`. Each stopped after about 1.9 s; the member that ran and each one not begun
were counted (`skipped_unreadable`), the scan was incomplete, and the warning came once. With only slow members and no finding, `--fail-on critical` exited 1 as incomplete. First members
kept their findings. The next file and the next archive in the directory were read in full.
State: `began`/`late` are per session, reset by `guarded_file` and by each top-level start, so also after a caught panic
(by reading, and the author's unit tests; I did not provoke a panic). The clock is per thread, and a scan reads files on one.
The parser process has 5 s per answer; it is waited for within the member, so an overrun is one answer.
Hard links: the time path was not reached there, the size limit came first; same `scan_member` call.

## (b) tar
21 crafted tars, plain and gzip: long names and links with data behind the NUL, two long names, PAX path/linkpath/comment,
global PAX, hard links before/after/without target, with a size, over 100 bytes, dangling long name, key in padding. All
read or counted, except SR-3. Old and new differ only where new counts a PEM header it missed.

## (c) Quick looks
- `dynamic::may_call`: the patterns are case-sensitive except PHP, which is let through. Every alternative contains a listed
  word. No rewriting before the match makes a word: `java_escapes` replaces only quotes, `*`, `/`, `\` and line ends, so
  `\u0043ipher` was not found by old either. A name split by a backslash (C) is let through, also with CRLF.
- `quoted` skip: the bytes it stops at are all that change the state outside a string, and quote, backslash and first byte
  of the hole inside one. `last_block` equals `rfind("/*")`. `may_name` without imports: only C#'s `new` can be rendered.
- Order of tests in `joined`: same condition, plus `#` for PHP and Ruby.
Differential runs, old against new:
- $S/new and /usr/lib/python3.12, with and without syntax; ~/.cargo/registry/src and /usr/include with syntax;
  Go's src, Ruby 3.3.6, Node 22 lib, node-tools, google-cloud-sdk third_party without syntax: no finding, runtime selection
  or coverage failure lost or gained (compared by path, line, rule, algorithm). Go's src with syntax hit my time limit.
- Generated files in 10 languages (about 24,000 token mixtures and 72,000 wrapped calls with comments, LF/CRLF/CR): new
  finds a broken algorithm in over a thousand files where old did not. In a few dozen it is the other way round. Those I
  opened were SR-1, SR-2, or old hits by accident (an address in a comment had left a comment "open", so blank lines were
  skipped). I did not open every one.
- PHP was only tested on generated files: there is hardly any real PHP here.

## (d) imports
45 Python, 21 JS, 9 Go, 9 Rust, 6 C# import files with continuations, comments and all three line ends: new finds eight
CRLF continuations that old missed, and loses none. Missed by both: a C# alias with its value on the next line. (One Python
case has no call and is rightly empty.) `has_two_forms` only adds "incomplete".

## Tests in ast/csharp.rs and ast/rust.rs
Only the two "adversarial" tests changed. They still guard: same inputs, same 2 s. The time is now that of the thread, best of
three; in tests the parser runs in that thread, so its work counts. No longer seen: waiting (a lock, a child process).

## PE header (binary/mod.rs)
Header at 0x80, 0xffc, 0xffe, 0x1000, 0x5000, on disk and in a zip: new reads all; old missed those past 4096 bytes.

## Refuted
- Files after a late archive losing their time; late members of a nested archive not counted: both work.
- `\u0043ipher.getInstance(n)` lost by the quick look: old does not find it either.
- `#` in PHP hiding code: `#fff`, `href=#top`, `#[Attr]`, `# ... ?>` and `<?=` on the same line are all still read.

## Not checked
Full test suite; fuzz targets; builds with all features (AI rules under the shared time only by reading); macOS/Windows.
