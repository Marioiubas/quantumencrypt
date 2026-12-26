# SX: adversary report on discovery (archives, images, source rules, clock)

> **This is an AI review. No human reviewed anything recorded here.** Reviewer and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security. This is the report of one reviewer as it was given; the lead's decisions are in the report of the unit.

Role: attacker only. Pin b6f67ba (`new`), compared with 7691e3b (`old`). Built programs `aegisq-new`, `aegisq-old`, and `aegisq-new-all`/`aegisq-old-all` for one short run.

## Scope

| File (under crates/) | SHA-256 | Read | Verdict |
|---|---|---|---|
| aegisq-discovery/src/lib.rs | 3aec41e00ea54ead4982dfad7ce2152cf5a87cc9985a798f8906cbebb68271d5 | code up to about line 1900, and the changes | approve |
| aegisq-discovery/src/binary/limits.rs | ea794ce0d96852974c1579629ec5906ae06e386c5914a2b849579467a8a69ec5 | code in full, tests partly | approve (SX-1 is a known-limit item) |
| aegisq-discovery/src/binary/mod.rs | 97d4ce4bb8e705ef0bb83355a28d10fbdab6e78f90f7771272c8584287992fda | to about line 420, and the changes | approve |
| aegisq-discovery/src/binary/jar.rs | f934e5668ae6043433c15f122529aa6e05fd6a0876cc6ca3097572c62c318f64 | code in full, tests partly | approve |
| aegisq-discovery/src/binary/oci.rs | a2394dc48e3fd6fe4a0b7500a14635159e937120f1491c7197060f3ccfa8f137 | walking, metering, layers, links, rest; not the link and layout readers in full | approve |
| aegisq-discovery/src/source/lexical.rs | 4d9db5c65a8213bfa482d7c8d2a82e9c21ba8dc017d2cbb23db83edfa602ab0c | code in full | request changes (SX-2, SX-3; both low) |
| aegisq-discovery/src/source/imports.rs | 4dcb50cad4f97ed119df942acbb7f64d23c2228f57dc6df1712da491804c4bf9 | changes and the code around them | approve |
| aegisq-discovery/src/source/dynamic.rs | 2bdbdc7f7a41fa6e71a7083b9f1a805e5813316c08984b88839b762d16857745 | nearly in full | approve |
| aegisq-core/src/clock.rs | b1d925f70397594b0b7f728b763e93ce92be9ed1e91fc0e3075060b70a39a615 | in full | approve |

binary/archive.rs was used by every archive test but only its function list was read: no verdict.

## Findings

### SX-1, medium, older, list B: many small archives each get their own time

`binary/limits.rs:212` (`start_artefact_of`) and `:228` (`time_left`), constants at `:121`. The shared time (10 s + 30 s/MiB) starts anew for each file on disk, and nothing bounds the whole scan.

Input (`work/SX/z20.py`): a directory of 20 zip files, 940 KB in all, each with two 1 MiB members `0.rb`, `1.rb` made of the line pair `OpenSSL::HMAC.new "#{if ` / `OpenSSL::PKey.generate_key(` repeated, with a random hexadecimal number every 8 repeats (so that the ratio stays under 100:1).

Observed: 228 s of processor time, 183 MB, exit 0, scan reported incomplete. Expected: a bound for the scan, or for all small archives together. With 6 such zips (282 KB): new 52 s, old 72 s of processor time. So this is no regression, and it grows in proportion to the number of archives; the scan's cap of 512 MiB decompressed is the only end to it. The same 12 members in ONE zip, tar.gz or nested zip take 9 to 20 s in new (66 to 103 s in old): the new budget works inside one artefact.

By the letter of the brief (a small input that holds a scan for minutes) this could be called high. I call it medium because it is linear, is not worse than before, and the scan does not claim to be complete.

The cost underneath is about 6.5 s per MiB of this Ruby text, with no finding (old: 5.5 s). Two MiB as a plain file take 13 s, and that scan is reported complete.

Fix: start the 10 s floor once per scan (a pool that archives draw from), or an optional limit for the whole scan; late archives counted as late members are now.

### SX-2, low, new (regression), list A: PHP, `<?` in a line comment inside a wrapped call loses the call, and the scan says complete

`source/lexical.rs:71-74`, `comment_end`. In PHP a `//` or `#` comment ends at a line break or `?>`. `<?` does not end it. New ends it at `<?` too, so the rest of the comment is read as code and a quote or a bracket in it swallows the arguments.

Input `a.php`:

```php
<?php
openssl_sign($d, $s, $k, // see <?php
  OPENSSL_ALGO_SHA1);
```

Observed: no finding, coverage complete. Old: SHA-1 and the signature, line 2. Also `hash( // the <?php tag's` + `'md5', $x);` and `hash(` + `// e.g. "<?xml` + `'md5', $x);`: MD5 in old, nothing in new. Calls on the lines after it are still found (11 forms tried), so only the call around the comment is lost.

Fix: end at `<?` only when the comment did not start in PHP code (no open tag before it since the last `?>`), which keeps `color:#fff <?= md5($x) ?>` working.

### SX-3, low, older kind, wider in new, list B: a bracket in a block comment is counted as an open call

`source/lexical.rs:1188-1197`, `open_brackets` counts brackets in comments. `without_tail` (`:1245`) used to cut such a line at the `//` of an address and no longer does, so the case with an address is new. Languages without a syntax tree (Kotlin, Scala, PHP, C tried).

Input `a.kt`:

```kotlin
foo(/* see https://x.y (old
 */ 1) // done
val h = MessageDigest.getInstance(/* alg
 */ "MD5")
```

Observed: nothing, coverage complete; old: MD5, line 3. Without `https://` both miss it. It needs an unbalanced bracket in a comment over two lines, a `//` comment after it, and within about 40 lines a call with a comment over two lines before its algorithm. Plain and plainly wrapped calls after it are found.

Fix: leave out brackets inside comments in `open_brackets`, with the state of the comment carried from line to line.

### SX-4, low, new (regression), list B: JavaScript with `--no-syntax`, a regular expression with `/*` before a wrapped call

`source/lexical.rs:1245`, `without_tail` through `quoted`: `/*` in the regular expression is taken for a comment that does not close, so the `//` comment is not cut.

Input `b.ts`, `aegisq scan --no-syntax`:

```js
r=/[/*]/; h=crypto.createHash( // pick
  'md5');
```

Observed: nothing, coverage complete; old: MD5. With the syntax tree (the default) it is found.

### SX-5, info, older, list B: comments that both versions miss

PHP `openssl_sign($d,$s,/*` / ` * ) TODO:` / ` */ $k, 'sha1');` (a bracket in the comment), and C++ code after a raw string with an odd number of quotes on the same line: `s=R"(a"b)"; MD5(d,n,o);`. Both give nothing and say complete, in new and old.

## What was run

- Images: 3,104 mutated docker save and OCI images (tar with checksums repaired, gzip, layout directory), new only: exit code always 0 to 2, no panic, no "fault in AegisQ".
- Archives: 1,492 directories with 12 archives each (zip, jar, war, prefix before the zip, tar, tar.gz, nested), about 70 % mutated, some with mutated class files; new against old: no panic, and no finding of old lost.
- 425 intact archives with 11 kinds of weak member: every kind of member was reported, or the scan said incomplete.
- Source: about 40,000 generated programs in 12 languages with comments, quotes, line breaks and CRLF inside calls, with and without `--no-syntax`, new against old. Only the losses above, and one form in which a line name, a blank line and then `(` follow a comment, which neither version means to read. New finds more than old overall.
- 359 batches of 400 mutated source files (tokens put in, cut, invalid UTF-8, UTF-16), and 34 batches with the experimental build and `--ai`: no panic.
- Slow input: 120 random repeated texts of 300 KB: worst 4.4 s, in proportion to findings. C# `x is a<` repeated: 0.8 s for 12 KB, the parser is stopped and the fallback counted; same in old.
- Large structures, each under 2 s and 400 MB: 99,000 small members; 60,000 chained hard links; 90,000 hard links to one file; 90,000 symbolic links; 190,000 gzip members; 1,000 layers with opaque whiteouts; repeated zip end records. 64 images over a layer of 40,000 findings: 7 s.

## Suspected and refuted

- Work after the time is spent: late members are inflated but not analysed, and counted once with a warning.
- Nested archives restarting the budget: they do not.
- `note_hidden` over images times files: bounded by 64 images and 1,024 layers (7 s at worst case tried).
- A `<?`, quote or `/*` in a PHP comment that hides the rest of the file: later calls are found.
- Findings of old that "moved": Ruby calls after `OpenSSL::# comment` are reported one line earlier, not lost.
- A backtick or quote in a comment that hides later lines, for all languages tried: not reproduced.

## Not checked

archive.rs and the tests line by line; a C parser that stops answering now and then but never 8 times in a row; zstd layers (stated as unsupported); memory over many parallel scans; Windows and macOS.
