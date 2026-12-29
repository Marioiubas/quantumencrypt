# V: lead (review of `540d041`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

"New" is `540d041`, "old" is `a05e150`. Keys and values are made up, or the examples of Amazon's documentation. RESPONSE.md was read after the first pass on the code and after the first runs.

V-1 to V-5 are B-24, B-25, B-28, A-7 and B-29 in the summary. **The lead put V-4 too low** ("info"): R and X showed the same fault in `safe_identifier`, where a random value is shown. The lead also missed A-6: its generated files had no `#if` without `#else` inside an `#elif` part without `#else`. Both were then repeated by the lead.

## Pin

- `cargo xtask candidate`: 218 files match, digest `46e34f32…4f41`. `sha256sum -c docs/review/packages/dev2x-540d041.sha256`: 59 of 59 OK.
- The 59 hashes were compared with the table of the last review: 58 are the same, `untrusted.rs` is not.
- `crates/`, `vendor/`, `Cargo.toml` and `Cargo.lock` are the same at `540d041` and at `19a9337`.
- Old and new were built with `--release`, each in its own checkout and target directory. SHA-256 of the programs: old `6ee4c7fd…543b`, new `5adef807…ce0d6e`.

## Read

The whole difference of `crates/` to old. `untrusted.rs`: 140 to 1290 (entry points, `Visible`, `Decoded`, `character`, `secret_spans`, `written_spans`, `runs`, `pieces`, `lead`, `chain`, `known_tokens`, `is_token`, addresses) and 5790 to 6230 (`random_runs`, `long_hex`, byte lists). `code.rs` whole. `source.rs`: `Reported`, `scan_source_full`. `fuzz.rs`: `unredacted`, `fuzz_redact`. The rules for named values, commands and literals in `untrusted.rs` were not read again by the lead.

By reading: every escape becomes one character of one byte, so a place carried back is at the start or the end of an escape or at a byte that is copied, never inside a character. `known_tokens` goes on after a key ID from where that ends, so a run of many of them is read once.

## Run

| Check | Result |
|---|---|
| The masking inputs of A-4, B-14, B-15, B-18, B-19, unchanged, and 20 more spellings | masked, but for the ones under V-3 |
| `fuzz_redact` with all 256 first bytes on 102 texts of the old findings and of the lead | passes |
| `fuzz_redact` on 346,600 generated texts of 1 to 14 pieces (escapes, quotes, names, tokens, characters of 2 and 3 bytes, invisible ones), overflow checks and debug assertions on | passes, no panic |
| `mask_secrets` on 20 repeated patterns, 100 KB / 400 KB / 1.6 MB | in proportion to the length; at most 1.5 s for 1.6 MB |
| 136,107 different lines with `%` or `\`, and 65,518 others, of installed packages, Python, Node and C headers | 97 results differ. In each more is masked, in none less |
| 23 C# files for A-5 and the B findings, and 8 of deeper and other forms, with and without `--no-syntax` | as claimed, but for V-1 |
| 120 generated C# files with `#if`, up to three deep, each against every combination of its parts written out (874) | new misses nothing, old misses something in 12 |
| 8 patterns of directives and calls at 200 KB and 800 KB (15,000 and 61,000 `#if` in each other, 73,000 `#elif`, one call around all) | in proportion, new at most about 1.2 times old |

## Findings

### V-1: a call after `new` at the end of a line is lost where the line has a string that is not read right

**New.** `crates/aegisq-discovery/src/source/lexical.rs:1468` (`wraps`: `!in_text(lang, before)`).

```csharp
class A {
void F() {
var p = @"c:\"; var c = new
#if X
// a
#endif
HMACMD5(key);
} }
```

Old reports `HMAC-MD5`, new nothing, with syntax analysis and without, and the scan says complete. The same with `var t = @"first⏎second"; var c = new` before the directive. With `--no-syntax` it needs no directive: `var q = @"c:\"; var c = new⏎HMACMD5(key);`, and in JavaScript `` `first⏎second` + new⏎NodeRSA({b: 512}) ``.

The cause is the fix of B-22. `in_text` looks at one line as if every string in it were an ordinary one and began in it. It takes the end of `@"c:\"` for an escaped quotation mark, so the `new` is in a string for it.

**Fix:** in `Code::joined`, ask the reading itself, which knows its strings (`string_at`, `shape`), not `in_text`. In `joins`, keep the test only where the string was opened by a mark that is not a verbatim one.

### V-2: a format of numbers can hide the arguments after it

**Low, new.** `untrusted.rs`, `character`. `%20s`, `%40s` and `%64x` are read as escapes unless white space is on both sides.

| Input | Old | New |
|---|---|---|
| `log.Printf("secret=%64x", sha256.Sum256(b))` | `log.Printf("secret=[REDACTED]", sha256.Sum256(b))` | `log.Printf("secret=[REDACTED]"[REDACTED]` |
| `printf("key=%20s", md5(x));` | unchanged | `printf("key=%20s"[REDACTED]` |
| `print("key=%64s" % hashlib.md5(k).hexdigest())` | unchanged | `print("key=%64s"[REDACTED]` |

Only the evidence is shorter. The finding stays, and no secret is shown. The same happens to `printf("password= s", md5(x))` without an escape, in both.

### V-3: what is still shown beside an escape

**Low, not new.** A key ID after `%00`, `%E9` or `\57`: `"%00AKIAIOSFODNN7EXAMPLE%00us"`. Octal is written down as a limit, `%00` and bytes over `%7F` are not. `password\\u003dhunter2hunter` (an escape in an escape) is written down.

### V-4: two texts that were masked and are not now

**Rated "info" by the lead at first; now A-7.** `Bearer AKIAIOSFODNN7EXAMPLE-hunter2secret9` shows `-hunter2secret9`, and `AKIAIOSFODNN7EXAMPLE.abcdefgh` shows `.abcdefgh`. A key ID has no such end, and a bearer token starts like one by chance about once in 10^9 or less.

### V-5: a choice that only a combination over two `#if` after each other has

**Low, not new.** `#if A⏎var h = HashAlgorithm.Create(⏎#else⏎var h = Foo(⏎#endif⏎#if B⏎"SHA256"⏎#else⏎name⏎#endif⏎);` gives `SHA-256` and no choice at run time. `SECURITY_ASSUMPTIONS.md` names an `#if` in another for calls, and two after each other only for sizes and secrets.
