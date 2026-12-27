# V: lead of the review, own checks

> AI review. No human reviewed anything recorded here.

## Pin

- `cargo xtask candidate` at `922210b`: 215 files, digest `6ead7a8ca937003a1c32f2f0484af62c39e96b8ed4f1118f0521b428b0f6d9d1`, as stated. All 59 lines of `dev2x-97dccee.sha256` match. Between the pin and `922210b` only documents differ.
- Two hashes differ from `dev2x-22909f2.sha256`: `mcp.rs` and `cbom_in.rs`. For each of the other 57 there is an approval of exactly that hash in the ledger or in an earlier `ledger-entries.toml` (compared by a script).

## Programs

Each built from its own copy and in its own target directory, with `experimental-ai`. SHA-256, first 12 digits: new (`97dccee`) `bb1f4f693562`, old (`22909f2`) `3fe88888178a`, base (`b6f67ba`) `2ca1d21479a7`.

## Read

The whole difference in `crates/`; `code.rs` whole; the changed places of `lexical.rs`, `source.rs`, `dynamic.rs` and `mcp.rs` with what is around them; `cbom_in.rs` 850-1010. This was before RESPONSE.md and before either report came in. I had read the summary and the unit reports of the last review by then. A and X got the code and questions, not my view or each other's.

## Old findings, the original inputs unchanged

"lin" is `--no-syntax`. Where nothing is said, both modes gave the same.

| Finding | new / old | Another spelling, in new |
|---|---|---|
| X-1, PHP and C | found / missed | `// http://x/*.html /* '` and `/*/ /* '"`: found |
| X-2 | found / missed | in a page behind `"`: found |
| X-5, X-6 | found / missed (lin) | - |
| X-9, C, Kotlin, PHP | found / missed | several empty lines and comments: found |
| A-4, five forms | found / missed | `'<?= hash_hmac(` in a script; after a heredoc: found |
| A-5 | found / missed | wrapped, on a line of its own in `<style>`: found |
| A-6 | found / missed | `//***\` with a continued line: found |
| A-1 = X-3, eight lines | violation / none (the control `.tar.gz`: violation / violation) | `~`, `~evil`, `.TGZ`, `#x`: violation |
| X-4, six lines | violation / none | `good.txz`: violation |
| A-2 = X-7, five names with eight references | `cnsa-2.0` and a deny rule: violation / none for a library, itself and an unknown algorithm | `ML-KEM-1024` with a library: `cnsa-2.0` stays without violation, so no false alarm |
| A-3 | `diff` 1 / 0 for a library, itself, nothing and an empty reference | beside SHA-1 or ML-KEM-1024: 0 / 0, no sensible key |

Versions that new accepts were given to npm's own `npm-package-arg` (16 forms) and to uv 0.11.32 with directories of those names (12 forms): none is taken for a file or a directory.

## Own generated files

12,000 files in eight languages (1,500 each) with a known call, quotation marks, text blocks, regular expressions and page text before it, and comments between its parts, in both modes. PHP, C, Java, C#, Go and Python: new misses none (old: up to 711 of 1,500). JavaScript: all found; 632 are reported at the line of `createHash` and not of `crypto`, as in old. Ruby: V-4.

## Own findings

### V-1, medium, older: `/*` after some directives of C# hides the code up to the next `*/`

`lexical.rs:1062` (`without_comments_in_titles`), `:1053` (`is_text_directive`), `:1372` (`last_block`).

```csharp
#define X // see src/*.cs
class A{
 void f(){ var h = MD5.Create(); }
 /* x */
}
```

Nothing in new, old and base, "complete", in the default mode. `--no-syntax` finds it. The same for `#undef X // src/*.cs`, `#:package a@/*`, and for a title or message with two signs: `#region a/*b, c/*d`, `#error a/*b and c/*d`.

**Cause:** the grammar takes the sign for a comment. The fix of this candidate blanks it for `region`, `endregion`, `error`, `warning`, `pragma`, `nullable` and `line` only, and only the last one on the line. `#if`, `#elif`, `#else` and `#endif` are read right.
**Fix:** blank every `/*` of a directive's text, and what follows `//` on a line that starts with `#`. Not built.

### V-2, low, older: a text block of Java that begins with an open `/*`

```java
class A{ String s = """
  /*.js""";
 void f(){ var h = MessageDigest.getInstance("MD5"); }
 /* x */
}
```

Nothing in new, old and base in the default mode. Only where the sign is the first thing in the text block, or follows an escape in it. The fault is the grammar's; the same way out as for V-1 is possible.

### V-3, medium, **new**: a line of `%q(` in Ruby takes time with the square of its length

`lexical.rs:732` (`percent_end`), called at `:624`. A file `a.rb` of nothing but `%q(` on one line, `aegisq scan`:

| Size | new | old |
|---|---|---|
| 50 KB | 0.50 s | 0.06 s |
| 100 KB | 1.94 s | 0.07 s |
| 200 KB | 7.73 s | 0.05 s |
| 700 KB | 97.5 s, "complete", exit 0 | 0.11 s |

`%w[` and ` %(` do the same. A file may have 2 MiB, which by this growth is some 14 minutes. The clock of 120 seconds a file (`lib.rs`, `FILE_SECONDS`) is not looked at in this loop.

**Cause:** each sign that does not close is searched to the end of the line, and the next one again.
**Fix:** remember per closing sign up to where none closes, as `dead` does for the other delimiters in the same function; and `clock::tick` in the loop. Not built.

### V-4, low, older: `#` in a regular expression of Ruby before a wrapped call on its line

`r = /[#]/; h = OpenSSL::Digest.new( # x` with `'md5')` on the next line: nothing in all three. Also `?#`. On a line of its own, or with the call on one line, it is found.

### Smaller

A call with more than 32 lines of comment between its parts is not found, as before (limit of `code.rs:17`).

## Not checked

The held-out and independent corpus, sign-off files, Windows, `scripts/verify.sh`, the test suite. No suggested fix was built.
