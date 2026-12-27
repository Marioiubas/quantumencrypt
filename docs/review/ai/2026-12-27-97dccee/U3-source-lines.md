# U3: how source is read (no gate)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `97dccee2a2c90303b4ee8993548f062bebf993a1e3f2fd49a5ef43bdd372f68e` ("new"), compared with `22909f2` ("old") and `b6f67ba` ("base"). Reports: [A](reviewers/A.md), [X](reviewers/X.md) (adversary), [V](reviewers/V.md) (lead). Results are given as new / old / base. No suggested fix was built.

## Verdict

| Path (no gate) | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-discovery/src/source/code.rs` | `c6eb687bc962186d7ada476ff6b8f38cb261eed12f189dfb29eb2c6f7fe13e1f` | approve the content as read |
| `crates/aegisq-discovery/src/source/lexical.rs` | `6b983f62cfdf19d814a52f446691084e21ef6032df77ab2b3b2031e5a11fb64e` | **changes requested** |
| `crates/aegisq-discovery/src/source.rs` | `c737236e6a6a1f5e54fd81926a5d3bf5497c5ad978800bf49c9b41f2e105b152` | no fault of its own found; the scan part only |
| `crates/aegisq-discovery/src/source/dynamic.rs` | `ef7748cf1335ecfe01484681ca0b6af89f23e2b55ff140d257e934d004d9eb57` | no fault of its own found; the scan part only |
| `crates/aegisq-discovery/src/lib.rs` | `c8b9846bdb8fbf284352975e3b6417139dd3435788d7f22f6187e0db1821da3f` | one changed line and its surroundings only |

## Read and checked

A read `code.rs` whole, `lexical.rs` 1-135 and 580-1615, and the scan in `source.rs` and `dynamic.rs`. X read what its attacks led to. The lead read the difference and `code.rs`. Not read: the inside of the lexer (`lexical.rs` 135-580) beyond its changes.

**First claim, nothing that old found is lost: held.** A ran 60,000 random files, X about 43,000 generated and 12,000 mutated ones, the lead 12,000. What old had and new has not stood in comments, in the text of a `#region`, or in files that are not valid code, or is the same finding with its size. No panic, no doubled finding, no line that old did not give.

**Second claim, a call in a well-formed file is found whatever comments and page text stand around it: does not hold as worded.** It held in all PHP tried. S-1 and the entries of list A2 and B below are exceptions, all older. The new sentence in `docs/SECURITY_ASSUMPTIONS.md:60`, that a call is missed only in invalid code or over about 30 lines of comments, is therefore wrong.

**Time: three new faults.**

## List A

### T-1 (A1 = P1), medium, **new**: many comments on one line take time with the square of their number
`lexical.rs:1048` (`is_label`). `/**/ ` repeated in a `.c` or `.php` file; other languages with `--no-syntax`.

| Input | new | old |
|---|---|---|
| `/*a*/`, C, 0.5 MB (lead) | 2.1 s | 0.02 s |
| the same, 1 MB (lead) | 8.3 s | 0.03 s |
| `/**/ `, C, 2 MB (X) | 35.4 s | 0.05 s |

**Cause:** two tests changed places. `!rest.contains('"')` now runs first and reads the rest of the line for each comment, in every language.
**Fix:** ask `is_text_directive` first.

### T-2 (A2 = P2 = V-3), high, **new**: `%q(` in Ruby that does not close
`lexical.rs:732` (`percent_end`), called at `:624`. `%q(`, `%w[` or `%(` repeated on one line: 200 KB 7.7 s, 700 KB 97.5 s, old 0.1 s (lead); `%(`, 800 KB, 166 s (A). The scan then says "complete" with exit 0. It went past the limit of 120 seconds a file, because `texts` does not look at the clock. By this growth a file of 2 MiB takes over a quarter of an hour. Valid Ruby does it too, with such a line in a heredoc.

**Cause:** each sign that does not close is searched to the end of the line, and that is not remembered.
**Fix:** remember it, as `dead` does for the other delimiters; call `clock::tick` in `texts`.

### T-3 (P3), high, **new in what reaches it**: a run of `$@` in C#
`lexical.rs:673`. `$@` repeated on one line, `--no-syntax`: 100 KB 3.2 s, old 0.06 s; 200 KB 13.1 s (X). In the default mode a line of 1 MB did not end in 40 s (lead) or 60 s (X), old 0.95 s. Why only at that size was not traced.

**Cause:** the run is counted again from each of its characters. The loop is older: with a `using` line old takes 3.6 s for 100 KB too. New runs it for every file, and twice where there are imports.
**Fix:** skip the whole run where no quote follows it.

### S-1 (A3 = V-1), medium, older: `/*` in a directive of C# hides the code up to the next `*/`
`lexical.rs:1062` (`without_comments_in_titles`), `:1053`, `:1372`. Default mode only:

```csharp
class A {
    #region Copied from src/*.cs and lib/*.cs
    void F() { var h = System.Security.Cryptography.MD5.Create(); }
    #endregion
    /* helpers */
}
```

Nothing in all three, "complete", exit 0 with `--fail-on low`. `--no-syntax` finds it. The same after a first line `#define X // see src/*.cs`, and for `#undef`, `#error a/*b and c/*d`. With one sign in a `#region` new is right.

**Cause:** the grammar takes the sign for a comment. The fix of this candidate blanks only the last one of a line, and only for seven words, without `define` and `undef`.
**Fix:** blank every such sign on a line of a directive.
**Why list A:** as A-6 of the last review: valid code, a known call on one line, and "complete".

## A2: small, best done in the same candidate

- **S-2 (V-2 = S1), low, older:** a text block of Java that begins with an open `/*` does the same as S-1. X calls it medium and puts it on list A. The lead calls it low, because the sign must be the first thing in the text and stay open.
- **S-3 (S7), low, older:** Ruby `#{Digest::MD5.hexdigest(x)}` at the start of a line in a heredoc or string is taken for a comment. This is ordinary Ruby. Both modes.
- **S-4 (A4 = S4), low, older:** `line_end` (`lexical.rs:605`) does not see a continued line in a file with CRLF: a C file whose call is found with LF gives nothing with CRLF.
- **The sentence in `SECURITY_ASSUMPTIONS.md:60`** (A5).

## List B

All low and older, but for the last.

- X S2: Python, `hashlib.\` and `new(` and the arguments on three lines, default mode. X S3: `/* src/*.groovy */` in Groovy counts as nested. X S5: `#ifdef` between the name and the bracket in C. X S6 and V-4: a regular expression with `#`, `?#`, or text with `('` before a wrapped call in Ruby. X S8: `#error {…}` in a C# string. A5: a regular expression after `return` in JavaScript with `--no-syntax`, raw strings of C++ and Kotlin.
- **A6 = F1, new:** a line in a string over several lines that starts with `//` or `#` is now reported, in PHP and Kotlin and with `--no-syntax` in others. It matches how other lines of strings are treated.
