# Review R: `untrusted.rs` as a whole; `Call::merge` and the C# `#if` readings

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.
>
> The report as R wrote it, before the lead weighed it. The scripts that it names are not in the repository.  Its B-1 is part of B-42 in the summary, B-2 is B-43, B-3 is B-44, B-4 to B-6 are B-45.

Version: f087e3f14ce0 ("new"), compared with c25981670c28 ("c259") and ace308acb415 ("ace3").
`untrusted.rs` SHA-256 `9dccd3d2e7623e690424e5fe9cee7096218faa50b8313eba72fe955e7de254d2`, checked before and after.

**Result: nothing found that needs a code change before the campaign (A is empty). Six points of low or info severity for the list of limits (B).**

## What was read
- `crates/aegisq-core/src/untrusted.rs`: lines 1-6685, all, in order, in 16 pieces, none cut off.
- Diffs c259 -> new and ace3 -> new of that file; the lines removed since 540d041, a05e150 and 876d2dd.
- `source/dynamic.rs`: about lines 255-610 (with `Call::merge` and `scan`), not the whole file. `source/code.rs`: lines 25-592 (`branches`, `skips_in`, `Combinations`, `lack`, `pair`, `choices`).

## What was run (all secrets made up)
| Check | Amount | Result |
|---|---|---|
| Generated texts (escapes x quotes x names x joins x formats), new against c259 and ace3 | 240,000 texts (4 seeds), `redact` | see question 1 |
| The same, `ctx` | 180,000 texts (3 seeds) | same classes, by counts only |
| `h fuzz`, new | 120,000 generated + 12,000 mutated texts (cut or broken escapes, multi-byte and invisible signs) | no panic, no failed assertion |
| Pairs: a text plain and escaped, where the plain one is masked | seeds 5 and 6, 32,582 + 32,588 pairs, three versions | escaped form shows the secret: new 13 + 9, c259 20 + 12, ace3 65 + 34 |
| Lines of real source code (`crates/`, cargo registry), masking of the three versions | 300,000 | no difference between the versions |
| Lines with escapes from installed packages, new against c259 | 3,446 | 2 differences: `";` after a byte string with an escaped `'` is hidden too (documented) |
| Time at doubled sizes, about 80 repeated patterns, `mask` and `ctx`, 60 -> 120 KB (240 KB if suspicious) | new, c259, ace3 | no growth with the square |
| One-line Python files with 2,500 to 20,000 calls, `scan` | new | 0.12 -> 0.29 s and 0.53 -> 0.96 s |
| C# generator: each allowed combination of the `#if` parts written out as a file without directives, then compared | new: 1,100 cases with syntax analysis and 800 with `--no-syntax` (seeds 1-3), then 300 (seed 11, syntax only) and 500 in both modes (seeds 21, 22) | 0 missed |
| The same as a control | c259 `--no-syntax`, 400 cases: 261 missed; ace3 with syntax, 80 cases: 4 missed | the check does find the old fault |

## Answers
1. **Shown now but masked before?** Yes, in one narrow class each, both only with a format that a secret happens to spell (B-1, B-2). In 240,000 texts the secret is shown more than in c259 70 times: all have `%20s.%21s`. Against ace3 it is 171 times: 99 `%20s$`, 71 `%20s.%21s`, 1 other (B-2). The opposite (more hidden than before) is more frequent, from the removal of the `plain_literals` end. By reading, no rule of 540d041, a05e150 or 876d2dd was lost: the removed lines have a replacement.
2. **Part of a secret after a format or an escaped sign?** Yes, in made-up forms only: B-1, B-3, and the written limit on an escaped quotation mark (`tiger%27lily`).
3. **Text masked that a user needs?** Versions, Go pseudo-versions, paths, addresses, MAC-like fingerprints and formats with `%` stay (30 inputs, new; no difference to ace3 there). `sha256:<64 hex>` and a commit id of 40 digits are masked by plain `redact`; ace3 does the same, so not new. After an escaped quotation mark of the other kind the rest of the line is hidden, also `md5(x)`: written down. The finding itself keeps its algorithm.
4. **Places carried back:** correct by reading for a start or end before, in, at and after an escape, in both readings; always on a character boundary. The fuzz mode agrees.
5. **Square time:** none found. Loops are bounded by constants or by caches. `ctx` on `(` + line end, 60 -> 120 KB of lines: 1.3 -> 2.2 s in a quiet run (c259 and ace3 about 1.1 -> 2.1 s; timings under load vary by up to a factor of two).
6. **Do the limits say what the code does?** Yes for each sentence about escapes and formats that was tried (54 inputs). Two are less exact than they could be: B-5, B-6.
7. **Panics:** none found by reading slices, indices and arithmetic, nor by running.

### `Call::merge`, `skips_in`, `lack`
- `(Fixed, Unread)` comes first and `Unread` then wins in either order. `Unread` is set only for readings of the parts of a C# file with directives, so no other language can get it.
- The claim holds in all generated cases, with syntax analysis and with `--no-syntax`. Where syntax analysis gives up (2 files with 400,000 brackets, and 2 with 80,000 `<`; 2 of the 4 fell back to line rules) the call with 11 parts is reported as chosen at run time and the one with two parts is not.
- Python, JavaScript, Java and C samples: calls read in full get no note, a call with a variable does; same as c259. SARIF of `/usr/lib/python3` and of the cargo registry: no difference between new and c259 (registry compared with syntax analysis; the `--no-syntax` run there was not looked at).
- In C# the note is also given where every combination has a fixed name but there are too many to read (13 of 300 cases): that is the written limit.

## Findings

### A. Needs a code change before the campaign
None.

### B. Can be written down as a limit
**B-1 (low).** `untrusted.rs:767-772` (`ends_format`). After a format and a sign, `%21s` counts as a second format if no letter or digit follows.
Input `--password%20s.%21s!lver-moon` -> new, c259 and ace3 all show it whole. Expected: masked. Not new.
The secret must begin with `s`, `d`, `x` or `u`, then `.`, `!`, one more such letter and a sign. No code change advised.

**B-2 (low).** Same place, NEW in rare forms.
- `password%20%20s.%21shunter2lily` -> new shows it; c259 and ace3 give `password%20[REDACTED]`. Decoded it is `password  s.!shunter2lily` with two blanks, which all three show when it is written plainly. With one blank, new masks it and both older versions show it.
- `password%20%20s$hunter2lily` -> new and c259 show it; ace3 masks it. Same reason.
- `login(api%5Fke%79 => tig%65rl%69%6C%79%20u"hu%6E%74er2lil%79", 2048)` -> new and c259 show it; ace3 masks the first word. The plain text is shown by all three.
In each case the escaped text is now treated like the plain one. With `=`, `:` or quotation marks (`password%3D%20s.%21hunter2lily`, `"password": "%20s$hunter2lily"`) it is masked.

**B-3 (low).** `untrusted.rs:700` (`+` is read as `/`). A short value that begins with an escaped `+` is taken for a path.
`--password%20%2BtigerLily9x` -> shown by all three; `--password +tigerLily9x` -> masked by all three. The same for `secretKey(%22%2Btiger%2Flily%2B9%22)`. Not new. A longer random value (`%2BtigerLily9xQw7Zk2Lm`) is masked, and so is one after `%3D`. Add to the sentence about "an option with a path": also a value whose first sign is `%2B`.

**B-4 (info).** `untrusted.rs:748`. `%3D` with a blank on both sides is read as a format of numbers, though a format has a small `d`.
`password %3D tigerlily9` -> shown by all three; `password%20%3D%20tigerlily9` -> masked. Mixed plain blanks and escaped `=` are unusual. Not new.

**B-5 (info).** Escapes that are not decoded and not named in the limits: `\u{22}` and `\u{3d}` (`password\u{3d}tigerlily9` is shown). Checked on new only. The limits name octal and HTML only.

**B-6 (info).** "if a sign like `$` follows it": of the signs tried, `$` and `@` right before the closing mark hide the arguments; `#`, `!`, `%s$`, and `$` with a blank or `\n` after it do not. The sentence is true for its example.

## Not checked
- The other rows of `ctx` were compared by class counts, not line by line; seed 4 was not run in `ctx`.
- The rest of `dynamic.rs` and `code.rs`; other changed files; the sources named as off limits.
- A long fuzz run with coverage guidance. The number of texts above is small beside the planned campaign.
- The timing patterns are my own choice; a pattern that nobody thought of is not excluded.

Scripts and inputs: `gen.py`, `cmp.py`, `cls.py`, `twin.py`, `time.py`, `csfuzz.py`, `a.txt`, `b.txt`, `keep.txt` in this directory.
