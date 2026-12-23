# U2-adv: adversary (G-SEC), crates/aegisq-discovery/src/ast/** through `aegisq scan`

Method: black-box runs of `bin/aegisq-all`, plus reading. An AI review. Reproducers stay in `work/U2-adv/{a,b,c,d,e,f,h,k}`.

## Read
Lines are those actually displayed and read. Where a range is given, the rest of the file (mostly tests) was not read.

| File | SHA-256 | Lines read |
|---|---|---|
| ast/mod.rs | 238077a7676cc63a1c752da561777b9b04cebcbde0d0be4f558d2b7914fb4b2a | 1-935 and the end of 1135 |
| ast/python.rs | 1df8417a9490ba50b692f75fbf8706ef97e097f5e0853b876424a49ee6312829 | all 134 |
| ast/java.rs | 1b5e7a0449c5e632b15a66c99891e4622f98ddbb0d6b262a1d6fece19ab2fb79 | all 73 |
| ast/go.rs | 93e2480d98f4c5467a14a8136e687e55dad4369fb222d3294b6ce8fd420612de | all 87 |
| ast/typescript.rs | 4d16780031cf1b62fcea98f036c9080cfc78a9a1366d89ed68f7dcecdc79d89b | all 407 |
| ast/csharp.rs | e29585e2d26b3df7e43c21fb8f3c1ac6aa5656553d8a8ba8f67c0f830d065b11 | 1-330 of 479 |
| ast/rust.rs | cfa9478cd14b724ca84efef07ce1b76d404f47621748152f40d3b31d262f6ddb | 1-340 and the end of 550 |
| ast/wrappers.rs | 4e0e0094ca6bab008f8d5764dff6be514c64c5d19fa4cd379ed24b21b69c69a6 | 1-680 of 860 |

Also read: source.rs, source/dynamic.rs, docs/SEMANTIC_DISCOVERY_SPEC.md, and parts of lib.rs, core finding.rs, THREAT_MODEL and COMPLETENESS_MATRIX.

## Verdicts
| Path | Verdict | Reason |
|---|---|---|
| ast/mod.rs | CHANGES REQUESTED | U2-adv-3, 5, 7: multi-line rendering and constant resolution lose real calls |
| ast/python.rs | CHANGES REQUESTED | U2-adv-1: f-string code is inert |
| ast/typescript.rs | CHANGES REQUESTED | U2-adv-5: RSA-1024 option bag hidden by its neighbour |
| ast/java.rs | CHANGES REQUESTED | U2-adv-3 (`MessageDigest⏎.getInstance("MD5")`); low U2-adv-9 |
| ast/go.rs | NOT REVIEWED (attacked only) | only low U2-adv-7, 8 reach it; the attack brief is not a full review |
| ast/csharp.rs | NOT REVIEWED (not read in full) | low U2-adv-12 |
| ast/rust.rs | NOT REVIEWED (not read in full) | no break specific to it |
| ast/wrappers.rs | NOT REVIEWED (not read in full) | low U2-adv-10 |
| source.rs, source/dynamic.rs (consumers) | CHANGES REQUESTED | U2-adv-2, 4 |

## Findings
Every finding was reproduced with the binary. Every missed case gave `coverage.complete: true` unless stated.

### U2-adv-1 Code inside a Python f-string is never scanned (medium)
- Where: ast/python.rs:41 (`is_string`), ast/mod.rs pass 1 (`continue` on a string node).
- Input: `import hashlib` / `print(f'{hashlib.md5(b"x").hexdigest()}')` (runs, prints the MD5).
- Observed: 0 findings, `--fail-on low --fail-on-incomplete` exits 0. With `--no-syntax`: MD5, exit 1. Same for SHA-1 in a multi-line f-string and for t-strings.
- Expected: MD5, as for C# holes and JS `${}`.
- Fix: treat `string_start`/`string_content`/`string_end` as inert and walk `interpolation`; keep `string` for binding.

### U2-adv-2 A line that starts with a comment, or looks as if it does, is skipped even with a syntax tree (medium)
- Where: source.rs:690, source/dynamic.rs:222 (`lang.is_comment(trimmed)`).
- Inputs: `/* istanbul ignore next */ const h = crypto.createHash('md5')…` (runs). Same in Java, Go, Rust and C#. Also a JS line starting `* crypto.createHash('md5')` (multiplication), and a Python string continuation line `# b'; hashlib.md5(b'x')`.
- Observed: 0 findings, also with `--no-syntax`. No runtime-selection record either.
- Fix: with an `Analysis`, drop the prefix test; `is_inert` already decides. Without one, skip only past the closing `*/`.

### U2-adv-3 A method chain broken before the dot does not match "like its single-line form" (medium)
- Where: ast/mod.rs `render`, which inserts a space for every gap; the claim is at mod.rs lines 6-9.
- Inputs: `java.security.MessageDigest⏎.getInstance("MD5")` and `Cipher⏎.getInstance("DES")` (runs); Python `(hashlib⏎.md5(b'x'))` (runs); C# `RSA⏎.Create(1024)`, `MD5⏎.Create()`; JS `forge.pki.rsa⏎.generateKeyPair({ bits: 1024 })`.
- Observed: rendered as `hashlib .md5(`, so no qualified rule matches: 0 findings. This is common formatter output.
- Fix: no space before or after `.`, `?.`, `::` when the gap holds a line break.

### U2-adv-4 Secrets reach reports unredacted through notes and runtime-selection evidence (medium)
- Where: source.rs:674 (`r.value` in the note), source/dynamic.rs (evidence is the raw line cut at 200 characters).
- Input 1: `const SIGNING_KEY = '<stripe-style live key>';` then, elsewhere, `crypto.createHmac('sha256', SIGNING_KEY)`. The evidence says `[REDACTED]`; the note in JSON says `SIGNING_KEY = '<stripe-style live key>…AAAA'` in full. Same for a base64 key in Python, directly and through a wrapper.
- Input 2: `crypto.createHmac(process.env.ALG, 'sk_live_…')`: the full line is in JSON and SARIF `runtime_selections[].evidence`.
- A short secret (`'hunter2-prod'`) is also copied from its own line into the evidence of another line. `--no-syntax` gives none of the note leaks.
- Notes also keep control characters: ESC and OSC bytes from a constant are in the JSON note (JSON-escaped; no raw ESC was seen in text, Markdown, SARIF or CBOM).
- This makes T2 and invariant X-2 false for these two fields.
- Fix: pass both through `redact()`; better, substitute only values a rule captured, and never name the value of a key argument.

### U2-adv-5 A larger RSA key hides RSA-1024 beside it, only with syntax analysis (medium)
- Where: source.rs `scan_segment` / `LineState.families`, with option-bag `consumed` keys (ast/mod.rs) and resolved constants.
- Input 1: `makePair(⏎ { name: 'RSA-OAEP', modulusLength: 4096, hash: 'SHA-256' },⏎ { name: 'RSA-PSS', modulusLength: 1024, hash: 'SHA-256' },⏎)`: only RSA-4096 has a size. `--no-syntax` reports RSA-1024.
- Input 2: `BIG = 4096` / `k = pick(RSA.generate(BIG), RSA.generate(1024))`: only RSA-4096. `--no-syntax` reports RSA-1024.
- Fix: suppress by family only when the later result is less specific (no size), not when its size differs.

### U2-adv-6 createHash with a plain template literal gives neither a finding nor a record (medium)
- Where: source.rs `js.hash` (quotes only), source/dynamic.rs `is_literal` (a template without `${` is taken as a literal "the line rules read").
- Input: ``crypto.createHash(`md5`)`` (runs). Observed: nothing, in either mode. Expected: MD5, or at least a runtime-selection record.
- Fix: accept a backtick in the JS rules, and let `is_literal` say yes only for what they read.

### U2-adv-7 Reading a constant poisons it (low)
- Where: `poison_identifiers` on an assignment's whole left side and on whole parameter lists (python.rs, go.rs, java.rs, csharp.rs, rust.rs).
- Input: `BITS = 1024` / `seen[BITS] = True` / `RSA.generate(BITS)`; or `def show(b=BITS)`; Go `m[Bits] = 2`. Observed: nothing at all; without the middle line RSA-1024.
- Fix: poison only the names a target binds; skip subscripts, default values and annotations.

### U2-adv-8 Number forms and arithmetic (low)
- Go `rsa.GenerateKey(rand.Reader, 1_024)`, a `0x400` constant and Python `RSA.generate(1_024)`: nothing. `4096/4` is reported as RSA-4096, `512*2` as RSA-512. An unresolved Go size (`rsa.GenerateKey(r, n)`) gives nothing, not even RSA (matrix C17, open).
- Fix: normalise `_` and hex; reject a match followed by an operator; add an unsized Go rule.

### U2-adv-9 Line terminators and escapes the grammars do not know (low; deliberate evasion)
- `# note\rh = hashlib.md5(b'x')` (Python takes a lone CR as a newline; runs). Java `// note \u000a …getInstance("MD5")` (runs). Java `"a\u0022; …; String t=\u0022b"`. All: 0 findings.
- Fix: treat a lone CR as a line break before parsing; translate or flag `\u000a`, `\u0022`, `\u002a\u002f` in Java.

### U2-adv-10 The 256-candidate wrapper cap is silent (low)
- Where: wrappers.rs `MAX_CANDIDATES`.
- Input: a function with 256 `print(x)` lines before `def mk(bits): return RSA.generate(bits)` / `mk(1024)`. Observed: 0 findings, complete. Without the filler: RSA-1024.
- The comment documents the cap, but the spec's section 4 table, which says it lists every bound, does not, and its rule is that a hit bound leaves a trace.

### U2-adv-11 A source file with one NUL byte is a "binary" and the scan stays complete (low)
- Where: lib.rs:542, 758. Input: a `.js` file with a NUL in a comment and a live `createHash('md5')` (Node runs it). Observed: 0 findings, complete; one `binary` scope exclusion.
- Close to matrix C12 (open), which names only other encodings. Fix: a NUL in a file with a source extension is a coverage failure, or scan it.

### U2-adv-12 `#region` text is reported as live crypto (low, false positive)
- `#region MD5.Create()` in C# gives MD5. `#if false` code is reported too (arguable). Fix: make preprocessor label text inert.

### U2-adv-13 Prettier-style chains are counted twice (low)
- `crypto⏎.createHash('md5')⏎.update('a')` gives MD5 at lines 2 and 3; `--no-syntax` gives one.

### U2-adv-14 No cap on findings per file: time, memory and output grow with the input (low)
- 2 MiB of `{alg:'RS256'}\n`: 149 504 findings, 178 MB of JSON, 375 MB RSS, 11.5 s CPU (29.9 s wall). Five such files: 892 MB of JSON, 1.67 GB RSS, 49 s CPU. The growth is linear, so about 20 files should pass 6 GB (extrapolated, not run).
- Fix: cap findings per file, with a coverage failure when the cap is hit.

## Questions answered
- (a) Crash or hang: no crash, panic or stack overflow. All results are in "Considered and rejected". The 750 ms budget covers only syntax analysis; line rules then run without one.
  Single 2 MiB files (4 cores, load about 15, so wall time is inflated): 1 to 13.6 s wall, up to 6.7 s CPU without findings (`a\n` repeated).
  Directories of 50: 24 KB chains 40.4 s wall / 21.9 s CPU; 24 KB nested calls 41.3 / 20.9; 50 files of 2 MiB (Python imports and calls) did not finish in 60 s (one takes 3.8 s CPU, so about 190 s CPU expected). Linear, not a hang.
- (b) Budget overruns were always the failure `syntax-fallback`. Exceptions that read as complete: U2-adv-10 and 11. Parse errors (ERROR nodes) are never reported; no input was found where that alone hid a call.
- (c) U2-adv-1, 2, 3, 5, 6 with natural source; 7 to 11 with less natural source.
- (d) U2-adv-12 only.
- (e) U2-adv-4.

## Considered and rejected
- Deep nesting at 2 MiB, 24, 160 and 320 KB (64 KB: a few only): parentheses, brackets, braces, generics (Java, TS, Rust, C#), calls, unary operators, ternaries, arrows, functions, template literals, f-strings, C# interpolation, JSX, nested Rust comments, `(a)(b<` ambiguity. All returned, by fallback where slow.
- Long else-if chains, giant string concatenations (6 languages), method chains, 90 000 constants, 35 000 wrappers, one wrapper with 255 body calls: bounded.
- Expensive matching of rendered calls after the budget: not reached (at most 0.5 s CPU at the sizes tried).
- Hiding a call by confusing the lexer: 86 one-call variants (regex/division, HTML comments, JSX text with `//` and `/*`, U+2028, Python 3.12 f-strings, C# raw/verbatim strings and preprocessor lines, Rust lifetimes and raw strings, Go runes, Java text blocks). Missed only those in U2-adv-2 and 9, and a Java string template, a preview feature since withdrawn.
- Invalid UTF-8: scanned normally.
- Comment or string text as live crypto (docstrings, doc attributes, regexes, JSX text, resolved constants holding call text, unterminated strings): none, except U2-adv-12.
- Unterminated template or broken function before a call: still found.

## Not checked
- The unread test code listed above; memory errors inside the C parsers (no sanitizer or fuzzing run); builds without `ast`; notebooks and archive members; `--ai`; the `experimental-helpers` path on its own; Windows.
- Idle-machine timings: the machine was loaded throughout.
- C# and Rust samples were not compiled; the Go samples were not run.
