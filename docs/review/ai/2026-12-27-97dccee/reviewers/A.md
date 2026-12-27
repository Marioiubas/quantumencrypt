# Review A: reading of source code, MCP launchers, CBOMs of other tools

> AI review. No human reviewed anything recorded here.

Code 97dccee2a2c9 (new), compared with 22909f2eacc2 (old) and b6f67ba (base). All output below comes from the
release programs built with `experimental-ai`. S is the scratchpad; my files are in S/A.
## Verdicts

| Part | Verdict |
|---|---|
| `source/code.rs`, `lexical.rs`, `source.rs` (scan), `dynamic.rs` (scan), `without_comments_in_titles` | **changes requested** (A1, A2, A3) |
| `ai/mcp.rs` (gated) | **changes requested** (A7). npm and uv rules: no fault found |
| `aegisq-report/src/cbom_in.rs` (gated) | **changes requested** (A9) |

List A (before a long fuzz campaign): A1, A2, A3, A7, A9. List B: A4, A5, A6, A8, A10.
New faults: A1, A2, A6. Older faults (old and base do the same): A3, A4, A5, A7, A8, A9.
## Part 1: how source is read
### A1. Quadratic time: many comments on one line. HIGH, new, list A
`lexical.rs:1048` `is_label`, called for each comment by `Comments::strip` (l.1116).
Input: `/*a*/` repeated, on one line (`python3 -c "open('big.js','w').write('/*a*/'*390000+'\n')"`, 1.95 MB).
`aegisq scan big.js --no-syntax`: **new 34.0 s**, old 0.05 s, base 0.05 s, all exit 0. 0.4 / 0.8 / 1.6 MB: 1.4 / 5.5 / 23 s.
C, C++, Kotlin, PHP, Solidity need no flag (`.c`, 0.8 MB: 5.4 s; old 0.02 s).
Cause: the tests in `is_label` changed places. `!rest.contains('"')` now runs first and reads the rest of the line for
every comment; in old, `strip_prefix('#')` and the language came first.
Fix: `is_text_directive(lang, rest) && !rest.contains('"')`. Add a timing test of this shape.
### A2. Quadratic time: Ruby `%(` that is not closed. HIGH, new, list A
`lexical.rs:732` `percent_end`, called at l.624. Input: `%(` repeated on one line, `.rb`; also `%q(`, `a %w[`.
`aegisq scan p.rb`: 100 KB 2.6 s, 200 KB 10.5 s, 400 KB 40.7 s, 800 KB **166 s**, exit 0, "Coverage: complete".
Old and base: 0.05 s at 400 KB. By growth, a file of 2 MB takes over 15 minutes. It also runs past `FILE_SECONDS` (120 s,
`lib.rs:888`) without being given up, since no `tick` is in the loop.
Valid Ruby does it too: `x = <<E`, a line of 100,000 `%(`, `E` (`ruby -c`: Syntax OK): new 10.5 s, old 0.07 s.
Cause: each `%(` is searched to the end of the line, and that it does not close is not remembered (`dead` does this for others).
Fix: remember per opening sign up to where none closes, as for the other delimiters; call `clock::tick` in `texts`.
### A3. C#: a `#region` title with two `/*` hides the rest of the file. MEDIUM, older, list A
`lexical.rs:1063` `without_comments_in_titles` blanks only the last `/*` of a line (`last_block`, l.1372), though its comment says each.
`A.cs` (valid C#: the text of `#region` is free):
```csharp
class A {
    #region Copied from src/*.cs and lib/*.cs
    void F() {
        var h = System.Security.Cryptography.MD5.Create();
        var k = new RSACryptoServiceProvider(1024);
    }
    #endregion
    /* helpers */
    void G() { }
}
```
`aegisq scan DIR --fail-on low`: **new, old, base: 0 findings, "Coverage: complete for the declared scope", exit 0.**
With `--no-syntax`: MD5 and RSA-1024, exit 1 (all three). With one `/*` in the title: new exit 1, old and base exit 0, so the fix
of this round stops half-way. Cause: the first `/*` still opens a comment for the grammar, and both readings then trust the grammar.
Fix: blank every `/*` of such a line that has no `*/` after it (loop until none is left).
### A4. A continued line is not seen in a file with CRLF. LOW, older, list B (small fix)
`lexical.rs:605` `line_end` looks for a backslash directly before `\n`; with `\r\n` a `\r` stands between them.
```c
#include <openssl/evp.h>
const char *usage = "usage: hash [files]\n\
  reads src/*.c, but it won't read links\n";
const EVP_MD *pick(void) {
    return EVP_md5(/* don't change ( */
    );
}
```
With LF: new finds MD5 (line 5), old and base do not. The same file with CRLF (`gcc -fsyntax-only`: ok):
**new, old, base: no finding, exit 0** with `--fail-on low`. No loss against old. Fix: accept `\` + `\r\n` there.
### A5. Other well-formed files in which a call is missed. LOW, older, list B (wording)
`docs/SECURITY_ASSUMPTIONS.md` l.60 says a call can be missed **only** where the file is no valid code or over about 30 lines of
comments stand between. That is not so. Each of these is missed in new, old and base, and needs an odd literal **on the line** of
a call that is spread over lines or has a comment in it:
- JavaScript, `--no-syntax` only: `if (s) return /'/.test(s); return crypto.createHash( /* " */ 'md5');` (a regular expression after
  `return` or `)`). With the grammar it is found.
- C++: `auto s = R"(it's " /* )"; RSA_generate_key_ex(r, /* it's ( */` + newline + `1024, e, 0);` gives RSA without its size.
- Kotlin: two raw strings that end in a backslash around such a call. Ruby: `c = ?' ; c = ?" ; h = OpenSSL::Digest.new( # it's (` (and
  with `puts %(it's # " ) ;` before the call, or a regular expression with quotes).
Fix: correct the sentence ("for example"). More lexing would only extend coverage.
### A6. A comment-like line inside a string is now reported. LOW, new, list B
```php
<?php
$help = <<<'TXT'
Old example, do not use:
// $h = md5($x);
TXT;
```
New: MD5 at line 4. Old, base: none. The same in Kotlin raw strings, and with `--no-syntax` in Python, Go, Rust, C#, JavaScript.
The same line without `//` was always reported in these modes, so it is consistent, but the document names only `// see <?php …`.
With `--no-syntax`, a real comment after `` return /[`"]/ `` in JavaScript is reported too (9 of 600 files). Fix: say so in l.60.
### What held
- **Nothing lost against old.** 60,000 random files (11 languages, unbalanced quotes, comments, heredocs, CR, CRLF, non-ASCII), with
  and without the grammar: each finding of old is in new, or is the same with its size (`RSA` became `RSA-1024`). 7 exceptions:
  6 are text of a `#region` line, 1 stands after one in a file that is no valid C#. In the well-formed files below: none. No panic; no finding twice at one place.
- **Well-formed calls**: 3,857 + 4,080 generated files, 12 languages, LF, and CRLF with non-ASCII. Old misses hundreds of them, new only
  A3-A5. None on a wrong line. (Not faults: 254 Python files that my generator made invalid or a comment; 65 Solidity files with
  `ripemd160`, for which there is no rule.)
- **Calls in real comments**: 7,200 files, no report beyond A6.
- Offsets: by reading always at an ASCII sign; empty, NUL, lone CR, BOM, 6 KB lines of non-ASCII without a fault.
- Time: about 75 other shapes at 0.4-1.5 MB (nesting, short lines, lines near 2,000, heredocs, tags) are linear, at most 2.1 times old.
## Part 2: MCP launchers
### A7. `pipx run good@1.2.3` counts as the approved, pinned package; pipx runs a directory. MEDIUM, older, list A
`mcp.rs:1738` `pipx` uses `pypi_spec`, whose rule for `@` is uv's. `.mcp.json`:
```json
{"mcpServers": {
  "a": {"command": "pipx", "args": ["run", "good-a1@1.2.3"]},
  "b": {"command": "pipx", "args": ["run", "--spec", "good-a1@1.2.3", "good-a1"]}
}}
```
pipx 1.22.0 without uv on the PATH, in a directory that holds a directory `1.2.3`:
```
installing good-a1 from spec 'good-a1 @ file:///…/A/run/px/1.2.3'...
LOCAL DIRECTORY 1.2.3 RAN, not the registry package
```
(exit 0, both forms). Without that directory pipx fails; it never asks the registry for this form. pipx 1.7.1 refuses it, and pipx
with uv takes the registry's. AegisQ (`scan --ai`), new, old and base: `package good-a1, version 1.2.3, pinned true,
purl pkg:pypi/good-a1@1.2.3`, no note. `policy check` with `approved = false` denied and `good-a1` approved: 0 violations, **exit 0** in all.
POLICY.md l.230 names `@` with a version "for uv" only. Fix: read pipx's main package and `--spec` with `requirement`, as `--with` is.
### A8. npx prefers a copy in the project's `node_modules`. LOW, older, list B (document)
With `node_modules/good-a1` (version 1.2.3) in the project, `npx -y good-a1@1.2.3` ran that copy and not the registry's. AegisQ calls it
pinned and approved. `NOTE_CWD` says this for a set `cwd` only, and I found it in no document. Whoever can write the tree can do more, so a sentence is enough.
### What held
- **npm**: 24 forms after `@` (versions, ranges, tags, spaces, archives) run with npx 10.9.9 and bunx 1.4.5 beside directories of the same
  name: each form that `npm_version` accepts went to the registry. `npm_archive` and the rest match `npm-package-arg` by reading.
- **uv** 0.11.32: each form that `exact_pep440` accepts went to the registry, also with `--from` and `--with`; `good@evil` ran the directory, and AegisQ refuses it.
- Genuine versions refused after `@` (info, safe side): `1.2.3RC1`, `1.2.3-1`, `v1.2.3`, `1!1.2`, `1.2.3c1`, `1.2.3+a_b`.
- Secrets in names, URLs, arguments, `env`, headers, extras and digests: none reached JSON, text or a warning.
## Part 3: CBOMs of other tools
### A9. The name of a key is dropped when its OID is not known. MEDIUM, older, list A
`cbom_in.rs`, `own_algorithm_of_key` (l.915): `if !recognised || own.status == Unknown { return None; }`.
`cnsa_with.json`:
```json
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
 {"type":"cryptographic-asset","bom-ref":"k","name":"ML-KEM-512","cryptoProperties":{"assetType":"related-crypto-material",
  "relatedCryptoMaterialProperties":{"type":"public-key","algorithmRef":"m1024"},"oid":"1.3.6.1.4.1.22554.5.6.1"},
  "evidence":{"occurrences":[{"location":"a.key","line":1}]}},
 {"type":"cryptographic-asset","bom-ref":"m1024","name":"ML-KEM-1024","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"kem"}}}]}
```
`aegisq policy check --policy examples/policies/cnsa-2.0.toml --as-of 2036-01-01 cnsa_with.json`: **0 violations, exit 0** in new, old and base.
Without the `oid`: 1 violation, exit 1 in new and old (base: 0). Without the `algorithmRef` the name is matched in spite of the OID.
A rule on `ML-KEM-512` or `ML-DSA-44` is missed in the same way beside each reference that resolves (RSA, hybrid, AES, a library, another key).
`STABILITY.md` l.170-175 promises the second finding. RSA-1024 and Ed25519 are not affected.
Cause: the unknown OID makes the status `unknown`, which the condition takes for "says nothing", though the name was recognised.
Fix: drop the status test where the name was recognised; the finding then has the status `unknown`, as for a key without a reference.
### A10. The added `unknown` finding can fail a gate on a sound pair. INFO, new, documented, no change asked
A key `ML-KEM-768` that refers to `X25519MLKEM768` now has a second finding, `unknown`. STABILITY.md says so (A-2). A rule that denies `unknown` fails on it.
### What held
- 19 names x 13 references x OID and size (988 combinations), old against new: no violation of old is missing in new. A name removes only
  `quantum-vulnerable`, where `classically-broken` takes its place (documented). Each CBOM against itself: no change, exit 0.
- Round trip of AegisQ's own output (5 trees, up to 3,999 findings; JSON and CBOM in each direction; CBOMs written by old): nothing new, resolved or worse, exit 0.
- `value`: a marker as the value, and every field in turn replaced by text, list or object that holds it: no error text quotes it.
## Read
- `source/code.rs` whole; `lexical.rs` 1-135, 580-1615; `source.rs` 35-65, 1240-1315, 1440-1922; `dynamic.rs` 425-560; `lib.rs` 876-960, 1185-1330;
  `ast/mod.rs` 146-190; all their changes against old.
- `mcp.rs` 1-2924 (all but the tests); `cbom_in.rs` whole.
## Not read or not checked
- `lexical.rs` 135-580 (inside of the lexer) beyond its changes; the tests of `mcp.rs` beyond the changed ones; `endpoint.rs`, `credentials.rs`, `untrusted.rs`.
- Scala, Groovy and TypeScript only with edge files, not in the generated sets. Real repositories were not scanned as a corpus.
- pnpm, yarn, docker and podman were read in the code and not run. The proposed fixes were not built.
