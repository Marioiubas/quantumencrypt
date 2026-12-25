# V2: syntax analysis and the source rules behind it

This is an AI review. The author and the reviewers may share blind spots. Phase 1 below was written before the old report was opened.

Code: commit 98982a7, compared with 4cfb921. Binaries: `aegisq-6` (new) and `aegisq-pin` (previous).

## Files and verdicts

| File (crates/aegisq-discovery/src/) | SHA-256 | Verdict |
|---|---|---|
| ast/mod.rs | 7338efd44088da833024f7b5b2d6b1b16aa00689fc3b723e26f3a858c7f00bb9 | changes requested (V2-4) |
| ast/java.rs | 9650b6eaf6264deaa98fc71f193413b75e34279a7be13ef8656f61cfb92e1862 | changes requested (V2-3) |
| ast/python.rs | 7ec487810af9d5aafd52246503e7965b6923e3a79d63b8869e7291afdab55aeb | approved |
| ast/go.rs | 0b74d01c0453650593ef0a7e289b4daa3e145836381c0a32e700a4297fa4f4dd | approved |
| ast/typescript.rs | c23bf9d9e424f557c22323b3061d37c83e20f741cca26d865b1bb249aca225b1 | approved |
| ast/csharp.rs | d225dfc133264fad6ee3ffdd3d782dc3a45728fe2544fc928ff2ce1b6b177460 | approved (V2-12 is low) |
| ast/rust.rs | f5abb2f8b579eec4182d82bd184793c616641257d67a80084784a9d786853553 | approved (V2-13 is low) |
| ast/wrappers.rs | 12ff28dc8fbba939e31d653a2021c59254cc54a49970af0d1c6f91895dc67b1d | approved |

Read but not gated. All findings of medium in them stand against the unit, not against the files above:

| File | SHA-256 | Findings of medium |
|---|---|---|
| source.rs | 7027b53260df3a734430e5c41e5c8cf284991092a0fcb8bcd8208edf06d3ffed | V2-2, V2-8 |
| source/imports.rs | f8945003cc2debbeb647e47b5b00082791a79fa137068bc8dcfeda90f51c9013 | V2-1, V2-5, V2-6, V2-7 |
| source/lexical.rs | bdb22153ad8322b40004163c59e21bb8fc38c3bb00163428b631f696199fa541 | none |
| source/versions.rs | 54a61e1599f2d4e0d02c87798be393c2706be5c2af0678713ec79cdb027a3efc | none |
| source/dynamic.rs | 7cb8d620fc31c36eb8b53b63a46282675b522102eb3b4fe9a7bd984497faea3e | none |

**Read:** every changed line of the 13 files above in the diff from 4cfb921, and the vocab and helpers changes beside them. **Not read in full:** the unchanged parts of these files, so an "approved" covers the changes and what the experiments reached, not a full reading of old code.

## Phase 1 findings

Command for all: `aegisq-6 scan -f json FILE`. "Silent" means no finding, no `runtime_selections` entry, `coverage.complete: true`, exit 0. Results marked "gate" were also run with `--fail-on high`.

| Id | Severity | Place | New since 4cfb921? |
|---|---|---|---|
| V2-1 | medium | source/imports.rs:295 (`PY_HEAD`), 403; also 296-298 | **new** |
| V2-2 | medium | source.rs:134 (`args!`), rules `py.pycryptodome.aes*` | **new** for a parenthesis in a string; older for deep nesting |
| V2-3 | medium | ast/java.rs:22 and 121 | **new** |
| V2-4 | medium | ast/mod.rs:1222 (`respelled`) | **new** |
| V2-5 | medium | source/imports.rs, `render` and `statement_lines` (155, 379) | **new** |
| V2-6 | medium | source/imports.rs, `add_name` (last import wins) | older |
| V2-7 | medium | source/imports.rs:308 (`JS_NAMED`) | older |
| V2-8 | medium | source.rs, Go and JVM rules | older |
| V2-9 | low | source.rs:806 (`calls_bare_function`) | new rule, incomplete |
| V2-10 | low | source/dynamic.rs patterns | older |
| V2-11 | low | ast/mod.rs `Scopes::sees` | new, deliberate |
| V2-12 | low | ast/csharp.rs `created_type` | new feature, incomplete |
| V2-13 | low | ast/rust.rs `only_reads` | new, deliberate |

### V2-1 An import in a Python comment replaces the real one (medium, new)
```python
from hashlib import md5  # old: from oldlib import md5
x = md5(b)
```
New: nothing, silent. Previous: MD5, line 2. Gate: exit 0 now, 1 before. The same for `# compat: from oldlib import md5` on its own line and for `import hashlib as h  # TODO: import foo as h`.
Cause: `PY_HEAD` accepts an import after any `;` or `:`, comments included, and the last import of a name wins.
The new Go, Kotlin and C# readers also read block comments, and can turn a weak algorithm into a strong one: `import h "crypto/md5"`, then a `/* */` block holding a line `import h "crypto/sha256"`, then `h.New()` gives **SHA-256**. C# `using H = ...MD5;` with a commented `using H = ...SHA256;` gives SHA-256 too. (4cfb921 found nothing in these two.) Rust's block comment case is older. A Python docstring line `from oldlib import md5` after the real import is silent in both versions.
Fix: skip matches in inert ranges of the syntax tree, or in what `lexical` calls a comment or string.

### V2-2 A parenthesis in a string, or three nested calls, hides AES-ECB (medium)
```python
c = AES.new(b"Th1s(1sASecretK!", AES.MODE_ECB)                      # new: silent; previous: AES-ECB
c = AES.new(bytes.fromhex(str(os.environ.get("K"))), AES.MODE_ECB)  # silent in both
```
Gate on the first: exit 0 now, 1 before. With `AES.new(hashlib.sha256(str(get_key()).encode()).digest(), AES.MODE_ECB)` only SHA-256 is reported.
Cause: `args!()` balances parentheses without knowing strings, two levels deep inside the call. When it fails no fallback rule exists for `AES.new(`. `hmac.new(b"k(1", m, hashlib.md5)` degrades from HMAC-MD5 to MD5 plus HMAC, so it is not silent.
Fix: blank string contents before matching, take one more level, and add an unsized fallback rule `AES.new(` (which would also cover `AES.new(k, mode)`, silent today).

### V2-3 Java comments and strings unbind constants (medium, new)
```java
class A {
 // ---- (settings)
 static final String ALG = "DES/ECB/PKCS5Padding";
 void f() throws Exception { Cipher c = Cipher.getInstance(ALG); }
}
```
New: no finding, only a runtime selection. Previous: DES. Gate: exit 0 now, 1 before. The same with the string `"select * from t where lower(ALG) = ?"`, and `/** Key size n(BITS) = 1024. */` turns RSA-1024 into RSA of unknown size.
Cause: `parenthesised_targets` runs over the raw file text. `--` before `(` in a comment is read as a decrement and every name up to the next `;` is poisoned; `(X) =` in any comment or string poisons X. If no `;` follows within 256 bytes, **all** constants of the file are dropped, and wrapper following with them.
Fix: pass the sorted inert ranges and skip them.

### V2-4 `\u{` without a closing brace takes quadratic time (medium, new)
`x = "` + `\u{` repeated + `";` and a `createHash("md5")` line:

| Size | new | previous |
|---|---|---|
| 249 kB | 1.0 s | 0.2 s |
| 498 kB | 3.5 s | 0.1 s |
| 999 kB | 11.8 s (9.6 s on a second run) | 0.1 s |
| 1.98 MB (under the 2 MiB file limit) | killed at 60 s | not run |

The same in a comment (8.0 s at 900 kB). The file also falls back to line rules.
Cause: `h.split('}').next()` looks to the end of the file for each escape, before the cheap `within(inert, at)` test, and `respelled` never looks at `PARSE_BUDGET`. The comment in lib.rs that the 750 ms budget is the mitigation is not true for this step. Hostile input only.
Fix: read at most 8 hex digits after `{`, and test `within` first.

### V2-5 Many imports on one line take quadratic time (medium, new)
Python: `from q import a;` 31 000 times, then `a;` 250 000 times, on one line, 996 kB: 10.5 s, no fallback; previous 0.9 s. Rust, `use q::a;` and `a;`: 486 kB 2.6 s, 990 kB 10.8 s; previous 0.5 s and 1.0 s. Hostile input only, and near the 10 s limit on this machine.
Cause (by reading; not profiled): `statement_lines` holds one range per statement of the line, and `render` walks all of them for each imported name.
Fix: the ranges are in order, so use `partition_point`.

### V2-6 The Python 2/3 import fallback hides MD5 (medium, older)
```python
try:
    from hashlib import md5
except ImportError:
    from md5 import new as md5
x = md5(b"a").hexdigest()
```
Silent in both versions. A common form in older code. Cause: the last import of a name wins. Fix: keep all imports of a name and match each reading, or prefer the one a rule knows.

### V2-7 Minified ES module imports are not read (medium, older)
`import{createHash as h}from"crypto";` then `h("md5");` is silent in both versions; with a space after `import` MD5 is found. Bundlers write the first form. Cause: `JS_NAMED` demands `\s+` after `import`. Fix: allow `\s*` before `{`.

### V2-8 Ordinary calls without a rule (medium, older)
All silent in both versions: Go `crypto.MD5.New()` and `crypto.SHA1.New()`; Java `DigestUtils.md5Hex(x)` (Commons Codec) and `Hashing.md5()` (Guava). Go `rsa.SignPKCS1v15(r, k, crypto.SHA1, d)` reports RSA but not SHA-1. I found no mention of these in the docs with a keyword search. Fix: add rules, or list them as limits.

### Low
- **V2-9** `::MD5(d, n, o)` and `::MD5_Init(&c)`, the C++ form for the global namespace, are silent: `ends_with("::")` is taken for a method. Test what stands before the `::`.
- **V2-10** `require("crypto").createHash(alg)` is not listed as a runtime selection, nor is `createHash(process.env.H || "md5")` written that way; `AES.new(k, mode)` neither.
- **V2-11** A Java constant used in an anonymous class, or in an inner class with a base, is no longer resolved: MD5 became a runtime selection (`new Runnable() { ... getInstance(ALG) ... }`), and `--fail-on high` passes. This follows the stated rule and stays visible, but `Runnable` is common.
- **V2-12** `RSACryptoServiceProvider r = c ? new(1024) : new(2048);` and `RC2CryptoServiceProvider G() => new();` in a record are silent. The module text says a target-typed `new` is rendered with the variable's or member's type.
- **V2-13** Any project macro that is given a constant (`my_log!("{}", BITS)`) unbinds it in the whole file: RSA-1024 becomes RSA of unknown size.
- Python methods with an unknown decorator (`@trace`) are no longer followed: MD5 became a runtime selection. Deliberate.

## What held
- **Crashes:** 15 600 mutated files (8 rounds of 1 950, seed fixed, with 2, 3 and 4-byte characters, open quotes, comments and escapes), each with and without syntax analysis. Exit 0 every time, no panic text in stderr or warnings.
- **Time:** globs in template and raw strings, regex literals with `/*`, open block comments, 100 000 target-typed `new()`, nested and chained calls, `hmac.New(` and `setEnabledProtocols(` repeated: all under 1.5 s below 1 MB.
- **Sizes:** comments, neighbouring calls and `4096 if strong else 1024` do not lend their number. Better than before: `rsa.GenerateKey(pick(rand.Reader, 4096), 1024)` gives 1024 (was 4096), and `{ modulusLength: 4096, ...o }` gives an unknown size.
- **New detection:** PyCryptodome hashes, `MD5_Init`, Go import aliases and `md5.New` as a value, C# target-typed `new`, TLS versions and cipher lists all worked on my inputs.

## Phase 2: old findings (U2b-1 to U2b-11)

I ran the original inputs or close variants on both versions.

| Old finding | Result | Checked with |
|---|---|---|
| U2b-1 space before the bracket | fixed | Java, JS, Rust, C#, Go, C, Kotlin, with spaces, comments and line breaks between the parts |
| U2b-2 time, quoted names in a string | fixed | 200 kB: 0.1 s (previous 10.1 s); 1.9 MB: 0.3 s (previous over 60 s) |
| U2b-3 time, imports | **partly; answer not accepted in full** | The original inputs are fast: 336 kB 0.2 s (previous 15.2 s), Rust tree 1.2 s (previous over 60 s). But the new import code brings its own quadratic step (V2-5), and so does the new name check (V2-4) |
| U2b-4 | third-party, withheld | Not run |
| U2b-5 value of another scope | fixed | Go and Python: size unknown, was 4096. Cost: V2-11 |
| U2b-6 Rust receiver | fixed | `&self`, `Self::make(self, ...)`, `self: Arc<Self>` all give 1024 |
| U2b-7 optional calls | fixed | `subtle?.digest`, `sha1?.create`, `createHash?.(...)` |
| U2b-8 C# target-typed `new` | fixed for declarations | V2-12 lists two forms that stay silent |
| U2b-9 size from a comment or string | fixed | Python and JS. Comments still decide constants and imports by another way: V2-1, V2-3 |
| U2b-10 more silent forms | **partly** | The original inputs are found. One nesting level more, or a `(` in a string, is silent (V2-2) |
| U2b-11 low items | fixed; the answer on `#if false` is accepted | Java `(bits) = 1024`, `#pragma` and `#region`, `arguments[0]`, a full-width letter |

### What the fixes broke
Each was found by the previous version and trips `--fail-on high` there, and passes now:

| Fix for | What it broke |
|---|---|
| U2b-10, `import a as b, c as d` after `;` or `:` | V2-1, imports read from comments |
| U2b-10, balanced arguments | V2-2, a `(` inside a string literal |
| U2b-11, Java target in brackets | V2-3, comments and strings unbind constants |
| U2b-5, scopes | V2-11, constants in anonymous classes |

Time: U2b-11 (other spellings) brought V2-4, and the U2b-10 import work brought V2-5.

## Not checked
- C and C++, PHP, Ruby and Solidity beyond a few calls; `experimental-helpers`; Windows and macOS.
- No sample was compiled or run. No unit test was run, and I did not judge the new tests in `tests/call_forms.rs`.
- The quadratic causes in V2-4 and V2-5 come from reading the code and from timing at two or more sizes, not from a profiler. The machine was shared, so times vary by about 20 %.

## Lead's check
The lead ran the medium findings again with both binaries. All are confirmed.
- V2-1, V2-2, V2-3 are regressions: `--fail-on high` gives exit 1 in the previous candidate and exit 0 now, each with "complete". The Go case of V2-1 reports SHA-256 for a program that uses MD5.
- V2-4: 12.7 s for 1 MB, 0.09 s before. V2-5: 9.9 s for 1 MB, 0.9 s before; on the limit between low and medium.
- V2-6, V2-7, V2-8 (`crypto.MD5.New()`, `DigestUtils.md5Hex`) are silent in both.

V2-1 to V2-3 need no hostile file. They should be fixed first.
