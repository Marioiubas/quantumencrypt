# U2-adv: adversary report for unit U2 (source syntax analysis)

Role: ADVERSARY, attack only. Pin 4cfb9218338a, release binary `bin/aegisq-pin`; `bin/aegisq-old` (6ee797e) for comparison.
Limits: reviewer and author are AI models, possibly of the same family. Old findings and other reports were not opened.

## 1. Files read

In full, with tests (SHA-256):

    5c88f36bf42cf34efb7d3735dd0e018376d4fc79c955b458bd161542d79a34b4  ast/mod.rs
    9c5a250e4f275c03bab0edecaed2c6c7774327a41c9b54c291c552cd82bfb8f6  ast/python.rs
    8b78a3c42f56bcccb25cc0d336951c9fa60f1bd12751a5bb1e215ff5d802fb6e  ast/java.rs
    04f16f14486e7b35a4f64f3d4cac22b218f6c61d0ac476dcfc39d7a730a0995a  ast/go.rs
    415f7578617d8b0d0baa0daada2487da42bf5fd39441349dee502f6566642be9  ast/typescript.rs
    82bfdb67174ba0010b1c85c7e55f24850fd07b40972c43b4bea922c764ed6055  ast/csharp.rs
    6bf1e3e12b4cfc6a9237406d3a7ab454e78fde5216180568e420ffa2cff544c8  ast/rust.rs
    504438cef73d186a8f0b0eebd786a0ac04d5c40e7deae48d0c952042a80a37d7  ast/wrappers.rs

Helpers: source/dynamic.rs, imports.rs, vocab.rs in full; source.rs, source/lexical.rs, source/helpers.rs in part (code, not all tests).

## 2. Verdict per gated path

| Path | Verdict | Because of |
|---|---|---|
| ast/mod.rs | changes requested | F2 (process abort), F4 (constants of another scope) |
| ast/csharp.rs | changes requested | F3 (rules), F5 (`new(…)`) |
| ast/rust.rs | changes requested | F3 (rules) |
| ast/typescript.rs | changes requested | F3 (rules), F8 |
| ast/python.rs, java.rs, go.rs | approved | no defect found in the file itself; their languages are hit by F2-F4 through mod.rs and source.rs |
| ast/wrappers.rs | approved | F9 (low) open |

## 3. Findings

**U2-adv-F1 (high): hang from one small file; new since 6ee797e.** source.rs:1005-1015 (`opens_literal`).
For each match the loop walks back over quotes and letters to the start of the literal, so a literal full of quoted names costs quadratic time. It runs after the parse budget and nothing bounds or reports it.

    python3 -c "print(\"x='\"+'\"EdDSA\"'*(N//7)+\"';\")" > a.js      # valid JavaScript (node)

| size | pin | old |
|---|---|---|
| 100 KB | 1.2 s | |
| 200 KB | 4.9 s | 0.08 s |
| 400 KB | 24 s | |
| 2 MB | killed after 120 s | |

At 200 KB the scan ends with `complete: true` and no fallback. Python source does the same. Expected: about 2 s (T5b). Fix: look up the start of the literal range (binary search), and accept only a prefix of a few bytes.

**U2-adv-F2 (high): one source file stops the scanner.** Withheld by the lead: the cause is in a third-party component, and the details go to the owner only. Effect: exit 134 and no report for the whole tree, so a gate fails closed.

**U2-adv-F3 (high): a space before `(` makes a call silent.** Rule tables in ast/csharp.rs, ast/rust.rs, ast/typescript.rs and source.rs (e.g. 190, 260, 319, 345, 398, 432).
The rules want `name(` with nothing between. A call on one line is not rendered, so nothing removes the space. This is the GNU style for Java and the Mono style for C#.

    MessageDigest md = MessageDigest.getInstance ("MD5");     // compiles and runs (javac)
    using (var md5 = MD5.Create ())        new RSACng (1024)        new HMACMD5 (key)
    crypto.createHash ('md5')              hashlib.new ("md5", b)   des.NewCipher (k)
    Rsa::generate (1024)                   MessageDigest::md5 ()

Each: 0 findings, no runtime-selection record, `complete: true`. A space around the dot does the same (`hashlib . md5(b)`). The same calls are found when broken after `(`, because they are then rendered. Not in the table of silent bounds (SEMANTIC_DISCOVERY_SPEC section 4). Old: same for the Java and Python cases. Fix: render each call whose source has space or a comment between callee and `(`, or allow `\s*` in the rules.

**U2-adv-F4 (medium): a constant of another scope names a safer key size or digest.** ast/mod.rs (`Bindings`, `lookup`; one table per file).
A local constant is used for a name that this function takes from elsewhere (same package, base class, `import *`).

    // a.go                                                    // b.go
    func strong() { keyBits := 4096; fmt.Println(keyBits) }    const keyBits = 1024
    func main() { k, _ := rsa.GenerateKey(rand.Reader, keyBits) }

`go vet` passes; the program prints 1024; the report says RSA-4096. Python with `from config import *` (`ALG="md5"`) and a local `ALG = "sha256"` in another function: runs md5, reported SHA-256. Also reproduced (scan only) for a Java or C# inherited field, a Java nested class, a Python class attribute, Rust `use cfg::*`, and block-scoped JS. The spec says "same file, flow-insensitive", but not that a value can come from a scope the call cannot see. Fix: keep the scope of a binding, and resolve only if it encloses the use.

**U2-adv-F5 (medium): C# target-typed `new(…)` is silent.** ast/csharp.rs:4-6.
The header says it "is left to line rules", but no line rule matches it: `RSACryptoServiceProvider r = new(1024);`, `HMACMD5 h = new(key);`, `MD5CryptoServiceProvider m = new();` give nothing, scan complete. Common since C# 9. Fix: render it with the declared type, or list it as a limit.

**U2-adv-F6 (medium): more common forms are silent, scan complete.**
- `AES.new(key.encode("utf-8"), AES.MODE_ECB)`: the `[^)]*` in source.rs:236-237 stops at the inner `)`. `AES.new(key, AES.MODE_ECB)` is found.
- Go renamed import: `import md "crypto/md5"` … `md.Sum(b)` (vetted and run). source/imports.rs:30-31 says Go, Java and C# "need no table"; renames, Go dot imports, C# `using H = …` and `using static` refute that.
- Python `import os as o, hashlib as h`, `import sys; from hashlib import md5`, `try: from hashlib import md5`.
- Rust `Md5::default()`; Go `newHMAC(md5.New, b)` (function value).

**U2-adv-F7 (medium): quadratic time outside the budget, not reported; also in old.**
`Imports::read` (source/imports.rs): `"from a import (\n"` repeated, Python: 100 KB 1.1 s, 200 KB 4.1 s, 400 KB over 15 s, 2 MB killed after 120 s. `rust_tree` with a long path and many names: 200 KB 9 s, 400 KB over 15 s.
`dynamic::scan` calling `lexical::in_quotes` for each match on a long line (PHP, C, Kotlin): 200 KB 3.7-6 s; 400 KB 13.7 s (C), over 15 s (PHP, Kotlin). Those that finish say `complete: true`. A 2 MB C# file of `<` lines takes 4.3 s, `complete: true`, against the 2 s of T5b. The test `many_imports_are_read_in_linear_time` covers only the easy shape. Fix: bound the statement length and path, keep the quote state per line, and put one time limit per file around everything, counted when hit.

**U2-adv-F8 (medium): comment or string text sets the key size.** source.rs:157, ast/typescript.rs:80.
Only the start of a match is checked for comments and strings, not the captured value. SECURITY_INVARIANTS D-6 says comment text is never a finding.

    k = rsa.generate_private_key(65537, bits  # TODO key_size=4096
    )                                                              -> RSA-4096, high confidence
    generateKeyPairSync('rsa', {modulusLength: process.env.B || 1024, note: 'modulusLength: 4096'})   -> RSA-4096

Related: `{modulusLength: 4096, ...opts}` with `opts.modulusLength = 1024` makes a 1024-bit key (node) and is reported as 4096; `4096 && 1024` as 4096. Fix: require the captured group to lie outside inert ranges.

**U2-adv-F9 (low):** wrappers.rs ignores decorators (`@swap def k(bits)`), JS `arguments[0] = …`, and Rust macros that rebind the parameter; the argument is then reported as the size.
**U2-adv-F10 (low):** `#if false` blocks in C# are reported as code (MD5). Arguable, since the symbol may be set.
**U2-adv-F11 (info):** the 2000-byte cap on a rendered call hides `createHmac(\n ALG,\n '<2 KB key>')`. Documented as silent; still easy to use on purpose.

## 4. What held

- 5,971 files built from about 300 syntax fragments (strings, templates, raw strings, regex, JSX, generics, preprocessor, Python 2, broken code) in 8 dialects around a plain weak call: no miss, no fallback. 3,571 more with a commented multi-line call and 3,571 with a constant: no miss. (With everything on one line, the misses were cases where the call followed a line comment, and mixes I did not all sort out.)
- About 60 shadowing forms: parameters, patterns, destructuring, comprehensions, walrus, catch, `ref`/`out`, named and swapped wrapper arguments: not resolved, or resolved correctly.
- 28 comment and string cases for false positives: only F10 and one method-local name (`def f(md5): return md5(1)`).
- About 25 hand-made and 185 random repeated-token files of 2 MB: at most 7.2 s and 916 MB, one abort (F2). When the parse budget ran out, it was reported as `syntax-fallback`.

Not checked: C# cases were not compiled (no dotnet), Rust cases not with rustc; `experimental-helpers`; Windows and macOS; memory over 1 GB with several files.
