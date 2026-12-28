# X: adversary (review of `c2c2a5e`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

The lead wrote this file down from X's report, shortened. X had the code and the questions, and neither RESPONSE.md nor the results of the others. **X ended early, because the lead asked for the report.** "Lead" says what the lead repeated.

## Findings

Severity is X's. The wrapper of the C# inputs, so that the first line of each is line 4:

```csharp
using System.Security.Cryptography;
class C {
void M(byte[] x) {
<input>
}
}
```

### X-1, medium, older: `#if` hides calls of C# with syntax analysis, and the scan says complete

| | Input | Default: pin, old, base | `--no-syntax`: pin / old / base |
|---|---|---|---|
| a | `var h = HashAlgorithm.Create(` `#if NET` `"MD5"` `#else` `"SHA1"` `#endif` `);` | nothing | MD5 / nothing / nothing |
| b | `var h = MD5` `#if A` `#endif` `.Create();` | nothing | MD5 / nothing / nothing |
| c | `#if false` `say """ now` `#endif` `var g = CryptoConfig.CreateFromName(` `"MD5");` | nothing | MD5 in all |
| d | `#if false` `notes: src/* and so` `#endif` `var s = $"{ MD5.Create().ComputeHash(x) } t";` and then the call of c | line 8 only | lines 7 and 8 in all |

(Each piece in code signs is a line of its own.) Where: `lib.rs:1249` gives the grammar the text of parts that are left out; `lexical.rs`, `without_false_comments` changes directive lines only. Fix: where a C# file has `#if`, or its tree has errors, match the lines as `--no-syntax` does as well.

**Lead: repeated, all four.** After c, a call on one line (`MD5.Create()`) is found, and so is the call of c when the part left out holds code, or prose with `'` or one `"`.

### X-2, low, older: Java with `--no-syntax`

`${` and `'''` in a text block, and a call over two lines after it. `texts()` reads `.java` as Kotlin or Groovy. **Lead: repeated;** the same cause as V-1, part 3.

### X-3, low, new: one call that old finds

`cs_348.cs`, line 29, of X's generator: `var s = $"{  MD5.Create().ComputeHash(x)  } t";` after a `#pragma` inside a call and parts under `#if NEVER` with unbalanced brackets. One of 2,724 calls; in the same run the pin misses 16 fewer than old. The reduced input:

```
<<EOS
Use(MD5.Create() // [x]
#pragma warning disable X // %( =>
  x) /* é */ ;
var s = $"{  MD5.Create().ComputeHash(x)  } t";
```

**Lead: repeated,** the whole file and the reduced one: pin misses the last call, old and base find it. With `<<EOS` under `#if NEVER` in the wrapper above all three find it, so it takes more such text than that.

### X-4, low, older: `npm exec --ws true --quiet evil`

npm takes `true` for the value of `--ws` and runs `evil`; AegisQ names the package `true`, not pinned. Where: `mcp.rs`, `walk` as `npm_exec` uses it. Fix: `dropped("npm")` where `true`, `false` or `null` follows a switch. **Lead: the answer of AegisQ repeated,** the same in all three programs. Real npm runs `evil` for `npm exec -y true evil`; the line with `--ws` ended in "No workspaces found" in the lead's project.

## Tried without success

- Generated files in 14 languages: 1,500 of each with calls on one line, with syntax analysis: the pin misses none of about 88,500 (old 474). 300 of each with calls over several lines, both modes: none lost that old finds. 200 of each with base: one lost, which is X-2.
- Random pieces between calls: 9 calls lost against old, all C# with syntax analysis. X read five of them, which stand after a line that is no directive of C#, **and not the other four**.
- Time, with syntax analysis: 190 pieces, each repeated to 256 and 512 KB: none grows with the square; the slowest 1.16 s. No crash.
- `npx` and `npm exec`: 160,000 random command lines, 120,000 of them compared in full with npm 10.9.9's own reading: no other package ran while AegisQ showed only a pinned one.

## Not checked

`cbom_in.rs` beyond reading its change; every launcher but `npx` and `npm exec`; secrets and control characters in the MCP report; time with `--no-syntax`; files of 1 and 2 MB; memory; calls in comments and strings.
