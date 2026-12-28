# R: reviewer (review of `c2c2a5e`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

The lead wrote this file down from R's report, shortened. R had the code and the questions, and neither RESPONSE.md nor the results of the others. The lead asked R to finish, so what is under "Not checked" may be more than R had planned. **The lead repeated every finding on all three programs, with the same result.** Severity is R's.

## Read

| File | Lines |
|---|---|
| `ai/mcp.rs` | 1-150, 215-3084; 150-215 in part |
| `report/src/cbom_in.rs` | 1-2127, all but the tests |
| `ast/mod.rs` | 1-1994, all |
| `source/lexical.rs` | 1-1952; a part of 1100-1185 only as a diff and an excerpt |
| `source/code.rs` | all |
| `lib.rs` | 1130-1420 |
| `ast/csharp.rs` | 340-385 |

## Verdicts of R

Approve: `mcp.rs`, `cbom_in.rs` (for `diff`; `policy check` was not run), `ast/mod.rs`, `code.rs`. **Changes requested, or a narrower claim:** `lexical.rs` (R-2, R-3, R-4) and `lib.rs:1249` (R-3). R would fix R-1 before a long campaign, and thinks R-2 and R-3 worth it.

## Findings

All are older than the pin: `97dccee` and `b6f67ba` miss the same calls. In each the scan says complete and counts no fallback. The C# inputs start with `using System.Security.Cryptography;`, `class A {` and end with `}`.

### R-1, medium: a call of C# with `#if` between its parts
`source.rs:1813-1817`, `source/dynamic.rs:520`.

```csharp
  void F() { var h = MD5
#if NET5_0_OR_GREATER
    // comment
#endif
    .Create(); }
```

Default: nothing. `--no-syntax`: MD5 in the pin, nothing in the older two. The same with `SHA1` and `.HashData(d);` / `.Create().ComputeHash(d);` in two branches. The joined lines are used in full only without a syntax tree. **Fix:** use them too where a directive stands in the call or the tree has an error there; if not, count the file as not fully analysed.

### R-2, low to medium: an open `@"` in a part of C# that is left out
`lexical.rs:1112-1152`, `ast/csharp.rs:367`.

```csharp
#if false
  var p = @"c:\old
#endif
  string s = "src/*.cs";
  object h = MD5.Create();
  /* the end */
  string t = "x";
```

Default: nothing, though the call is on one line. `--no-syntax`: found by all. **Fix:** give the grammar no open quotation mark from such a part, or trust a comment over several lines only where `texts()` sees one too.

### R-3, low: Java with `\u005c` and `\u002f`
`lexical.rs:1032-1068` (`java_escapes`); `lib.rs:1249` runs before `ast/mod.rs:1456`.

```java
class A {
  static String s = "\u005c\u005c" + "/*";
  Object h() throws Exception { return java.security.MessageDigest.getInstance("MD5"); }
  Object g() throws Exception { return java.security.MessageDigest
    .getInstance("SHA-1"); }
  /* the end */
  static String t = "x";
}
```

Default: nothing. `--no-syntax`: both. Without the `"/*"` only MD5 is lost; a text block with `\u002f*` loses both. An escape is filled up with blanks, so two backslashes no longer stand side by side; and the escapes are read after the signs of comments were taken out. **Fix:** put the two side by side, and read the escapes first.

### R-4, low: a raw string of C++ with `"` and `/*`

```cpp
auto s = R"(path="src/*.c")";
int f() {
  return use(EVP_md5 // weak
    ());
}
int g() { return use(EVP_sha1()); }
/* end */
```

Both modes: SHA-1 and not MD5. A call on one line is found. **Fix:** read `R"x(…)x"` as one text wherever lines are joined.

### R-5, low: arguments that start another program
`mcp.rs`, `starts_another`. `npx -y good@1.0.0` stays pinned, without a note, with each of `bash -lc "…"`, `cmd /c evil.exe`, `--stdio npx evil` and `"NPX evil"`. With `bash -c` or `"npx evil"` it does not. **Fix:** add `-lc`, `-ic`, `/c`, `/k`; take capitals for small letters in the one-text form too.

### R-6, known limit, in no document: single quotes in Groovy
`def h = java.security.MessageDigest.getInstance('MD5')` in a `.groovy` or `.gradle` file or a `Jenkinsfile` is not found, in either mode; with double quotes it is. **Fix:** take `'…'` too, or write it down.

### R-7, known limit: a key name that is very long
A public key whose name is 300 letters `a` and ` RSA-1024`, with a reference to ML-DSA-87, has no second finding, and `diff --fail-on-new high` passes. With 20 letters it fails. **Fix:** a note where a name is too long to be read.

## Tried without success

- 23,469 generated files in 15 languages, both modes, on the pin.
- Pin against old: 48,000 random files. **None of the calls that old finds is lost.** Missed in all, pin / old: 216 / 792, 39 / 243 (`--no-syntax`), 485 / 839.
- 122 commands of MCP servers; secrets put into them reached neither report.
- 360 keys with other names, references and types, and about 60 runs of `diff --fail-on-new high`: none passes that failed before.
- Time: some 360 lines of 250 KB, the 29 slowest also at 125 and 500 KB: none grows with the square.

R made only a part of the misses small, so there can be other causes.

## Not checked

`policy check`; CRLF and byte order marks; calls over more than 16 lines of comments; time above 500 KB and for files of many lines; memory; the real launchers; the test suite of the project.
