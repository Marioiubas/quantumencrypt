# V: the lead's own checks (review of `c2c2a5e`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Programs, each a release build with `experimental-ai`: "pin" = `c2c2a5e`, "old" = `97dccee`, "base" = `b6f67ba`. The first pass over the code and most of the checks were done before RESPONSE.md was read.

## Read

`source/code.rs` whole; `source/lexical.rs` 1-1420; the whole diff to `97dccee` in `crates/`; `ai/mcp.rs` and `report/src/cbom_in.rs` whole but for their tests; `ast/mod.rs` 1-330 and 1215-1300. After the first pass: RESPONSE.md and what changed in the CHANGELOG, `POLICY.md` and `SECURITY_ASSUMPTIONS.md`.

## The pin

- `sha256sum -c docs/review/packages/dev2x-c2c2a5e.sha256`: 59 of 59 agree.
- `cargo xtask candidate`: 215 files, digest `add0078d70e1ef3b495d3ae65e0147c286acc1fb8d7aca0c2fdc546ad5b304a0`.
- Between the pin and `518abb0` only documents changed.
- Against the list of `97dccee` exactly three hashes differ. The hash of each of the other 56 stands in the ledger or in the proposed entries of an earlier review. This compared hashes, not the scope of those entries.

## Old findings, original input and at least one other spelling

| Finding | Pin | Old |
|---|---|---|
| T-1, T-2, T-3 at 250, 500, 1,000 KB | at most about 1.1 s, no growth with the square | not measured again |
| S-1, V-1, also `#error`, `#undef`, `#:package`, a byte order mark, CRLF | found | missed with syntax analysis |
| S-2, also after an escape | found | missed |
| S-3, heredoc and `"…"` | found | missed |
| S-4, both original inputs with CRLF, with and without syntax analysis | found | missed (with LF: found) |
| List B: `\` in a call of Python, `#ifdef` in a call of C, `#error {…}` in a string of C# | found | missed |
| M-1: `--bun`, `--no`, `-w` | violation | approved |
| M-2: `99999`, `3.13,<4`, `python-3`, `1.2.3.4.5`, `python` | violation | approved |
| M-3: `pipx run good@1.2.3`, `--spec good@1.2.3 good` | violation | approved |
| C-1: `server-ML-KEM-512`, `ML-KEM-512 public key`, an unknown OID, `AES-128 key`, each with several references | violation of `cnsa-2.0` | none |

## Own search

**Well-formed files with a known answer**, from a generator of the lead (C#, Java, Ruby, C, Python, JavaScript, PHP, Kotlin, Go). Calls missed, pin / old / base:

| Run | Default | `--no-syntax` |
|---|---|---|
| seed 1, 6,000 files | 7 / 326 / 680 | 26 / 43 / 881 |
| seed 2, 5,000 files | 4 / 339 / 642 | 12 / 25 / 670 |
| seed 3, 5,000 files | 7 / 312 / 595 | 9 / 22 / 724 |

In no run was there a finding on a line without a call. In the runs, 7 calls that the pin misses are found by one of the older programs. Each was scanned again by all three: old misses all 7 too, and only base finds them. **So nothing that old finds was lost here.** What is left is V-1 below.

**Time:** 1,160 random patterns of one to three pieces, 400 KB each, 15 kinds of file. One took more than 2.5 s (JavaScript, 2.7 s); at a quarter, half and full size 0.55, 0.96, 1.59 s, so not with the square.

**Launchers, tried for real:** npm 10.9.9 with local packages: `--ignore-scripts`, `--no-install`, `--no` and seven more flags before `good` run `good`, as AegisQ says. uv 0.14.0: of the versions of `--python` that were tried with a directory of that name beside them, none that AegisQ accepts was taken for the directory. bun 1.5.0: each of the nine flags without a value in AegisQ's list, before `good`, runs `good`, and `--package=evil` or `-p evil` after it goes to `good`. **Not tried:** pnpm, yarn, pipx, docker.

**Random MCP commands:** 2,500. Nine are approved now that old and base do not approve, all with `--ignore-scripts` or `--no-install`. That is right for npm and for bun, by the runs above.

**Random CBOMs:** some 12,000 checks of a rule. Against old, every change is a new violation, none is gone. Against base some are gone; they were gone in `97dccee` as well. Two runs had a wrong rule on the status (my mistake), so they say nothing of that rule.

**Test:** `cargo test -p aegisq-core --lib twelfth` in the tree of the pin: 6 of 6 passed.

## Finding

**V-1, info, older (list B).** A call over several lines is missed when a text before it leads both readings astray. Old misses each of them too. Three causes, made small:

1. C# with `--no-syntax`, line 6 missed; with syntax analysis found:

   ```csharp
   class A {
    void F() {
     var s = $$"""
     { /*{{x}}
     """;
     var h = MD5.Create // */
      ();
    }
   }
   ```

   In `$$"""` a single `{` is text, but is read as the start of code. The same call is found if no comment with `*/` follows the name.
2. C# with syntax analysis, line 6 missed; without it found:

   ```csharp
   class A {
    void F() {
   #if X
    x
   #endif // */
     var h = MD5 // */
      /*it's*/
    .

     Create();
    }
   }
   ```

   What `#if` leaves out need not be code, but the grammar parses it and fails.

3. Java with `--no-syntax`, line 6 missed; with syntax analysis found:

   ```java
   class A {
    void f() {
     String s = """
    ${ /*
     """;
     Object h = MessageDigest. // */
      getInstance("MD5");
    }
   }
   ```

   RESPONSE.md says of `${` in a text block "`${` is nothing in Java". That holds for what the grammar gets (`Lexer { java, .. }`, `lexical.rs:258`) and not for the reading of lines, which takes Java for Kotlin (`lexical.rs:1384`).

`docs/SECURITY_ASSUMPTIONS.md:60` says that such misses exist and calls its list one of examples, so this asks for no change of code. A sentence could be added.

**One call lost against old** was not in these runs but in one of X: X-3, repeated here.

## Findings of R and X, repeated

All of R-1 to R-7 and X-1 to X-4, on all three programs, with the result that R and X give. Beside them:

- R-2 needs all of an open `@"`, a later text with `/*`, and a later `*/`: without the `/*`, or with the `@"` closed, the call is found.
- R-3: with `"\\\\"` in place of `"\\u005c\\u005c"` both calls are found.
- X-1 c: a call on one line is found.

## Not checked

The tests of the three gated files; `ast/mod.rs` 330-1215 and from 1300; `scripts/verify.sh`; long fuzzing; Windows and macOS; the held-out and independent corpus, which was not opened.
