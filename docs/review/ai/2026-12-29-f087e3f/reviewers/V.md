# Adversary V: f087e3f14ce0 against c259 and ace3

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.
>
> The report as V wrote it, before the lead weighed it. The scripts that it names are not in the repository. Its A-1 is A-13 in the summary, B-1 is B-41, B-2 is part of B-42.

All paths below `S=/tmp/claude-0/s/692654321007/scratchpad`. Scripts and generated files are in `S/V`.

## Result
- A: 1 finding (A-1, medium, not new). B: 2 findings (B-1 low, NEW; B-2 low, not new, made narrower by the change).
- No panic, no fuzz failure, no quadratic line, no call lost against c259 or ace3 in the generated files.

## A-1 (medium, NOT new: same in c259 and ace3): a call through a `using` alias never gets the note
`crates/aegisq-discovery/src/source/dynamic.rs:560` (`q.origin(c.end)`), `source/imports.rs:199` (`Qualified::origin`).

    using HA = System.Security.Cryptography.HashAlgorithm;
    class A { object F(string name) {
    h = HA.Create(
    #if T0
    "SHA256"
    #elif T1 .. #elif T6      (each "SHA512")
    ...
    #elif T7
    "MD5"
    #else
    "SHA384"
    #endif
    );
    } }

- Output of new, c259 and ace3, with and without `--no-syntax`: SHA-256, SHA-384, SHA-512 on the line of the call; no MD5, no `runtime-selected-algorithm`. The scan says `complete: true` and lists no uncertainty for it.
- Expected: the note, as with `HashAlgorithm.Create(` in the same file (all versions give it for this form), and as docs/SECURITY_ASSUMPTIONS.md line 60 states without an exception for aliases.
- Starts at nine parts (4, 7 and 8 parts: all named). Also with three nested chains of 4+4+3 parts, and where each part ends the call (`"MD5");`), the form that this change repairs for direct names. The length of the alias makes no difference.
- Cause: `Qualified::origin` gives a place only for a byte inside an inserted qualifier. `c.end` is the end of the argument, so it is `None`; `part.zip(end)` is then `None`, `skips_in` is not asked, and the choice stays `Fixed`. `Unread` can therefore never be set through this path, and the new arm of `merge` cannot help.
- Tried to refute: a run-time value (`HA.Create(name)`), and a missing combination that leaves the argument no literal (three `#if`, `.Replace(..)`), do give the note. Only calls whose every reading is a literal are silent. An alias of the namespace (`using C = System.Security.Cryptography; C.HashAlgorithm.Create(`) gives the note.
- Fix (not built or tested): map `c.end` back with the offset after the last inserted span, or, where it has no place, take the end of the joined text, so that doubt gives the note. Add an alias to the `calls` of tests/csharp_directives.rs, with chains of nine or more parts.
- If no code is to change: the sentence in SECURITY_ASSUMPTIONS.md must name the exception. It is false as it stands.
- Repro: `python3 S/V/alias2.py` (`chain9`, `nest`; `direct9`, `nest_direct` for comparison).

## B-1 (low, NEW against c259 and ace3): `%3d` or `%2d(` after a wide format hides the call after it
`crates/aegisq-core/src/untrusted.rs:770-773` (`ends_format`, arm `[b'%', x, y, ..]`).

| Input | new | c259, ace3 |
|---|---|---|
| `printf("key: %64x\|%3d", MD5(x, n, 0), t);` | `printf("key: %64x\|%3d"[REDACTED]` | unchanged |
| `printf("password=%32s:%2d(", md5(x), t);` | `printf("password=%32s:%2d("[REDACTED]` | unchanged |
| `fmt.Printf("digest=%21d.%3d ", a, md5.Sum(x))` | `fmt.Printf("digest=%21d.%3d "[REDACTED]` | unchanged |

- Confirmed with the CLI on a C file: the finding MD5 stays, its evidence loses the call. `%5d` in place of `%3d` in the first line is shown.
- Cause: `3d`, `2d`, `4d`, `5d` are two hexadecimal digits, so this arm takes them for `=`, `-`, `M`, `]` and not for a format; the first format is then decoded too (`%64x` to `dx`) and the text reads as `name=value`.
- Size: 273 of 19,008 generated two-format lines hide the call; c259 and ace3 none. In 39,953 random format lines, 9 without an escaped quotation mark hide more than in c259.
- Expected: shown. Not among the limits in the head comment (that one is about a sign like `$` after the format).
- Fix (not built or tested): in this arm also accept `%`, a digit 1-9 and `d` as a format if no run character follows. `--password%20s.%5dtiger` stays masked, since `t` follows.
- It hides, it does not show, so it can be written down. If A-1 leads to a change, take it along.

## B-2 (low, not new): the end of an escaped secret is shown if it looks like a second format
Same arm, `format`: any character that is not of a run may follow the letter.

- `--password%20s.%21s!lver-moon` (the password `s.!s!lver-moon`): shown whole by all three versions. The decoded text `--password s.!s!lver-moon` is masked.
- Needs a password that starts with one of `s d x X u`, then `.` or `:`, an escaped character, one of those letters and a sign. The change repairs the general form (`%21lver-moon`): of 282,000 enumerated texts 71,600 still show the end, against 111,830 (c259) and 111,620 (ace3). Most of the rest is no secret as decoded either (a bracket, a quotation mark or a dotted name ends the value).
- Fix, or a line under "Limits": let only white space, a quotation mark, `.,;:)]}|%\` or the end follow the letter.

## Answers
1. **Masking.** No secret that c259 or ace3 masked is newly shown in a realistic form. Differences found: text after an escaped space, which is a second word (`--password%20%21%20s:moon`; ace3 masked it, taking `%20s` for a format), and mixtures of `%..` and `\x..` in one value (`password%3A%20s.\x41d.moon`; c259 masked it, the decoded text reads as a dotted name). Taking out `plain_literals` brings back what ace3 did: all up to the next mark is masked (documented), and the values in the next literal (`"password=\'" << "x"`) that c259 showed are masked again.
2. **C# with `#if`.** Apart from A-1 the claim held. No finding of c259 or ace3 was lost without something at its place. c259 missed algorithms in the same files (chains that end in each part); new did not. The note without need was seen only for a constant with a directive between, which is documented; same count in all versions.
3. **Other languages.** 3,200 files in Python, Java, JS, C, Ruby, PHP, Go and Rust: new, c259 and ace3 give the same set, both modes. By reading: `Choice::Unread` is made only for a part (dynamic.rs:548), and parts exist only for C# (code.rs:74), so the new arm of `merge` cannot act elsewhere.
4. **Time.** 26 repeated patterns at 20, 40 and 80 KB: no superlinear line. C# with 200 to 1,600 chains (up to 426 KB): at most 1.8 s, linear, close to c259.
5. **Complete without being so.** Only A-1. Where syntax analysis gives up, the fallback is counted and nothing was missed.

In 3 of 6,000 generated files a weak class after `new` was missed with syntax analysis, with an `#if` between `new` and its bracket and more parts in the file than eight readings take (same 3 in c259). This is the documented limit, not counted as a finding.

## Read
untrusted.rs 1-200, 560-900, 5780-5905; dynamic.rs 60-130, 200-630; code.rs 1-720; imports.rs 170-225, 900-1110; tests/csharp_directives.rs; the diff c259..new of `crates`; SECURITY_ASSUMPTIONS.md 58-67.

## Run
- C#, each combination written out and compared, both modes: 1,500 files (7,289 combinations), 6,000 (36,815), 1,200 with aliases (6,330), and two large files past the budget of syntax analysis with 1,500 and 250 bodies. 1,500 files for the note without need. About 130 files by hand (long lines, far parts, constants, wrappers, CR and CRLF, BOM, nesting of 70).
- Masking, three versions: 39,972 random texts (`mask`), 14,998 (`ctx`), 60,000 secrets in 22 templates, 282,000 enumerated escapes, 39,953 and 19,008 format lines. `h fuzz` on the first three sets: all ok. No `PANIC`.

## Not checked
- ace3 (and, for masking, c259) in the time tests; memory use was not measured.
- A run with chains of up to 12 parts and 1,200 bodies, and one with 200,000 random texts, went over the time limit and were repeated smaller.
- The proposed fixes. The generator of aliased calls did not reach nine parts by itself; A-1 comes from files by hand.
