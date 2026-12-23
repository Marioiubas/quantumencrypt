# U2: syntax analysis of source code

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U2-r1](reviewers/U2-r1.md) (reviewer: core, Python, Java, Go, wrappers), [U2-r2](reviewers/U2-r2.md) (reviewer: TypeScript, C#, Rust), [U2-adv](reviewers/U2-adv.md) (adversary, all; read `mod.rs`, `python.rs`, `java.rs` and `typescript.rs`, attacked the others without reading them in full). None saw another's result. All paths are G-SEC.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-discovery/src/ast/mod.rs` | `238077a7676cc63a1c752da561777b9b04cebcbde0d0be4f558d2b7914fb4b2a` | **changes requested** (r1, adversary) |
| `crates/aegisq-discovery/src/ast/python.rs` | `1df8417a9490ba50b692f75fbf8706ef97e097f5e0853b876424a49ee6312829` | **changes requested** (r1, adversary) |
| `crates/aegisq-discovery/src/ast/java.rs` | `1b5e7a0449c5e632b15a66c99891e4622f98ddbb0d6b262a1d6fece19ab2fb79` | **changes requested** (r1, adversary) |
| `crates/aegisq-discovery/src/ast/go.rs` | `93e2480d98f4c5467a14a8136e687e55dad4369fb222d3294b6ce8fd420612de` | **changes requested** (r1; a stated rule is false) |
| `crates/aegisq-discovery/src/ast/typescript.rs` | `4d16780031cf1b62fcea98f036c9080cfc78a9a1366d89ed68f7dcecdc79d89b` | **changes requested** (r2, adversary) |
| `crates/aegisq-discovery/src/ast/csharp.rs` | `e29585e2d26b3df7e43c21fb8f3c1ac6aa5656553d8a8ba8f67c0f830d065b11` | **changes requested** (r2) |
| `crates/aegisq-discovery/src/ast/rust.rs` | `cfa9478cd14b724ca84efef07ce1b76d404f47621748152f40d3b31d262f6ddb` | **approved** by one reviewer; attacked, with no break in this file |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | `4e0e0094ca6bab008f8d5764dff6be514c64c5d19fa4cd379ed24b21b69c69a6` | **changes requested** (r1; a stated rule is false) |

What held: no crash, panic or hang in several thousand mutated files and in every construct nested as deep as the size cap allows. There is no recursion on input depth. Each time budget that ran out was reported as incomplete coverage.

"Silent" means: no finding, no uncertainty record, coverage `complete`.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U2-F1 | **high** (adversary: medium) | Secrets reach reports in a default scan. When a call uses a constant, its whole value is copied into the evidence and into the note "syntax analysis resolved NAME = value" (`source.rs:674`), also when the constant is on another line. The raw line goes into `runtime_selections[].evidence` in JSON and SARIF (`source/dynamic.rs`). The lead reproduced it: an HMAC secret held in `SIGNING_KEY` is in the JSON twice and in the CBOM. T2 and X-2 are false | Substitute only values that a rule captured as an algorithm or size; never the value of a key argument; redact notes and `evidence` | adv-4 |
| U2-F2 | medium | A line that starts with a comment is skipped whole, in all languages but Python: `/* istanbul ignore next */ createHash('md5')` is silent and passes `--fail-on low --fail-on-incomplete` (`source.rs:690`, `dynamic.rs:222`). Reproduced by the lead | Skip the comment only | adv-2, r2-10 |
| U2-F3 | medium | A call split at the dot is silent: `MessageDigest⏎.getInstance("MD5")`, `crypto.subtle⏎.digest('SHA-1')`, `RSA⏎.Create(1024)` (`mod.rs:661`). This is how common formatters break lines. Reproduced by the lead, also with `--no-syntax` | Put no space in front of a dot | r1-2, r2-4, adv-3 |
| U2-F4 | medium | Code in Python f-strings is taken as text and is silent; `--no-syntax` finds it. Reproduced by the lead | Treat interpolations as code | r1-3, adv-1 |
| U2-F5 | medium | A name that is bound again keeps its first value: comprehension, walrus, `with as`, import and `case` in Python; lambda parameters, `++` and pattern variables in Java. A loop over MD5 and SHA-1 is reported as SHA-256 (reproduced by the lead). D-4 is false. Low cases of the same kind in Go (`select`, address taken) and C# | Count every binding form; otherwise do not resolve | r1-4, r1-5, r2-6 |
| U2-F6 | medium | Files over 2 MiB reach the C parser: a 20 MB file with `ustar` at byte 257, and invalid UTF-8 that grows to 6 MiB. T5b says this never happens (`mod.rs`, `lib.rs`) | Check the size again just before parsing | r1-1 |
| U2-F7 | medium | The size or curve is lost, or a larger key hides a smaller one: a nested object before `modulusLength`, two option bags in one call. RSA-1024 becomes RSA of unknown size, or RSA-4096 alone (`typescript.rs:71,79`) | Read the options at their own level; report each call | r2-2, adv-5 |
| U2-F8 | medium | ``createHash(`md5`)`` is silent. D-4 is false | Treat a template without interpolation as a string | r2-5, adv-6 |
| U2-F9 | medium | Text the grammar misreads hides live code after it: Flow generic arrows in `.js`; `/*` or `@"` inside `#if false` in C# | Fall back to line rules when the text rules find a call in a region judged inert | r2-1, r2-3 |
| U2-F10 | low | Number forms are missed: `1_024`, `0x400`, `1024u32`. `4096/4` is read as 4096. C# `@"DES"` is missed | Parse the literals of each language | r2-7, adv-8, adv-7 |
| U2-F11 | low | A lone carriage return hides Python or Java code; Java `\u000a` and `\u0022` too. A NUL byte makes a runnable `.js` a "binary" and the scan stays complete | Treat CR as a line end; count such files as not read | r1-8, adv-9, adv-11 |
| U2-F12 | low | The cap of 256 wrapper candidates is silent. A call through a parameter or local name is followed to a function of the same name in the file (`wrappers.rs`) | Record when the cap is reached; check for shadowing | r1-6, r1-7, adv-10 |
| U2-F13 | low | Matching of rendered lines and nested `&mut` run past the 750 ms budget (up to about 3 s on a loaded machine) | Include them in the budget | r1-9, r2-8 |
| U2-F14 | low | C# `#region` and `#error` text is reported as live; chains are counted twice; findings have no cap (2 MiB give 178 MB of JSON) | See the reports; the cap is the one of U3-F7 | r2-9, adv-12, adv-13, adv-14 |

F1, F2 and part of F3 are in `source.rs` and `source/dynamic.rs`, which use these files and are not gated. They handle untrusted input and produce every finding, so the owner may want them on the gate list.

## Dissent

- F1: the adversary rated it medium. The lead takes high, because it is the default scan, it needs no crafted input, and reports are made to be shared.
- `rust.rs` has one full reading and an attack without a full reading, which is what the task asks for this path. F10 and F13 touch it at low severity.

## Not checked

Memory safety of the C grammars and the tree-sitter runtime, fuzz targets, builds without the `ast` feature, notebooks, and any fix. Times come from a loaded machine.

Several reviewers built modified copies into one shared folder, and U2-r2 saw two runs start another copy's test binary. The findings above rest on the prebuilt binary and on input files, not on such runs, except the times in F13.
