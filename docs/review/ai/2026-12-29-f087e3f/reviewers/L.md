# L, lead: pin, old findings, comparison with five older programs

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Read before RESPONSE.md of the last review: the whole difference to `c259816` in `crates/`; `character`, `ends_format`, `Decoded`, `Visible`, `secret_spans`, `written_spans`, `merged`, `runs` in `untrusted.rs`; the product code of `source/dynamic.rs` from the list of patterns to the end; `Code::skips_in` in `source/code.rs`; the last commit (`hostile_servers.rs`). The lead did **not** read `untrusted.rs` as a whole; reviewer R was given that.

## Pin

`sha256sum -c docs/review/packages/dev2x-f087e3f.sha256`: 59 of 59 `OK`. The programs of `f087e3f`, `c259816` and `ace308a` (command line and a small one that calls `redact`), and the small one of `540d041`, `a05e150` and `876d2dd`, were built in checkouts and target directories of their own; the hashes of `untrusted.rs` and of the programs differ.

## Old findings, original inputs unchanged

| Finding | Input | Result |
|---|---|---|
| A-11 | the five rows of the last U1 report | masked, the same output as `ace308a` to `876d2dd` |
| A-11, other spellings | `echo "…\u0027", "tiger lily", …`; `os << "token=%27" << enc("…")`; `f("api_key=\x27", "…")`; `Fprint(w, "…\'", "…")`; `'secret=\"' << '…'` | masked. `c259816` showed two of them |
| B-38 | its four inputs | masked |
| B-40 | `--password%20s.%21lver`, `…%20s:%40lver` | masked; also `%20d,%2A`, `%20s.%5d`, `%20s.%2d`, `%20s.%64x` before a word |
| B-40, what is left | `--password%20s.%27lver-moon`, `--password%20s.\nlver-moon` | shown, as in all programs but `540d041`. An escaped quotation mark or line end after the sign counts as the end of the format. Close to the written limit of `-p%20tiger%27lily`, but there the part before the mark is masked. Low, list B |
| A-12 | the chain of eleven parts, `--no-syntax`; the same with 1.9 MB of classes after it, with syntax analysis | "chosen at run time" is said in both. `c259816` says it in neither |
| A-12, other spellings | `.Create(` in the parts; `#else` at the end; `CryptoConfig.CreateFromName`; `using (…)`; `HMAC.Create`; `SymmetricAlgorithm.Create`; nine parts; an `#if` in each part | said in all, with and without syntax analysis. Two short calls that are read in full have no note |
| B-32 | `password = "it%27s"; h = md5(x)` | open again, the rest of the line is hidden, as at `ace308a`. It is written down |
| B-39 | `printf("password: %20s$", digest, name)` | as before, written down |

## Own search in the masking

- **200,000 generated lines** (names, escapes of six kinds, both quotation marks, formats, joins, characters of several bytes), six programs. No panic. Against `c259816`, `a05e150` and `876d2dd`, no line shows more of a secret.
- Against `ace308a` 155 lines show more. The 14 that were looked at are of one form, `password%20%20s:x…`, two escaped spaces. There `ace308a` took `%20s` for a format and masked what followed by luck. With real spaces no program masks these lines.
- Against `540d041` 3,544 lines show more. Of the 14 that were looked at, most are a value in the next literal after an escaped mark of the same kind as the literal's, or the end of a value without quotation marks after `%27`; both are written in the head of the file. The rest have a word before the value (`Authorization: Bearer%27: %27…`) or a value after `%64x` and a space. **The others were not looked at one by one.**
- An algorithm name is hidden in 1 line that `ace308a` shows and in 699 that `c259816` shows. The second is B-32, taken back.
- **43,634 real lines** with a format, a `%` escape or an escaped mark, from Rust packages, Python, Perl and Node files on the machine: the same output as `ace308a` for all. Two lines differ from `540d041` and four from `c259816`, all of the kind of B-32 (`let seed = b"\xcd…\x27…";` loses its `";`).
- Formats whose digits and letter are hexadecimal too (`%20s:%5d`, `%20s|%2d`): the algorithm in the arguments stays in all 15 lines tried.
- **Time:** 17 repeated patterns of formats, signs, escapes and marks, 100 to 400 KB: none grows with the square.

## `merge` in other languages

6,887 files of published packages (Rust, C, some JavaScript and Python), with and without syntax analysis: the same findings, places, evidence and notes as `c259816`. In one run one file more had its syntax analysis given up, with four scans at once on four cores. Alone it is read in half a second.

By reading: `Unread` is set only for a reading by parts, and wins now over `Fixed` from either side. Over `Later` and `Value` it had won before, or both are reported. Readings by parts that differ are still kept apart.

## The last commit

`hostile_servers.rs`: the lock is held for writing around each start of `openssl`, and for reading by the one test that uses `limited_server`. No path takes it twice. `spawn` returns after the new program runs, so the copied sockets are closed by then. The assertions are not weaker. Test code only; the implementation is the same.

## Added after the reports of R and V

- **R:** the inputs of its B-1 to B-4 and B-6 were repeated by the lead, with the same outputs.
- **V, A-1 (A-13):** repeated with files of the lead's own, see [U3](../U3-source-lines.md). The lead's first try of an alias had MD5 as the last part, which is always read, and so did not show it.
- **V, B-1 (B-41):** repeated. `540d041` hides the same text.
- A small fix for A-13 and one for B-41 were tried in a copy. That is no review of a fix.
