# U2: source rules and syntax analysis

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622`, compared with `cfbac69`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [U2A](reviewers/U2A.md), [U1B](reviewers/U1B.md), [X1](reviewers/X1.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/ast/mod.rs` | `76648ccd3a96fd1c7b11a9e9b16b17b49df858e89a539d105c81a2ca6b4f1416` | approved | none | none |
| `crates/aegisq-discovery/src/ast/process.rs` | `2947d0f7107269c0782c41c6a089586deacb4acddceebcc3a237bb29652d1abf` | approved | none | none new; PB-6, PB-8 known |
| `crates/aegisq-discovery/src/ast/typescript.rs` | `fad70cd34821262edac53e69d67ea7d8ceb13bc1bf1960c480efd270812a1f60` | approved | none | none |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | `c8088f99dcc46ae1357fa176a25be6355a067ef7dfe679587102275676775ef8` | approved | none | none |

## Read and checked

`ast/mod.rs` and `ast/process.rs`: all code or all changes; `typescript.rs`, `wrappers.rs`: the changes and what they touch. The ungated `source.rs`, `source/*.rs`, `lib.rs` and `protocols.rs`: all changes. The guard for each file and the parser process hold: each failed file is counted and the scan is incomplete, also inside a zip.

## Findings of this unit

### U2A-1, medium, NEW: a weak call is lost because lines are joined without a space
`crates/aegisq-discovery/src/source/lexical.rs:1300` (ungated). In Kotlin, Scala, PHP, Ruby and C the last word of a line and the first of the next become one word while a bracket is open. The version before found MD5 and failed (exit 1); this one finds nothing, says "complete" and passes (exit 0). Repeated by the lead.
**Fix:** put a space or a line end between joined lines, and map positions accordingly.

### U2A-2, medium, older; the stated rule is new and false: a call across the end of a chain of 16 lines
`source.rs` (`chain_end`), rule in `source/dynamic.rs:19-21` (both ungated). With 14 lines before it the call is silent; with 13 or 15 it is found. Repeated by the lead.
**Fix:** let chains overlap, or count a call that is cut.

### Low and info

U2A-3 (low, new): an import with a letter outside ASCII makes the scan incomplete; safe side. X1-6 = U2A-4 (low): `openssl_sign(..., OPENSSL_ALGO_MD5)` and `createSign("md5")` give "signature, unknown" and drop the hash that was read. X1-7 to X1-10: spellings not known, no claim is false. U2A-5 info.

## Dissent

X1 calls X1-6 and X1-7 medium. **Decision: low**: no result says anything false, and the first gave no finding at all before for PHP. U2A says that U2A-2 can be called low.

## Not checked

The unit tests did not build without a network (`fastrand`). A parser that really runs into its 5 seconds. Windows and macOS.
