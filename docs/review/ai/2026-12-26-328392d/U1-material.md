# U1: key material and masking of secrets

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622`, compared with `cfbac69`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [U1A](reviewers/U1A.md), [U1B](reviewers/U1B.md), [X1](reviewers/X1.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `3937799b0c7d570081503ca18b29336b9e73c06f3bd7c52fe97a4cbc54aa14ba` | **changes requested** | U1B approves | U1A-1, X1-1 medium; X1-3, X1-4, X1-5, L-1, U1A-2, U1A-4, U1B-3, U1B-4, U1B-6 low; U1A-7, U1A-8, U1B-5 info |
| `crates/aegisq-core/src/recognised.rs` | `09a9bac2c8bd41c9f8ed4d7b8194bc4b2d5506f65a220d68470b550ead65a1fa` | approved | none | U1A-7 info |
| `crates/aegisq-discovery/src/material.rs` | `f78597efed241b0a81d6e8dd5cd3c52fe54076841a6c0609059f61bdebc78fd0` | approved | none | none |
| `crates/aegisq-discovery/src/material/shapes.rs` | `522e4ca86796ab20e0e544b2016d305ae013575aa27a0150ffac58d8073d4154` | approved | none | U1A-5, X1-11 low; U1A-6 info |

## Read and checked

`untrusted.rs`: all code by U1A, and by U1B but for a part of two functions. `material.rs`, `shapes.rs`, `recognised.rs`: all code or all changes. X1 ran about 6,000 generated cases for time and compared 7,569 generated files between the versions. X1 found no secret that the version before masked and this one shows, and no key that is lost.

## Findings of this unit

### U1A-1 = U1B-2 = X1-2, medium, older: what a function with a secret name gives is shown
`crates/aegisq-core/src/untrusted.rs:3572`, `:3973`. Repeated by the lead for Java and for Go: `func getPassword() (string, error) { return "tigerlily", nil }`, with a cryptographic call on the same line, shows the word in the report. Also wrapped results in C#, JavaScript and Rust. The header of the module promises this rule for languages with braces.
**Fix:** allow a bracketed list of result types, and look at the literals of the returned expression.

### X1-1 = U1A-3 = U1B-1, medium, older: usual options of the four named commands
`untrusted.rs:1640-1707`. `curl --user admin:tigerlily` is masked, `curl --user=admin:tigerlily` is shown (repeated by the lead). Also `-su`, `sshpass -pX`, `openssl passwd`, `-H 'X-Api-Key: x'`. The header says without an exception that these commands are covered.
**Fix:** split `--option=value`, groups of short options and attached values.

### L-1, low, older, found by the project's own hosted fuzz run: an invisible character changes what counts as random
Target `redact`, run 51881838469. The lead repeated it with the program: `f("H S256haIDENTIFIED")` is masked. With a byte-order mark in place of the space the same text is shown, and the character is then replaced by a space. Text of this kind is at the edge of what rule 5 calls random; the other keys that were tried stay masked. **It is on list A because the target stops there.**
**Fix:** judge the text after unsafe characters are replaced.

### Low and info

X1-3 (`assert_eq!(password, "x")`, pairs in tables; repeated), X1-4 (`PWD={x}`, `SET PASSWORD FOR`), X1-5 (a comment line undoes the masking over several lines, new), U1A-2, U1A-4, U1A-5, U1B-3, U1B-4, U1B-6, X1-11 low. U1A-6 to U1A-8, U1B-5 (new), U1B-7 info. If a form is not to be covered, one sentence under "Limits" is enough.

## Dissent

U1B approves `untrusted.rs` and calls both medium findings low. **Decision: changes requested**: ordinary code shows a secret against a stated rule. **Limit on independence:** U1B saw the text of U1A's report late, in a list of processes, so it is not a fully independent second opinion.

## Not checked

The table of random text was not measured again. OpenPGP and GnuPG files were read, not run. The unit tests.
