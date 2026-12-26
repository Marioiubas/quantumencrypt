# U1: masking of secrets

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `7691e3bca1432dcc9927b1383cd8ef44b5518165d9bbf3425926f5df711ed456`, compared with `328392d`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [UA](reviewers/UA.md), [UB](reviewers/UB.md), [XA](reviewers/XA.md), [V](reviewers/V.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `7b16637894bfbd57ac7270fa9e153d45d5ac169d1dc0e5d6b9d74450e3147329` | **changes requested** | none | UA-1 = UB-1 = V-2, UB-2, UB-3 = UA-2, XA-3 medium; XA-4 medium, known before as U1A-4; UB-4, UB-5, UA-3 to UA-6, XA-6, XA-7, SA-4, V-3, V-8 low; UA-7, UA-8, UB-6 info |

`recognised.rs`, `material.rs` and `material/shapes.rs` are unchanged and were approved earlier.

## Read and checked

UA read the whole file; UB read it on its own, without knowledge of UA; XA attacked it. In 19,313 generated lines and 13,500 files two show a secret that `328392d` masked, both the comment form of XA-6. In about 30,000 files with calls, no finding of `328392d` is missing.

## Findings of this unit

All four are **older** and were repeated by the lead with the built program. A finding must stand on the same line for the text to appear in a report, which is why none is high.

### UA-1 = UB-1 = V-2, medium: the secret of a command in escaped quotes is shown
`untrusted.rs:590`, `:1706`, `:1979`, `:2052`. `"openssl enc -k \"tiger-lily\" -in a"` in Python, Java, JavaScript, Go or PHP gives `-k [REDACTED]"tiger-lily\"`: the backslash is masked and the secret stands beside the mark. Also `curl -u`, `mysql -p`, `sshpass -p`, `-hmac`, `openssl passwd`. It is the rest of X1-1.
**Fix:** run `command_values` over the unescaped text as well, as the other two rules are.

### UB-3 = UA-2, medium: `curl -u` shows digits, and what stands behind a variable or an empty user
`untrusted.rs:1970`. `-u bob:12345678`, `-u $USER:tiger-lily`, `-u :tiger-lily`. Rest of X1-1.
**Fix:** look for the colon first; leave out digits only where the user is digits too (`1000:1000`).

### UB-2, medium: a tab after `[]` or a type hides the assignment
`untrusted.rs:2214`. `char<TAB>password[]<TAB>= "tiger-lily"` is shown; with spaces it is masked. **Fix:** read a tab as a space there.

### XA-3, medium: a password given to a method `with...` is shown
`untrusted.rs:1275`, `:2712`. `.withPassword("tiger-lily")`, `withToken`, `withSecret`. Line 2712 lists `with` as a setter, but line 1275 has already said No to every name with that word. **Fix:** let `with` count there only when it is not the first word.

### Known limits and low findings, list B

**XA-4** (`char password[] = {"x"}` in C) is U1A-4 of the last review, listed as open there; it is not a new finding. UA-3 (`PWD={...}` with a dot or bracket, the case for which the braces exist), UA-4, UA-5, UB-4, UB-5, XA-6, XA-7, SA-4, V-3 and V-8 are further forms. UA-6 (new): the name of a hash is masked in `assert_eq!(password_hash, "md5")`; the finding keeps its algorithm. UA-7, UA-8, UB-6 are info. The comment of the module should name the forms that are not read; `docs/THREAT_MODEL.md` T2 says that it does (V-7).

## Dissent

UA put UB-3 = UA-2 on list B. **Decision: list A**, since the rule reads the option and then decides to show it, and the lines are changed anyway for UA-1.

## Not checked

Random text (rule 5) was not measured again. The unit tests of the repository were not run.
