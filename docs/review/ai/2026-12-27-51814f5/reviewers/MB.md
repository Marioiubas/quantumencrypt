# Reviewer MB: crates/aegisq-core/src/untrusted.rs
> AI review. No human reviewed anything recorded here.

## Read
Pin 51814f58459c. Product code 1-6420: read 1-1120, 1165-2860, 3060-3160, 3205-6420. Skimmed (tables of names): 896-950, 1121-1165, 2862-3057, 3158-3210, 5965-6032. Most care: the diff from 6edadcd (`named_values`, `Reading`, `named_values_as`, `is_type_before`, `of_mysql`, the `-p` branch of `command_values`), and the diff b6f67ba..6edadcd. Not read: `untrusted/tests.rs`. Outside the file only the places that write output (`finding.rs`, `cmd/mod.rs`, `cmd/policy_test.rs`, a search for writers).

## Ran
The first set of old/older programs in bin/ was byte-identical to new. All comparisons made with it were thrown away and repeated. Numbers below are from own builds, one target directory for each worktree; their hashes (028ff506…, c365868c…, 9fe22060…) differ and equal those of the corrected bin/. `aegisq-old` and `aegisq-older` were not used.

- 557,025 distinct real lines with a secret-like name or command (Rust crates, Python libraries, /usr/share, /usr/include, scripts, node packages), all three programs.
- 1,000,000 generated lines (names, operators, types, words before calls, mysql/openssl/other commands; seeds 1-5).
- 900,000 real lines with planted secrets, 60 % spliced with a second one, some escaped, with U+00A0 or U+200B (seeds 1-3).
- 4,553 whole files, 102 MB, as one text each; 47 patterns repeated to 100 and 400 KB; 600,000 random texts.
- About 130 lines by hand (compose, Helm, HCL, Dockerfile, Kotlin, Rust, C#, SQL, Go, shell).
- `aegisq-new scan` on small trees for the excerpts, and on a file and a file name with ESC, C1, BEL, U+202E, U+200B and a tag character, five formats.

## Verdicts
| File | Verdict | SHA-256 |
|---|---|---|
| crates/aegisq-core/src/untrusted.rs | approve | b202ba30c131f713d2f0fc044d7d15d0003c9ee0addeceb22dfb9a02e60e505b |

No finding of list A.

## Old findings
| Id | Result | Tried beyond the original input |
|---|---|---|
| MA-1 | fixed | `-storepass`, `-keypass`, quoted values, `-passphrase` after `$(…)`, `&&`, `;`, `\|`; both the joined text and the next word are masked |
| MA-2 | partly | `$DB -ptiger-lily` is masked; `$DB -ppassword1` is not, see MB-1 |
| MA-3 | fixed | also inside another value (`secret: password: Option<String>=x`), phrases, `Bearer` |
| MA-4 | fixed | both kinds of quotation mark, in braces, in `SECRETS={…}` |
| MA-5 = MX-1 | fixed | `match`, `yield from`, `co_await`, Ruby, two arguments; also in the JSON report of `aegisq-new` |
| MA-6 | fixed for `-cipher`, `-ciphersuites` | other options of openssl: MB-2 |

The fix is one of cause for `named_values`: each place where the reading can go two ways sets `two`, and the second reading then runs over the whole text. By reading, `Parts` decides as 6edadcd did and `Whole` as b6f67ba did, and the spans are joined.

## Findings

### MB-1, low, older than this candidate (6edadcd has it, b6f67ba not), list B: `-p` with a password that reads like a secret name
`untrusted.rs:2050-2054` (`long && openssl`).
Input: `mysql -u root; openssl version; $DB -ppassword1 shop`
- new: `$DB -ppassword1 [REDACTED]`; old: `$DB -ppassword1 shop`; older: `$DB -p[REDACTED] shop`
Needs all of: mysql by name, then openssl after `;`, `|` or `&`, then a client that is only a variable, and a password with `password`, `secret` or the like in it. With `mysql` named again it is masked. This was the only class with a meaning in which new shows more than older (7 of 1,000,000 generated lines, 0 against old: 4 are this form, 3 have an escaped blank after a `-p…` word, `-pubout\ userPwd x`, which is no real command).
Fix: after openssl, leave out only the options that openssl has (`-pass`, `-passin`, `-passout`, …), not each one that `named_secret` knows.

### MB-2, low, new against 6edadcd (b6f67ba has it), list B: names of openssl options are masked after mysql
`untrusted.rs:2048-2062`.
Input: `mysqldump db | openssl enc -aes-256-cbc -pbkdf2 -k tigerlily`
- new: `-aes-256-cbc -p[REDACTED] -k [REDACTED]`; old: `-pbkdf2 -k [REDACTED]`; older: as new
Also `-pubout`, `-pkeyopt`, `-prexit`, and `apt-get install mysql-client openssl && openssl enc … -pbkdf2`. This is a common form of an encrypted backup, and the head of the module says that names of algorithms stay. It is the safe side: no secret is shown and the cipher stays. `aegisq-new` reported nothing for such lines in a shell script or a Dockerfile, so it is seen only when another finding is on the line.
Fix: with `openssl` true, pass over its known options, as is done for `-cipher`.

### MB-3, info, new, list B: the word after a password that reads like a secret name
`mysql -h db -psecret shop` gives `-p[REDACTED] [REDACTED]`; old and older kept `shop`. The safe side. It follows from masking both readings.

### MB-4, low, age not checked, list B, by reading only: a writer with its own cleaning
`crates/aegisq-cli/src/cmd/policy_test.rs:177, 207`. `policy test` (feature experimental-data-policy) cleans paths with `char::is_control`, which leaves U+202E and other invisible characters, and writes SARIF without `json_document`. The paths come from the command line, so the risk is small. Not run: the programs lack the feature. Fix: `safe_text`, `terminal_document`, `json_document`.

## Checked without a finding
- (b) Nothing that old masked is shown by new: 0 of 557,025 real, 1,000,000 generated and 900,000 spliced lines, 0 of 4,553 files. Against older: 0 in the real, spliced and whole-file sets, 7 generated lines (see MB-1). The test compares the words that are visible, not positions.
- All 43 real lines that differ were looked at. New masks more than old on 6 and has as many visible words on 3; none loses the name of an algorithm.
- (c) No panic, no timeout. All 47 patterns grow in proportion to length. Whole files: 317 s for new, 338 s for old, 201 s for older in sum, on a shared machine; the step from older to old was known.
- Control characters: none of categories Cc and Cf in text, JSON, Markdown, SARIF and CBOM, but line feeds.
- Same in all three, shown: `password: &pw x` (YAML anchor), `{name: DB_PASSWORD, value: x}` on one line, `password=ENC(x)`, `let key = loop { break decode("x") }`, `when (alg) { "a" -> decode("x") }`, `async move { fetch("x") }`, `secret: name=a value=x`. Extensions of coverage; most are of kinds that the head of the module lists.

## Not checked
`tests.rs`; Windows; `aegisq-old`/`-older` end to end; `Context` over several lines beyond a few small files; every writer of the workspace in full; the share of random text in rule 5 (unchanged).
