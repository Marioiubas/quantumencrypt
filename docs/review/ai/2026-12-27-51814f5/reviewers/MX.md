# Reviewer MX: crates/aegisq-core/src/untrusted.rs (adversary)
> AI review. No human reviewed anything recorded here.

All secrets are made up. new = 51814f58459c, old = 6edadcd, older = b6f67ba.

## Read
- The whole diff old to new and older to old of the file; `tests/thirteenth.rs`.
- Of the file, lines 1-175, 625-710, 1220-1530, 1527-2660, 2775-2832, 5380-5680. Not read: the rest, above all `Reader` (about 3,170-5,300; no change) and the random-text rule (from 5,680).

## Ran
- My own driver holds the three versions in one program (old and older as copies with another version number, sources compared by sha256), with overflow checks and debug assertions. No comparison was made with the wrong programs that were in `bin/` at first. The inputs under Findings were repeated with the corrected `bin/redact-*`, whose sha256 differ.
- 2.3 million generated texts of one or more lines (commands, names, types, calls, nested values, wrappers, all separators), new against both others, by counting the parts of each secret that are shown. New shows more than old in 2, more than older in 101; new hides more than old in about 210,000. In 1.5 million of them I checked every loss: each loss against older has `openssl` in it. A further run of 3 x 800,000 was stopped by its time limit and is not counted.
- Panics: 900,000 texts, mutated with characters of several bytes, quotation marks and escapes, through `mask_secrets`, `redact`, `safe_message`. None.
- Time: 337 units, single and mixed, at 32 KB and 128 KB, the worst at 256 KB and 1 MB, each version.
- About 175 lines by hand; `aegisq scan` with the four writers.

## Verdicts
| File | Verdict | sha256 |
|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | approve (for what was read; list B below) | `b202ba30c131f713d2f0fc044d7d15d0003c9ee0addeceb22dfb9a02e60e505b` |

## Old findings
| id | Result | Tried beyond the original input |
|---|---|---|
| MA-1 | fixed | `mvn -password .. -passphrase ..`, `gpg -passphrase` after a pipe, backticks, `&&`, new lines |
| MX-1 = MB-1 = MA-5 | fixed | generated calls behind words such as `match`, `PROGMEM`, `yield from`, `Dict[str, str]`, `[u8; 4]` |
| MA-3 = MB-2 = MX-3 | fixed | `x=Bearer ..`, several words after `a=` |
| MA-4 = MX-2 | fixed | `{ "api_secret": v="..` , an apostrophe before it |
| MA-2 = MB-3 = MX-7 | partly | see MX-1 below: a password with `Pass`, `Key`, `Secret` in it is still shown |
| MA-6 | fixed | `-cipher`; `-pcipher9` is still masked as a password |
| MX-4, MX-5 | now written down as limits | |

## Findings

**MX-1 (low, older than this candidate: old has it, older did not; list B): what is left of MA-2.** `untrusted.rs:1990-2050`.
`mysqldump db > d; openssl md5 d; $DB -pSecretTiger9`

| new | old | older |
|---|---|---|
| shown | shown | masked |

`-pMyPassword1`, `-pAdminKey9`, `-pSecret123` do the same; `-ptiger-lily` is masked by new. It reaches the JSON report and the CBOM (from `subprocess.run("..", input=hashlib.md5(..).digest())`), not Markdown or SARIF.
Cause: after `openssl`, `-p…` is left alone if the whole word sounds like a secret name (`named_secret("pSecretTiger9")`), as `-passin` does; a password can sound so too.
Why low: it needs `mysql`, then `openssl`, then a client that is not known by name (`$DB`, `/opt/mysql`), within 256 bytes. `$DB -pSecretTiger9` alone is shown by all three. `mysql`, `$MYSQL`, `/usr/bin/mysql` in the third place are masked.
Fix: leave it alone only for the real options of `openssl` (`-pass`, `-passin`, `-passout`, `-psk`, `-proxy_pass` and the like), or a line in the limits.

**MX-2 (info, new, list B): a value that runs over `&&` takes the next name with it.** `untrusted.rs:2064-2071`.
`mysql x; /usr/bin/openssl kdf -pkeyopt key:a9&&password tiger9lily`: old and older mask `tiger9lily` and show `a9`; new masks `a9&&password` and shows `tiger9lily`. With blanks around `&&` new masks both. Without `mysql` in front all three show it.
Cause: `shell_word` does not stop at `&`. New now reads the value of `-pkeyopt` here (which is right), and goes on after it. This is the cause of one of the 2 losses against old; the other is of the same kind (`-pkeyopt key:PassTiger7 -ubob:x`, where old took the made-up value for a name). No real command looks like this.
Fix: end an unquoted word at `&&`, or go on right after the option, not after its value.

**MX-3 (low, older, list B): a whole setting in quotation marks, with a blank in the value.** The branch `env && upper && of_environment` in `named_values_as`.
`docker run -e "DB_PASSWORD=tiger lily" img`, `export "DB_PASSWORD=tiger lily"`, `- "DB_PASSWORD=tiger lily"` (Compose), `["-e", "DB_PASSWORD=tiger lily"]`: all three show `DB_PASSWORD=[REDACTED] lily`. In the JSON report and the CBOM too, not in Markdown or SARIF.
Cause: the value ends at the first blank, also when a quotation mark opens right before the name. The head of the module does not list this. Fix: up to that quotation mark when one stands before the name; or a line in the limits.

**MX-4 (info, older, list B): forms of YAML and types that no limit names.** Shown by all three: `password: &pw tiger-lily`, `password: [tiger-lily, 9lily]`, `password: Map<String, u8>=tiger-lily` (`Option<String>=` is masked). A line in the limits is enough.

## Checked without a finding
- **The condition that skips the second reading.** By reading: `Whole` takes each of the three decisions as b6f67ba did, `Parts` as 6edadcd did, and `two` is set at each place where they part. Up to the first such place both readings are in the same state, so skipping cannot lose anything, and together they cover what both older versions cover in this rule. The generated texts agree: no loss came from it.
- Several names on a line, names in values, `\n`, `\r\n`, a backslash at a line's end.
- `mysql` and `openssl` in both orders with `;`, `|`, `&&`, `&`, new lines; `opensslx`, `openssl-tool`, `sudo`, `$(..)`; `-passin`, `-pass`, `-psk`, `-proxy_pass`, `-pkeyopt`, `-pin`. Without a separator before `openssl` both readings are masked.
- `-port`, `-path`, `-print` and the like stay; `-pport9lily` and `-pcipher9` are masked.
- Time: no unit grows faster than its text. Ratios of up to 12 for four times the text at 32 KB are noise of a shared machine: the same units take 2 to 5 times as long from 256 KB to 1 MB. Slowest at 1 MB: new 2.0 s, old 1.7 s, older 0.8 s. Old has the same high ratios at 32 KB. Restarting inside values shows no extra growth.

## Not checked
`Reader` and the random-text rule by reading; `tests.rs` but for `thirteenth.rs`; texts over 1 MB; archives, images, `probe`; Windows. My count of shown parts does not see a loss of a text that is not one of the made-up secrets.
