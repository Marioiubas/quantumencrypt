# Reviewer MA: crates/aegisq-core/src/untrusted.rs
> AI review. No human reviewed anything recorded here.

## Read
- `untrusted.rs` 1-6420, all product code. Closely: the module text, 631-710 (merging of spans), 1502-2210 (`mask_literals`, `named_values`, `named_values_as`, `is_type_before`, `is_before_call`, `command_values`), 2205-2560 (`Commands`, `attached`, `shell_word`, `word_secret`), 2780-2830 (`after_type`), 5411-5460 (`inner_values`). Once and less closely: `Reader` (3160-5285), word lists, rule 5.
- `tests/thirteenth.rs` 1-106, the whole diff, and the diff `older`-`old` of the file.
- Not read: `tests.rs` and the other test modules; the callers in other crates.

## Ran
The first comparison was void (`old` and `older` were copies of `new`) and was thrown away. All numbers below are from the corrected programs (three different sha256 checked).
- 1,000,000 lines of an own grammar (31 names, 24 types, 15 operators, 25 words before a call, 22 calls, 31 commands, 35 options, 15 separators, 23 wrappers, 15 % with a stray character).
- 600,000 lines of random tokens with multi-byte characters: no panic, no secret shown by `new` that either other program hid.
- 118,446 different lines with a secret-like word from 12,807 real source files (crates, Python, Perl, this repository without `docs/review`): `new` shows more than `old` or `older` in 0 lines, differs from `old` in 4 and from `older` in 14.
- Time at 64 KB / 256 KB / 1 MB for 27 repeated units: all in proportion, slowest 61 / 259 / 1,054 ms (`mysql -p`; old 1,202 ms, older 518 ms).
- `aegisq-new scan --format json` on own Python files. `aegisq-old` and `aegisq-older` were not there yet, so end to end was seen for `new` only.

## Verdicts
| File | Verdict | sha256 |
|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | approve, with MA13-1 and MA13-2 written down or fixed (both list B) | `b202ba30c131f713d2f0fc044d7d15d0003c9ee0addeceb22dfb9a02e60e505b` |

## Old findings
| Id | Result | Tried beyond the original input |
|---|---|---|
| MA-1 | fixed | `mariadb … && gpg --batch -passphrase x`, `(mysqldump db)\|7za a -password x`, `keytool`, `jarsigner`, `@mysql`, `$(MYSQL)`; both the joined text and the next word are masked |
| MA-2 = MB-3 = MX-7 | **partly** | `$DB -ptiger-lily`, `-NBpx`, `-p'a b'` after `openssl` are masked; a password with a secret word in it is not: MA13-1 |
| MA-3 = MB-2 = MX-3 | fixed | `Annotated[str, Field(min=1)]=x`, `dict[str, int]=x`, `note=four words`, `value=Digest x` |
| MA-4 = MX-2 | fixed | `'api_secret': v='x'`, backticks, `("db_password": Value = "x")` |
| MX-1 = MB-1 = MA-5 | fixed | `comptime`, `suspend`, `throw`, `sprintf lc trim(`, a macro of C, `b"x"`; no list of words is needed any more |
| MA-6 | fixed for `-cipher` and `-ciphersuites`; the same cause is left for other options: MA13-2 | |

## Findings
### MA13-1, low, older (hidden by `older`, shown by `old` and `new`), list B: after `mysql …; openssl …`, a joined password that contains a secret word is shown
`untrusted.rs`, `command_values`, `let long = …` and `if !(long && openssl)`.
- Input: `mysql -u root; openssl version; $DB -pSecret123 shop`. Also `-pMyPass1`, `-pRootPwd9`, `-ppassword`, `-pmonkey` (ends in `key`), `-pmy_secret_lily`.
- `older`: `-p[REDACTED]`. `old`: shown. `new`: shown, while `-ptiger` in the same place is masked.
- End to end, `new`, in a Python literal beside `hashlib.md5(x)`: evidence `$DB -pSecret-lily9 [REDACTED]`. The password is shown and the name of the database is hidden.
- Cause: `long` asks `named_secret` of the whole word `pSecret123`. That says "secret option", so after `openssl` the word is taken for an option with its value in the next word. 699 of the 1,000,000 lines are of this kind; but for the 2 lines of MA13-3 it is the only kind where `new` shows what `older` hid.
- Why list B: it needs `mysql`, then `openssl` at the start of a command, then a client that is not known by name (`$DB`, `../mysql`), in 256 bytes. `mysql` named again brings the masking back. Nothing is shown that `old` hid.
- Suggested fix: let only the real options of `openssl` (`-psk`, `-pass`, `-passin`, `-passout`, `-pkeyopt`, `-srppass`) and the plain long ones (`-password`, `-passphrase`) count as `long` there, not every word that `named_secret` accepts. Or one line under "Limits".

### MA13-2, low, new against `old` (`older` had it), list B: options of `openssl` are cut, an algorithm name among them
Same place; the exception holds `-cipher` and `-ciphersuites` only.
- Input: `mysqldump db | openssl enc -aes-256-cbc -pbkdf2 -out x`, a usual line of a backup script. `old`: unchanged. `new` and `older`: `-p[REDACTED]`. Also `-pubin`, `-paramfile`, `-provider`, `-psk_identity`, `-srpuser`.
- End to end, `new`: evidence `mysqldump -u root shop | openssl enc -des3 -p[REDACTED] -out d`.
- Effect: the evidence hides that PBKDF2 is used and looks as if a password stood there. The module text says that names of algorithms stay. No secret is shown, and the finding itself is not changed.
- Suggested fix: after `openssl`, leave a fixed list of its options that start like this (`-pbkdf2`, `-pubin`, `-pubout`, `-paramfile`, `-provider`, `-propquery`, `-psk_identity`, `-srpuser`). It is the same place as MA13-1.

### MA13-3, info, new, list B: a neighbour that was hidden by luck is shown
`mariadb -pkeyopt key:my_secret_lily -ubob:tigerlily9`: `old` and `older` show `my_secret_lily` and hide the next word; `new` hides the first and shows `-ubob:tigerlily9`. 2 lines in 1,000,000, the only ones where `new` shows what `old` hid. `-ubob:x` is no password for `mysql`. No change needed.

### MA13-4, info, older (all three), list B: `token: std::map<a,b>=tiger-lily` is shown
A comma between `<` and `>` ends the type in `after_type`. A form that is not known yet.

## Checked without a finding
- Second reading: `Parts` is `old` exactly and `Whole` is `older` exactly in this function. Both start in the same state and take the same path up to the first place where they differ. All three such places (type before `=`, word before a call, value that is read again) set `two` before any `continue` or `break`, so `two == false` means equal results. State (`i`, `at`, `colon`, `value_end`) is local to each reading. Spans are only added and are merged as a union, and no rule reads the spans of another, so the result covers both.
- `command_values`: `i` moves on in every path: `end >= at > i`, or the branch for options (`len.max(1)`), or `value.end.max(i + 1)`.
- False masking by the two readings: 3 real lines of code newly hide a separator (`match key.contains('\\')`), none an algorithm or a file name.
- Slices: `at` and `end` come from ASCII or from `boundary`; 1.6 million generated lines without a panic.

## Not checked
End to end on `old` and `older`; Windows; the test suite was not run; the callers in other crates.
