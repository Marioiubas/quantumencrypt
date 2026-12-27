# U1: masking of secrets

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `6edadcd89b45b1300cdddece6585d4f21763fe262724ff4a622ca6cbc8620b46`, compared with `b6f67ba` ("old"). Reports: [MA](reviewers/MA.md), [MB](reviewers/MB.md), [MX](reviewers/MX.md) (adversary), [V](reviewers/V.md) (lead).

## Verdict

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `f454f3e7d5c3c3309c37e7a3f3db81ab738ce06a023087778d968fa85ed97adb` | **changes requested** | none on the verdict; on severity, see below | list A: MA-1 high; MX-1 = MB-1 = MA-5, MA-3 = MB-2 = MX-3, MA-4 = MX-2, MA-2 = MB-3 = MX-7 medium. List B: MB-4, MA-6, MX-4, MX-5 low; MX-6 info |

`material.rs` and `material/shapes.rs` are unchanged and were approved earlier.

**In short:** the reported inputs of the last review are masked now, and on 3.5 million lines of real source no real secret is lost (MB). But three of the fixes each show secrets that the old program hid. All three reviewers came to this without knowing of each other, and the lead repeated every finding of list A.

## Read and checked

MB read the product code but for the tables of names (skimmed). MA and MX read the change and the parts it touches, not the `Reader` (about 3,170 to 5,300), which has no change. Several million generated lines through the old and the new program; about 1.8 million random texts without a panic; time grows with the length of the text (the reading of inner literals is up to 12 times slower than before, still in proportion).

## List A

### MA-1, high, new: after `mysql`, the password of the next program is shown
`untrusted.rs:1938-1959` (`of_mysql`), used at `:1996-2023`.
Input: `cd /tmp;mysql -u root db; tool -passphrase tiger-lily`. Old: `-passphrase [REDACTED]`. New: `-p[REDACTED] tiger-lily`. Also `X=$(mysql …); java -jar x.jar -password …` and `./mysql_dump.sh && signtool sign -password …`.
Cause: `mysql` is known after more signs now, but its reach ends only at `openssl`. In its reach `-passphrase` is read as `-p` with the password `assphrase`, and the real one is left.
**Fix:** end the reach of `mysql` at `;`, `|`, `&`, `)` and a new line; and let a long option that is known (`-password`, `-passphrase`, `-passin`) come before `-p…`.

### MX-1 = MB-1 = MA-5, medium, new: the literal in a call is shown when an unknown word stands before the call
`untrusted.rs:1632-1636` and `is_before_call` (`:1819`).
Input: a Rust file with `let signing_key: &[u8] = match base64::decode("tigerlily") { … md5::compute(v) … }`. The JSON report of the old program has `decode("[REDACTED]")`, that of the new one the text (repeated by the lead). Also `yield from`, `co_await`, a macro in C, and Ruby `password => Digest::SHA1.hexdigest String("…")`.
Cause: for `password=tigerlily login("bob")` the loop stops at two words before a bracket, unless the first is one of 20 words. The literal is then masked by nobody.
**Fix:** mask the first word and the literal. MX and MB each tried a small change in a copy that hides the forms they had found: MX masks the literal before the `break` (the 75 tests of the module pass); MB stops only when the operator had no blanks around it. A longer list of words does not close it.

### MA-3 = MB-2 = MX-3, medium, new: a value after `name: word=` or `name: Type<x>=` is shown
`untrusted.rs:1788-1808` (`is_type_before`), used at `:1602`.
Input: `authorization: header=Bearer tiger-lily`, `password: Option<String>=tigerlily9`, `password: list[str]=tiger-lily`, `password: value=correct horse battery staple`. Old: all after `=` is masked. New: shown, for the last one from the second word on.
Cause: when the text before `=` is refused as a type, the value is read from there; with `<` or `[` in it, it counts as an expression and is shown.
**Fix:** in doubt mask both: what stands before the `=` and, as the old program did, what follows.

### MA-4 = MX-2, medium, new: a quoted name, a word, and a literal
`untrusted.rs:1799-1801`.
Input: `"password": value="tiger-lily"`, `{ "secret": s="tiger lily" }`. Old: masked. New: `"password": [REDACTED]"tiger-lily"`.
Cause: quotation marks are counted from the start of the line to the start of the name, so the mark that opens the name counts as an open literal.
**Fix:** count up to the place that is asked about, not to the name.

### MA-2 = MB-3 = MX-7, medium, new: `mysql …; openssl …; $DB -ptiger-lily`
`untrusted.rs:1952-1958`. After `openssl` nothing brings `mysql` back but its name. Old hid it, by luck, as MB says. It closes with MA-1 if a `-p` with text joined to it, after a program that is not known, is masked when `mysql` stands on the line.

## List B

MB-4 (`auth_token: method=HMAC-SHA1` hides the name; the safe side), MA-6 (`-cipher` becomes `-cip[REDACTED]`; goes with MA-1), MX-4 (`.\mysql.exe`, `../mysql`; older), MX-5 (double quotes in backticks; older), MX-6 (slower, in proportion). From the lead: names in a map that are no secret names (`DB_PASSWORDS={"bob": "…"}`), a second item in a list, a value before `and` or `or`, and what is left of XU-3 (`; sudo openssl`, `/usr/bin/openssl`, ` ;openssl`). All are as in the old program; `7691e3b` hid the first and last form of XU-3. A line on each in the text at the head of the module is enough.

## Old findings

| Finding | Result |
|---|---|
| UA-1 | **fixed** |
| XU-1 = UB-2, UA-2 | reported inputs **fixed**; the fix brought MA-3 and MA-4 |
| XU-2 = UA-4 | **fixed** |
| UB-1 = XU-6 | **fixed**; the fix brought MX-1 |
| UA-3 | **fixed**; the fix brought MA-1 |
| XU-3 | **partly** |

## Dissent

No reviewer approves. MA holds MA-3 and MA-4 for high; MB and MX hold MA-3 and MA-2 (MB-3) for low or information, as few real lines look like that. **Decision:** medium for MA-2 to MA-4, as each undoes a protection that was there; high for MA-1, as `mysql` beside another program in one line of a script is common, and a whole password is shown. A report shows such a line only when a finding is on it or near it.

## Not checked

`tests.rs`; the reader of code but for what the change touches; Windows.
