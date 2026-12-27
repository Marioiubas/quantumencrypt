# Reviewer MX: crates/aegisq-core/src/untrusted.rs
> AI review. No human reviewed anything recorded here.

All secrets below are made up. "old" is b6f67ba, "new" is 6edadcd.

## Verdict
`crates/aegisq-core/src/untrusted.rs`, sha256 f454f3e7d5c3c3309c37e7a3f3db81ab738ce06a023087778d968fa85ed97adb: **changes requested** (MX-1; MX-2 and MX-3 have the same kind of cause and are best done with it).

## Read
The whole diff of the file and `tests/twelfth.rs`; of the file lines 1-420, 629-693, 1215-2110, 2732-3165, 5299-5630. The rest (`Reader`, 3170-5298, and random text, 5632-6372) was not read, only tested.

## Ran
- About 250 lines by hand, 36,940 of the form `name = word f("x")`, and 1.3 million built at random (names, types, operators, wrappers, quotation marks), old against new.
- Panics: 897,783 random, cut and joined texts with characters of several bytes through `mask_secrets` (overflow checks on), and 83,000 texts of 1 to 4 lines through `Context::redact`, `redact_from`, `safe_*`, `markdown_*`, `sarif_text`. No panic.
- Time: about 95 chosen units and 568 random ones at 32 to 256 KB, 16 at 64 KB, 256 KB and 1 MB. The machine was shared; the times are rough.
- End to end: `aegisq scan` with `-f json|cbom|markdown|sarif`, old and new.

## Not checked
Files read through archives and images, `probe`, the AI path, Windows, texts over 1 MB. No random comparison of old and new over several lines, only 14 by hand.

## Findings

**MX-1 (medium, new, list A): the literal in a call is shown when a word that is not in a list of 20 stands before the call.** Lines 1634 and 1819 (`is_before_call`).

| Input | Old | New |
|---|---|---|
| `let signing_key: &[u8] = match base64::decode("tigerlily") { ..Md5..` | masked | shown |
| `password: Optional[str] = yield from self.vault.decode("tigerlily", hashlib.md5)` | masked | shown |
| `static unsigned char hmac_key[16] = PROGMEM xor_str("tigerlily", MD5(d, n, out));` | masked | shown |
| `std::string password = co_await vault.get("tigerlily", MD5(d, n, out));` | masked | shown |
| `password => md5_hex encode_utf8("tigerlily"),` (Perl, which is not scanned) | masked | shown |

The first four reach the JSON report through `aegisq scan` (Rust, Python, C, C++), and the CBOM showed more of the secrets with new than with old (7 against 3 in the test directory). Markdown and SARIF hold no excerpt, so nothing reaches them.
Cause: for `password=tigerlily login("bob")` the loop now stops at two words, and then the literal is not masked at all. `match`, `yield from`, `co_await`, `async`, `throw`, `typeof`, macros of C and `BINARY` of SQL are not in the list. Often `code_literals` still masks it, but not after a type in brackets (`&[u8]`, `Optional[str]`, `x[16]`), and not for `get`, `fetch`, `open`, `resolve`. For those last ones the text is often only the name of a setting, which is less serious.
Fix: a longer list will always miss a word. Stop as now, but mask the literal in the call too, unless it names an algorithm. I tried this in a copy (8 lines before the `break`): the first three and the last row are masked again, `# password=tiger9lily login("bob")` stays masked, and all 75 tests of the module pass.

**MX-2 (low, new, list A with MX-1): a name in quotation marks, a word, and `="x"`.** Line 1799 (`is_type_before`).
`const h = ({ "secret": s="tiger lily" }) => crypto.createHash('md5')...`: old masks `tiger lily`, new shows it, in the JSON report too. Without quotation marks around `secret`, or with spaces around `=`, it is masked; so it is with a new name that is secret itself (`"password": pwd="x"`).
Cause: `in_literal` counts quotation marks from the start of the line to the START of the name, so the mark that opens the name counts as a literal that is still open. Count to `at` instead. An odd mark earlier on the line does the same.

**MX-3 (low, new, list A with MX-1): a value after a type that is not in the list, without quotation marks.** Lines 1792-1804.
`h = hashlib.md5(x)  # password: List[str]=tigerlily9`: old `List[str]=[REDACTED]`, new shows all. The same with `char[]`, `Vec<u8>`, `[]byte`, `[u8; 4]`, `Union[str]`; `str` and `Optional[str]` are right.
`# passphrase: horse=correct battery staple`: old shows `horse=` and masks the rest; new masks `horse=correct` and shows `battery staple`.
Cause: the text before `=` is no longer a type, so the whole is one value, and `[`, `<` or `(` in that make it an "expression", which is shown. Fix: when the text before `=` is refused as a type, mask what follows the `=` as before, and the text before it too.

**MX-4 (low, older, list B): `mysql` by a path that is not `bin`.** Line 1946.
`.\mysql.exe -u root -ptigerlily db`, `../mysql -u root -ptigerlily`, `C:\tools\mysql.exe ..`, `~/mysql ..`, `!mysql ..`: shown by both, and in the JSON report from `subprocess.run(r".\mysql.exe ..", input=hashlib.md5(..).hexdigest())`. The change added `./mysql` and `bin\mysql`; the cause (only some beginnings are known) is still there. `/lib/mysql` is left out on purpose, so a line in the limits is enough.

**MX-5 (low, older, list B): a call in a literal between backticks with `"` inside.** Line 5372 (`calls`).
``q(`SELECT AES_ENCRYPT("a","tigerlily")`, md5.Sum(x))`` (Go, JavaScript): shown by both. The same text with `'` inside is masked. `calls` asks for a `'` somewhere on the text, so this pair of marks is never read.

**MX-6 (info, new): the new reading of inner literals costs more, but grows with the text.**
At 64 KB, 256 KB, 1 MB, in ms: `["('` repeated, old 25, 97, 427, new 306, 1500, 4981; `f('a",` old 54, 211, 505, new 349, 1119, 3865. No unit was found whose time grows faster than the text. Excerpts and names are cut near 4 KB before these rules, so a scan does not pay this.

**MX-7 (info, new): `mysql -u root ; openssl md5 ; -ptigerlily`** is masked by old and shown by new (line 1955). No real command looks like this.

Known limits that I met again, shown by both: `# password=tiger9lily and login('bob')` (also `if`, `or`, `in`), `# password: tiger9lily=x9(`.
