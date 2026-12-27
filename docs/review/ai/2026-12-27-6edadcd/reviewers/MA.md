# Reviewer MA: crates/aegisq-core/src/untrusted.rs
> AI review. No human reviewed anything recorded here.

Verdict: **changes requested**
sha256 f454f3e7d5c3c3309c37e7a3f3db81ab738ce06a023087778d968fa85ed97adb (previous candidate: aca36ec0...)

## What was done
- Read: the whole diff to b6f67ba, and lines 1-620, 629-1130, 1329-2812, 4744-4838, 5254-5715 of the file.
- Ran: 500,000 generated lines (5 seeds; names, operators, types, calls, 23 commands, 21 options, SQL, JSON, wrapped in literals,
  with non-ASCII secrets) through both harnesses: about 35,000 differ, no panic. In 6,915 the new program shows more of the secret:
  MA-1 4,537; MA-2 433; MA-3 472; MA-4 111; MA-5 852; 509 calls after `name: word=` (cause of MA-3 or MA-5); 1 artefact of the
  generator (`x9` and `tiger` name algorithms). Sorted by a script on the form of the line, with about 100 read by eye.
- About 150 lines by hand, and one directory scanned with both programs (MA-1, MA-2, MA-3 reach `evidence` in the JSON report).
- 12 repeated texts of 50 KB, 200 KB and 800 KB for the new loops.
- Not checked: `Reader` (3165-5250) except `operator`, `byte_lists` and the tests of randomness (5716-6370), all without change here;
  the test file; the shares of random text in the table.

All spans are joined at the end, so a loss can only come from the control flow of `named_values` and `command_values`.
That is where all five are. Each is a regression: the old program hides the secret.

## Findings

**MA-1, high, new, list A. `-p` of `mysql` swallows the option of another command** (`of_mysql`, 1938-1959; branch at 1996-2023)
- `cd /tmp;mysql -u root db; tool -passphrase tiger-lily`
  - old `... tool -passphrase [REDACTED]`, new `... tool -p[REDACTED] tiger-lily`
- `X=$(mysql -N -e "select 1"); java -jar x.jar -password tiger-lily`: the same
- `./mysql_dump.sh && signtool sign -password tiger-lily x.exe`: the same
- `C:\bin\mysql -u root db & tool -password tiger-lily`: the same
- `true;mysqladmin status; sudo openssl s_client -psk tigerlily9`: the same; also `-srppass x`, `-pkeyopt key:x`
- Cause: `of_mysql` now also knows `$(mysql`, `;mysql`, `./mysql`, `bin\mysql`. The branch then takes `-password` for `-p` with the
  value `assword`, masks that and goes on after it, so the rule for options never sees the word that follows.
- Older part: with `mysql -u root db; tool -password tiger-lily` the old program shows it too. The change makes this much wider.
- Fix: in that branch, if the whole option has a secret name (`named_secret`) or is one that `Commands` knows, mask the attached part
  and still read the option.

**MA-2, medium, new, list A. After `openssl`, `mysql -p` is no longer read** (`of_mysql`, 1952-1958)
- `mysql -u root; openssl version; $DB -ptigerlily`: old `-p[REDACTED]`, new `-ptigerlily`
- `mysql -e "select 1"; openssl version; docker exec db /opt/mysql -ptiger-lily`: the same
- Cause: a word `openssl` after `;`, `|` or `&` sets `found` to false for all that follows, also for a third command that is not
  `openssl` and that `is_one` does not know. The comment "the last command counts" is not what the code does: only the word
  `openssl` right after the separator counts, not `sudo openssl`, and no other command.
- Fix: the one of MA-1 makes the reset unnecessary.

**MA-3, high, new, list A. `name: word=value` masks `word=` and its first word, and shows the rest** (`is_type_before`, 1788-1808; used at 1602)
- `password: value=correct horse battery staple`
  - old `password: value=[REDACTED]`, new `password: [REDACTED] horse battery staple`
- `secret: password=correct horse battery`: old `secret: password=[REDACTED]`, new `secret: [REDACTED] horse battery`
- `authorization: header=Bearer tiger-lily`
  - old `authorization: header=Bearer [REDACTED]`, new `authorization: [REDACTED] tiger-lily`
- `proxy_authorization: auth=Basic tiger-lily`: the same
- `# pin: [u8; 9]=tigerlily9`, `password: Foo<str>=tigerlily9`, `SECRETS: char *=tigerlily9`: old masks the value, new masks nothing
- Cause: if the word is no type, the value starts before it. The tests for a passphrase and for a scheme then fail on `value=correct`
  and `header=Bearer`; a value that starts with `[` is an expression; and `Foo<` and `char *` end the value before the `=`.
- Fix: where the two readings differ, take both: mask from the colon, and also what the old reading masks after the `=`.

**MA-4, high, new, list A. `"name": word="value"` shows the value** (1800-1801)
- `"PASSWORD": value="tiger-lily"`
  - old `"PASSWORD": value="[REDACTED]"`, new `"PASSWORD": [REDACTED]"tiger-lily"`
- `{"password": default="tiger-lily"}`, `'PASSWORD': value='tiger-lily'`: the same
- `log("it's password: Token='tiger-lily'")`, `"it's pwd:auth='tiger-lily' y"`: the same after an apostrophe
- Cause: `in_literal(s, name, quote)` is asked at the first letter of the name, so it counts the name's own quotation mark (or the
  apostrophe of `it's`). The mark that opens the value is then taken for one that closes a literal. Only `value=` is masked.
- Fix: ask at the place after the name and its quotation mark; and as in MA-3, mask the literal after the `=` in either reading.
  The new sentence "An apostrophe without its pair earlier on a line turns text and code round" does not excuse it: old hides these.

**MA-5, medium, new, list A. A word before a call: the literal of the call is shown** (1632-1636)
- `password => scalar reverse("tiger-lily")` (Perl): old `reverse("[REDACTED]")`, new `reverse("tiger-lily")`
- `$user->update(password => crypt lc("tiger-lily"), $salt)`: the same
- `"pwd := async x.get('tiger-lily')"`: the same
- Cause: for a word that is not in the list of `is_before_call` the loop ends before it reaches the literal. After `=` `code_literals`
  finds it all the same; after `=>` with a bare name (an arm of a `match`), and in a literal, it does not.
  With `password=foo bar('x')` the first word is masked too, which is the gain that was meant.
- Fix: mask the first word, and go on to the literal as before. The list of 20 words is then not needed to hide a secret.

**MA-6, low, new, list B. The name of an option in evidence is damaged**
- `./mysql_dump.sh; sudo openssl s_client -cipher DES-CBC3-SHA`: new shows `-cip[REDACTED] DES-CBC3-SHA`, old leaves it whole.
  The algorithm stays. Same cause as MA-1 (`-ci` are flags, `p` takes `her`).

## What holds
- `i = at` (1781): `at` is always after the operator, so after the name; the loop makes progress. `value_end` keeps the word of the shell
  from being read again. 800 KB of `secret: password: x9 ` take 0.29 s (old 0.24 s), of `SECRET={"a",SECRET={` 0.40 s (0.37 s).
- `inner_values` reads more texts than before and only adds spans. 800 KB of `('"` take 3.1 s (old 0.4 s): slower, but in proportion to
  the length (50 KB: 0.14 s).
- Ranges: the new code cuts only next to ASCII characters; `merged` joins overlapping spans. No panic with overflow checks on.
- `starts_with_type` in `padding`: `password: Any=` is now shown (old masked it). A password of three letters that is a type; not counted.
- The new sentences of the module comment: each form in them was run (PIN, option with a path, `PWD={..}`, `\u003d`, `pymysql.connect`,
  `load_cert_chain`, `UsmUserData`, `PBKDF2HMAC(..).derive`, `md5('x' . $password)`), and each is shown as the comment says, by the old
  program too. None of them covers MA-1 to MA-5.
