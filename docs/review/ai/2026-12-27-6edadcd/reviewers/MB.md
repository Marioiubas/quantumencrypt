# Reviewer MB: crates/aegisq-core/src/untrusted.rs

> AI review. No human reviewed anything recorded here.

**Verdict: changes requested** (MB-1, MB-2).
sha256 f454f3e7d5c3c3309c37e7a3f3db81ab738ce06a023087778d968fa85ed97adb

## Read
- The whole diff b6f67ba..6edadcd of this file, and the file itself: lines 1-2560, 2565-2790 and 3000-6372 as source;
  2790-2999 (tables of call names) only skimmed, the last part not at all. The file of tests (`tests.rs`): not read.

## Ran
- Both masking programs on about 3.54 million different lines of real text: Rust crates and /usr/lib/python3 (1,016,729),
  /usr/include, /usr/local/lib, Perl, Vim, bash-completion, /usr/share/doc and aegisq-discovery (2,507,262), CMake, X11 and
  GTK files (15,489). They differ in 15 lines. No real secret is lost; three false masks are gone, the rest hide more.
- 260,000 lines with a made-up secret in one of 13 names, 11 operators, 14 texts before the call and 8 forms of literal, or in a command,
  most of them put into real lines: 5,807 that old hid are shown by new, 5,703 the other way round. Causes: MB-1 to MB-3.
- 400,000 lines of random pieces (quotes, escapes, U+3000, bidirectional marks, commands), overflow checks on: no panic.
- Texts of 75 KB to 1.2 MB of repeated pieces: time grows in proportion. The dearest is `f('"` repeated:
  600 KB took 0.26 s in old and 2.2 s in new (three more readings in `inner_values`). It stays linear.
- `aegisq scan -f json`, old and new, on small files in Ruby, Python, PHP, Rust, TypeScript, Kotlin, Java, shell.

## Invariants
- Order and boundaries: `merged` sorts and joins; the new code cuts only next to ASCII bytes. Holds.
- Progress: the new `i = at` in `named_values` is always after the name, so the loop advances; `value_end` is kept,
  so a value is not searched again for each name in it. Holds.
- A later pass only adds spans. The one new cut (`r.end` at the end of a line in `inner_values`) is on that pass's own spans. Holds.
- Cleaning of control and bidirectional characters: no line of it changed, and every control for direction is in the list. Holds.

## Findings

### MB-1 (medium, new, list A): `name => word call("secret")` is shown
`untrusted.rs:1632-1636`, `named_values`. A Ruby file:

    DEFAULTS = {
      user => "bob",
      password => Digest::SHA1.hexdigest String("tiger-lily"),
    }

Evidence of the SHA-1 finding in the JSON report:
- old: `password => Digest::SHA1.hexdigest String("[REDACTED]"),`
- new: `password => Digest::SHA1.hexdigest String("tiger-lily"),`

The same in PHP: `$a = [password => new Digest md5("tiger-lily")];`. By masking alone also
`password => md5_hex encode_utf8("tiger-lily")`, `my $secret = pack H2 join("tiger-lily")`,
`password = Base64.decode64 fetch("tiger-lily")` (here new masks `Base64.decode64` and shows the literal).

Cause: the new test for `password=tigerlily login("bob")` stops at any two words before a bracket that `is_before_call`
does not know. The reader of code normally covers for it, but it takes a bare name before `=>` for an arm of a match, and
skips the argument of `fetch`, `join` and the like. This rule was the only one that masked those literals.
The condition is wider than its purpose: a value that ends at a blank needs an operator without blanks.
Suggested fix, tried in a copy: `if !spaced && value == op_end && words.rsplit_once(' ')...`. With it every form above is
masked again, and `password=tigerlily login("bob")` still gives `password=[REDACTED] login("[REDACTED]")`.

### MB-2 (low, new, list A): a value after a generic type is shown
`untrusted.rs:1602` and `is_type_before`, 1788-1808. The Rust-like line
`fn f(password: Option<String>=tigerlily9) { let x = Md5::new(); }`, evidence of the MD5 finding:
- old: `password: Option<String>=[REDACTED]`
- new: `password: Option<String>=tigerlily9`

Also `password: Vec<u8>=tiger-lily`, `password: list[str]=tiger-lily`, and with a quoted name even a literal:
`"password": Option<String>="tiger-lily"`.
Cause: `is_type_before` says that `Option<String>` is no type, so the value is read from `Option`; it ends at `<`, is one word,
and is shown. What is after `=` is not looked at again. No language I know has the form without quotation marks, hence low.
Suggested fix: count it as a type when the text before `=` has `<` or `[`; or mask the part after `=` as well when the first part is shown.

### MB-3 (low, new, list B): `mysql` before `openssl` on a line, then a command that is not known by name
`untrusted.rs:1952-1957`, masking alone:
- `mysql -u a -h b; openssl rand 4; $DB -ptigerlily`: old `-p[REDACTED]`, new `-ptigerlily`
- `echo mysql; openssl x |./mysql -ptigerlily`: the same (`./` is taken off only at the start of a word, not after `|`)

Cause: `openssl` after `;`, `|` or `&` now ends the reach of `mysql`. For `$DB` old was right by luck.
For `|./mysql`, take `./` and a path off in the first test of `is_one` too. Or state it as a limit.

### MB-4 (low, new, list B): the name of an algorithm after `x=` in a value is hidden
`auth_token: method=HMAC-SHA1`, `secret: type=hmac-sha256`, `password: enc=DES`: old shows them, new gives `auth_token: [REDACTED]`.
End to end: `const h2 = crypto.createHmac("sha1", k); // auth: token: type=hmac-sha1` loses the end of the comment. In no case that
I found did the algorithm of the finding itself vanish from a line where old kept it. `alg=`, `hash=`, `cipher=` and
`algorithm=` still show it. Cause: `is_type_before` allows for an algorithm only after a name of a key, not of a secret.
Suggested fix: also when `is_algorithm_text(value) && !is_plain_text(value)`; or state it.

## Checked and found right
- Seven of the forms that the head of the file newly lists as limits: old and new do the same, as it says.
- `mysql` after `;`, `&&`, `$(` and `|`, nested settings in a literal (`SECRETS={"password": "x"}`), and SQL calls in
  a literal are masked better than before.

## Not checked
- `tests.rs`; the rates of the table for random text; the callers' choice of function in other crates;
  most of /usr/share outside the folders named above; excerpts of `Context` over more than a few lines.
