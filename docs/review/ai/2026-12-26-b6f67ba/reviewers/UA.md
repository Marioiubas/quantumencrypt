# UA: review of the masking code

> **This is an AI review. No human reviewed anything recorded here.** Reviewer and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security. This is the report of one reviewer as it was given; the lead's decisions are in the report of the unit.

## Role and scope
Independent defensive review of one file at pin b6f67ba, compared with 7691e3b.

- `crates/aegisq-core/src/untrusted.rs`, SHA-256 `aca36ec07c8f381385a3661fd50589840048462c1572427f939b408e10fa500b`
- Read: the whole change, and nearly the whole file (6286 lines). Not read line by line: 1760-1795, and 5287-5480 and 1861-2420 outside the changed hunks. The tests in `untrusted/tests.rs` were not read.
- Callers were located and their use of context checked by search, not reviewed.

**Verdict: `untrusted.rs`: request changes**, for UA-1 (a small fix). UA-2 is worth taking with it. Everything else is a known-limit entry.

## What was checked, and how
| Check | Size | Result |
|---|---|---|
| Command lines x secrets x wrappers (`redact-new` / `redact-old`) | 23,256 | nothing newly shown |
| Calls and settings x secrets x wrappers | 57,834 | nothing newly shown |
| JSON, maps and lists as the value of a secret name | 39,600 | 5,652 newly shown (UA-1) |
| Value on a later line, through `Context::redact` | 80,864 | 175 newly shown, 19,302 newly masked. The ones looked at need a zero-width space, or an unquoted `-ptigerlily` after a comment: not valid code |
| Random texts, three seeds, overflow checks and debug assertions on | 182,796 | 0 panics, slowest text 51 ms, 126 newly shown; those read were mostly UA-1, UA-2 or broken syntax |
| 48 shapes of one long line at 16, 32, 64 and 128 KB | | all linear; at worst about twice the old time (572 ms against 268 ms at 128 KB) |
| Algorithm names in evidence, new against old | 73 lines | see UA-5 |
| End to end, `aegisq-new scan` and `aegisq-old scan` | 4 small trees | confirms UA-1, UA-3, UA-4 |

The matrices overlap in form, so the counts say how much was tried, not how many separate faults there are.

## Findings

### UA-1: a secret in JSON after a capital name or `--option` in a literal is shown again (medium, new, list A)
`untrusted.rs:1683-1690`, `1739-1741`, `1759-1760`.

Input, a Python file scanned with the built program:

    h = hashlib.md5(b'DB_SECRETS={"password": "tigerlily"}').hexdigest()

- Expected, and what the old program prints: `...DB_SECRETS={"password": "[REDACTED]"}...`
- Observed: `...DB_SECRETS=[REDACTED] "tigerlily"}...`

The same happens in JavaScript with `--secrets={"password": "tigerlily"}`, in PHP with `"SECRETS={'password': 'tigerlily'} run"`, and through `redact-new` with `=>` maps, unquoted keys and `SECRETS=a,"password": "x"`.

Conditions: the outer name is in capitals or starts with `--` and says it is a secret; it is inside a literal; and there is a blank after the inner colon. Without that blank (`{"password":"tigerlily"}`), or outside a literal in the plain `SECRETS={"password": "x"}` form, the value stays masked.

Cause: a value that starts with `{` is now read as one shell word. The word ends at the blank, so `{"password":` is masked and the scan goes on after it. The name `password` is never seen, so its value is not masked.

Fix: do not take the shell-word path when the word ends in `:` or `=>`, or when `{` is followed by a quotation mark or a `name:`. Or push the span but leave `i` at the start of the value, so that names inside are still read. Add the three lines above as tests.

### UA-2: `password: key= tigerlily` shows the value (low, new, list A with UA-1)
`untrusted.rs:1584-1594` (`padding`).

- Input `api_key: str= tigerlily`: new `api_key: [REDACTED] tigerlily`, old masks the value.
- A `=` directly after a word and before a blank is now taken for base64 padding, so the type word is masked instead of the value. A quoted value is still masked. The form needs a type without a blank before `=` and an unquoted value, which is rare.
- Fix: treat it as padding only when the text up to and including the `=` has a length divisible by four and is not a type word.
- Reproduced with `redact-new`, not end to end.

### UA-3: `mysql -p` is missed when the command follows a sign without a blank (low, older, list B; cheap to fix with UA-1)
`untrusted.rs:1874-1883` (`of_mysql`), which this change edited.

- End to end: `subprocess.check_output("X=$(mysql -u root -ptigerlily db); echo $X", shell=True)` inside `hashlib.md5(...)` shows the password in both programs.
- With `redact-new`, also shown: `a|mysql -p...`, `a;mysql -p...`, `a&&mysql -p...`, `./mysql -p...`, `C:\xampp\mysql\bin\mysql.exe -u root -p...`. `$(mysql -p...)` and `(mysql -p...)` are masked.
- Fix: split the words also at `|`, `;`, `&` and `$(`, and accept `./` and `\` before the name.

### UA-4: calls inside a literal of the other quote kind are shown (low, older, list B)
End to end, both programs:

    h = hashlib.md5("SELECT AES_ENCRYPT('x', 'tigerlily')".encode())
    h = hashlib.md5(subprocess.check_output(['php', '-r', 'echo hash_hmac("md5", "x", "tigerlily");']))

The escaped form `AES_ENCRYPT(\"x\", \"tigerlily\")` is masked. SQL in a program is normally written the first way, so this is the limit most worth documenting or closing. It needs a finding on the same line to reach the report.

Other older forms that are shown (list B): `auth = ("bob", "x")` with blanks around `=`, positional `pymysql.connect("h", "root", "x")`, `ctx.load_cert_chain(a, b, "x")` (these three end to end); `cx_Oracle.connect("scott", "x", ...)`, `imap_open`, `simple_bind_s`, `new Sequelize`, `Credentials.basic`, a comment line between `password:` and its value, and `docker login -p`, `redis-cli -a`, `7z -p` (`redact-new` only).

### UA-5: some algorithm names are hidden in evidence (info, new)
- `login("bob", "sha1")`, `auth=("MD5", "DES")` and `getConnection("MD5", "DES", "RC4")` now hide the last word, as it stands where a password does.
- `mysql db | openssl s_client -cipher DES-CBC3-SHA` now prints `-cip[REDACTED] DES-CBC3-SHA`. The algorithm stays; only the option name is damaged.
- No case was found where the output names a wrong algorithm.

## Looked suspicious, refuted
- Slices at places that are not character boundaries, `depth` and length underflow, escapes at the end of the text: read, and none panicked in the fuzz runs.
- Repeated reading of backslashes and names on one long line: bounded, measured linear.
- `MAX_PLACES` (65,536) ending multi-line masking for the rest of a file: tried with 90,000 marked places before `hmac.new(\n b"tigerlily"`; still masked, end to end too. Not reproduced.
- `MAX_INNER` = 4 levels: a documented limit.

## Not checked
- The tests of the file, and the parts named under scope.
- Whether every caller of plain `redact` (`suppress.rs:78`, `protocols.rs:193`, probe errors, `ai/credentials.rs:741`) can hold a secret that starts on an earlier line. Source findings do use `Context`.
- Long fuzzing, and platforms other than this Linux machine.
- Most of the 126 fuzz differences were counted but not printed, so a further rare form may be among them.
