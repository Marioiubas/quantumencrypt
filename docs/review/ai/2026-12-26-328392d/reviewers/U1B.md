# U1B: masking of secrets (`untrusted.rs`) and the parser process (`ast/process.rs`)

> AI review, one reviewer of several. No human reviewed anything recorded here. Reviewer and author are AI models, possibly of the same family, and can share blind spots. A clean result is not proof of security. Where reviewers differ, the summary of the lead decides.

Commit 328392d, compared with cfbac69 ("old"). This is an AI review.

**A limit on independence.** Late in the work, after all of phase 1 but four checks, a process listing of mine showed the text of reviewer U1A's report, which that reviewer was writing at that moment. I had not asked for it. The findings below were found before that, in my own runs. Reproductions made afterwards are marked (+). I took no finding or rating from that report. Where the two agree on `untrusted.rs`, do not count my report as a fully independent second opinion.

## Read

| File | SHA-256 | Read |
|---|---|---|
| `aegisq-core/src/untrusted.rs` | `3937799b0c7d570081503ca18b29336b9e73c06f3bd7c52fe97a4cbc54aa14ba` | whole code, `markdown_text` and `markdown_code` only in part; not its tests |
| `aegisq-discovery/src/ast/process.rs` | `2947d0f7107269c0782c41c6a089586deacb4acddceebcc3a237bb29652d1abf` | whole |
| `aegisq-discovery/src/ast/mod.rs` | `76648ccd3a96fd1c7b11a9e9b16b17b49df858e89a539d105c81a2ca6b4f1416` | the change, `fits`, `Bindings`, `render`, `analyze`; the rest not read |

Read in part: `ast/wrappers.rs` (`resolve`, the change), discovery `lib.rs` (counts), `scan.rs` (`parser`).

"Shown" means: the secret stands in `evidence` of `aegisq-new scan DIR --format json`. The invented secret is `tigerlily`. No finding was seen in which a masked value changes the name of an algorithm: masking is applied to what is reported, not to what is matched.

## Phase 1 findings

### U1B-1, low, older: usual forms of the commands and of SQL that the header names are shown
`untrusted.rs`, `command_values`; header lines 38-41. Each is one line of a `.py` file, before `; hashlib.md5(x)`:

| Input | Evidence |
|---|---|
| `os.system("curl -uadmin:tigerlily h")` (+) | all shown |
| `os.system("curl --user=a:tigerlily h")`, `"curl -su a:tigerlily h"` (+) | all shown |
| `os.system('mysql -u root -p"tigerlily" d')` (+) | all shown; `-p'tigerlily'` is masked |
| `os.system("sshpass -ptigerlily ssh h")` (+) | all shown |
| `q("CREATE USER a IDENTIFIED BY 'tiger''lily'")` (+) | `'[REDACTED]''lily'`: a doubled quote ends the value |
| `os.system("openssl enc -des3 -k tiger\\ lily -in a")` (+) | `[REDACTED] lily`: an escaped space ends it |

- Expected: masked. The header says that what these commands and `IDENTIFIED BY` "take as one" is masked, without an exception.
- Tried to refute: shell files are not scanned as code, and the line needs a second, cryptographic call. So this is rare. Long random secrets are caught by rule 5.
- Also shown by `redact` alone: `redis-cli -a x`, `requirepass x`, `<password><![CDATA[x]]></password>`, `password <- "x"` (R).
- Fix: read an attached value, `=`, a bundled `-su`, both quotes, a doubled quote and an escaped space; or name them under "Limits". List **B**.

### U1B-2, low, older: a function with a secret name is masked only for a bare literal
`untrusted.rs`, handling of `return` and `=>`; header line 38 ("what a function with such a name gives").
- `String getPassword(){ return new String("tigerlily"); }` before `MessageDigest.getInstance("MD5")`: shown (+).
- `const getApiKey = () => (process.env.X ? "tigerlily" : "b"); crypto.createHash("md5")`: shown (+).
- `const getPassword = function() { return 'tigerlily' }` and `return ('tigerlily')`: shown.
- `return "tigerlily"` is masked, also on a later line (new).
- Fix: read the expression after `return` like the right side of an assignment to that name. List **B**. I rate it low because "Limits" already restricts getters, and the line needs a cryptographic call.

### U1B-3, low, older: the second line of a literal that goes on after a backslash is shown
`const password = "tiger\` / `lily"; crypto.createHash("md5")` in a `.js` file gives the evidence `lily"; crypto.createHash("md5")` for line 2. The same in C (`char *password = "tiger\` / `lily"; EVP_md5();`), and in Python with `hmac.new(b"tiger\` / `lily", msg, hashlib.md5)` (+).
- With `hmac.new(` and the literal on lines of their own it is masked with LF, and shown with CRLF: `Literals::at` (2597-2603) steps over two bytes after a backslash, so it skips `\r` only and ends the literal at `\n`.
- Template literals, triple quotes and split literals (`"tiger"` / `"lily"`) are masked.
- Tried to refute: only a part of the secret is shown, and the finding must be on the continued line.
- Fix: step over `\r\n` too, and keep an open one-line literal for the next line. List **B**.

### U1B-4, low, older: a name about an algorithm keeps its effect after `;`
`untrusted.rs:3357-3372`: at `;` the frame's `named`, `next`, `option` and others are reset, `about` and `of_hash` are not.
- `a.algorithm="aes-256-cbc";return process.env.SIGNING_KEY||"tigerlily",crypto.createHash("md5")` (`.js`): shown.
- Tried to refute: with `b=process.env...` in place of `return process.env...` it is masked (+), and inside `function k(){return ...}` too. So it needs several statements on one line and a `return` in the same block.
- Fix: reset both at `;` and at the end of a statement. List **B**.

### U1B-5, info, NEW: a list given to a hash name shows a value that holds an algorithm's name
`untrusted.rs:3899`. `PASSWORD_HASHERS = ["aes-tigerlily"]; hashlib.md5()`: old `["[REDACTED]"]`, new shown. It is the price of the fix for the old U1B-5. The header says so for `md5` alone. In 350,000 generated snippets new showed more than old in 77 (and less in more than 26,000). The causes seen were this one, U1B-4, and an excerpt that is cut a few characters later because more before it is masked. List **B**.

### U1B-6, low, older: rests of unquoted values and of addresses
- `postgres://user:ti@ger/lily@host/db` gives `postgres://[REDACTED]@ger/lily@host/db` (+). Such a password should be percent-encoded, but the mistake is usual.
- By `redact` alone: `password=tiger;lily` leaves `;lily`; `password: tiger,lily` without quotes is shown whole.
- List **B**.

### U1B-7, info: slow files that alternate with quick ones are not limited
`process.rs:161`. Every answer sets the counter to 0, so seven files that time out, then a quick one, and so on, cost 5 seconds each without end. The comment says "in a row", so it is not false. Not run: I know of no input that keeps the parser busy for 5 seconds. Fix, if wanted: also limit the total. List **B**.

## Verdict

| File | Verdict |
|---|---|
| `untrusted.rs` | **approved**, with U1B-1 to U1B-4 and U1B-6 low. The header promises more than the code does in U1B-1 and U1B-2; correct the text or the code |
| `process.rs` | **approved** (U1B-7 info) |
| `ast/mod.rs` | no verdict on the file; `fits` and the limits of rendering hold |

## Phase 2: old findings

All inputs ran through both built programs, the original and a variation (`*`), unless marked.

| ID | Result | What ran |
|---|---|---|
| U1B-1 = U1X-1 | **fixed** | U+00A0 before `u:p@tcp(`: exit 0, masked. `*` U+3000, U+0085, U+2003, a tag character and `@unix(`. The probe was not run. (This "old" is already past the panic) |
| U1A-2 | **fixed** | `jsonwebtoken.sign`. `*` `jwt.verify` with backticks, `jws.verify`, `SignJWT(...).sign(new TextEncoder().encode("x"))` |
| U1A-3 | **fixed** | `*` only: `"x" == password` |
| U1B-2 | **partly** | all forms of the report are masked, lists too. `*` escaped quote in the value, `--user "a:x"`, `mysql -p'x'`: masked; the forms of the new U1B-1 are shown |
| U1B-3 | **partly** | a) to e): masked. `*` `{ get; private init; } = Dec("x")`, `Some("x")` in a Scala map, `/* dev; */`, `=> { return "x" }`: masked. `*` `CURLOPT_PROXYUSERPWD, "a:x"` and the getters of the new U1B-2: shown |
| U1B-4 | **fixed** | `root:x@/d`. `*` `//u:x@h/a`, a password with `@` in it |
| U1B-5 | **fixed** | the XML address, `password_hash = "md5"`. Side effect: new U1B-5 |
| U1B-6 | **fixed** | `mask_secrets` with about 40 repeated patterns at 250 KB, 500 KB and 1 MB: linear |
| U1X-2 | **fixed** | backticks. `*` Python `"""` |
| U1X-3 | **fixed**, rest low | Rust `[u8; 10]`, `"x".equals(password)`, `strcpy`, list on the left side. `*` `snprintf(cfg->password, 9, "x")` is shown |
| PB-5 | **fixed**, by reading | the process is set not dumpable. Seen in a run: it still ends when the scan is killed, and its core limit is 0 |
| PB-6 | **written down** | header of `process.rs` |
| PB-7 | **fixed**, rest info | 31 files, every parser stopped: 8 waits of 5 s, 40 s in all, 31 files counted. `*` the same for 12 members of a zip. Rest: U1B-7 |
| PB-8 | **fixed** on Linux, by reading | the program is started from `/proc/self/exe` |
| PB-9 | **fixed**, partly by reading | the Rust file with `f(N,` nested 2000 times falls back in both programs and is counted; `process.rs` has a test for the limit |
| PB-1, PB-2 (as they touch `fits`) | **fixed** | 200 uses of `x123457x123457`: old ends with status 134, new exit 0 with 160 characters of evidence. The false answer of PB-2 was not sent; by reading `fits` now limits names and values |
| PB-4 | **fixed** | `/proc` hidden: the scan ends normally and counts the file |
| U2A on `process.rs` | none open | the old unit report lists only PB-5 to PB-8 for this file |

## Checked and found sound

- **Legitimate analyses are not refused.** About 3,000 real files (Python, JavaScript, TypeScript, Go, Rust, and a few of Java and C#; up to 300 KB each) in five sets of 597: each set 597 analysed, 0 fallbacks, in old and new, with the same findings. Eighteen hostile but valid files: thousands of the same name, a constant of 1,500 characters, function names of 3,000 characters, minified code, names in nearly every byte: one fallback, in both. Java, C# and JavaScript with `\u` escapes in names: no fallback. By reading, a value is in `resolved` at most once for each place in the text and once for the constant, so twice the text is enough.
- **The switch-off cannot make a gate pass.** With all parsers stopped, every later file is in `syntax_fallbacks`, has a warning, and coverage is "incomplete". `scan --fail-on` exits 1, and `policy check` on that report, with a rule that matches nothing, exits 1.
- Parsers killed 5 times: 5 files counted, the others analysed. A crash does not count as a timeout.
- Parent killed while the parser was stopped: the parser ends too. No side effect of "not dumpable" on that.
- `ulimit -v` of 200,000 and 100,000 KB: the scan works. At 60,000 KB it aborts with status 134 and gives no report.
- `limit()` failing ends the process, so every file falls back and is counted (by reading).
- Masking: 350,000 generated snippets through `mask_secrets` or `redact`: no panic. No slice inside a character and no underflow found by reading.
- Time of masking: linear in all patterns; worst 1.75 s for 1 MB (1,000 open brackets, then empty lines). The old quadratic `${pin:` is gone.
- Control, direction and invisible characters: `terminal_document` and `json_document` remove all of them (by reading).

## Not checked

- macOS and Windows; hostile answers sent to the parent; an input that really takes 5 seconds in the parser; a run as another user than root.
- One larger run over 3,600 files did not end within 60 s on the busy machine in either program, so files above 300 KB were left out.
- The tests of `untrusted.rs`, the table of random text, `probe`, images, AI output.

## Doubts

- U1B-1 and U1B-2 may be called medium, since the header states them without an exception and the old U1B-2 and U1B-3 were medium. I hold low: the ordinary forms are masked now, and the rest needs a cryptographic call on the same line.
- `Context` keeps the text of up to 65,536 places, by reading about 100 MB at worst. Older, not measured.
