# G-SEC, unit U1, reviewer B (phase 1)

Commit cfbac69. Scope: `untrusted.rs` only. **This is an AI review.** Written independently of reviewer A.

| File | sha256 | Read | Verdict |
|---|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `0f6b256a49737addc7e77099a91e62726f6e788d3411b4c6e753be1c522ae8a5` | whole, all functions; its tests not read | **changes requested** (U1B-1, U1B-2, U1B-3) |

All old results are from `bin/old-all` as rebuilt after the lead's correction. "Shown" means that the secret stands in `evidence` in the JSON report and in the CBOM; SARIF, text and Markdown carry no evidence text.

## Findings

### U1B-1, high: a line with a wide or no-break space before `@tcp(` ends the whole scan
- `untrusted.rs:891-895` (`url_credentials`). Older than 98982a7 (old line 845), still there.
- Input, a file of about 100 bytes, `a.go`:
  `func a() { md5.New() } // 例：<U+3000>root:pw@tcp(127.0.0.1:3306)/db` (after `package a` and the import of `crypto/md5`).
  Also: `hashlib.md5(b"<U+00A0>root:pw@tcp(h)/")` in Python; `ssl_protocols TLSv1; # <U+3000>u:p@tcp(h)` in `nginx.conf`; the version `"1.0.0<U+00A0>u:p@tcp(h)"` in `package.json`.
- Observed, old-all, new-all and new-default alike, with the default options: exit 101, `panicked at crates/aegisq-core/src/untrusted.rs:895:35: start byte index 33 is not a char boundary; it is inside '\u{3000}'`. There is no report at all, also not for the other files. `--fail-on` does not pass wrongly, but nothing can be scanned while the file is there.
- Cause: `rfind(..).map_or(0, |i| i + 1)` adds one byte, but the character found can be any white space (U+0085, U+00A0, U+2003, U+3000 ...), which has two or three. `s[start..at]` is then cut inside it. `@unix(` and `@udp(` share the code.
- Fix: add the length of the character found, and catch a panic for one file so that it counts as a coverage failure.

### U1B-2, medium: a quoted value after a secret option of a shell command is shown
- `untrusted.rs:1492` (`command_values`: skips when the value starts with `"` or `'`), and the reader, which does not read the text of a one-line literal as code. Older; same in both binaries.
- Rule 3 of the module promises `--password x`, and `command_values` promises openssl's `-k`, `-hmac` and curl's `-u`. Each of these holds without quotes only.
- Shown, each on a line with `hashlib.md5(x)` or `crypto.createHash("md5")`:
  - `os.system("gpg --passphrase 'tigerlily' -c f")`, `os.system("keytool -storepass 'tigerlily'")`
  - ``execSync(`gpg --passphrase "tigerlily" -c f`)``
  - `os.system("openssl enc -des3 -k 'tigerlily' -in a")`, `os.system('openssl dgst -md5 -hmac "tigerlily" f')`
  - `subprocess.run("curl -u 'admin:tigerlily' https://h/a", shell=True)`
  - `"ALTER USER a PASSWORD 'tigerlily'"`, `"CREATE USER a IDENTIFIED BY 'tigerlily'"` (the reader names `IDENTIFIED BY '...'` as covered)
- Masked, for comparison: the same without quotes, with `\"`, and `--password='x'`.
- As a list the general names are masked (`["--passphrase", "x"]`), but `["openssl", "enc", "-k", "x"]`, `["curl", "-u", "admin:x"]` and Rust's `.arg("--passphrase").arg("x")` are shown.
- Fix: in `command_values`, take the text up to the closing quote when the value opens with one; treat a quoted value after `PASSWORD`/`IDENTIFIED BY` the same.

### U1B-3, medium: values given to a secret name in ordinary C#, Kotlin, Scala, C and PHP forms are shown
- Rule 3 says the value given to such a name is masked "whatever it looks like". Older; same in both binaries.
- a) C# property with an initial value (`read`, the `}` arm sets `last = None`, so the `=` after it has no name):
  `public byte[] SecretKey { get; } = MD5.HashData(Encoding.UTF8.GetBytes("tigerlily"));` is shown in full; `byte[] secretKey = MD5.HashData(...)` is masked. Also `public string Password { get; set; } = "tigerlily";`.
- b) Kotlin and Scala maps (`literal`: only `,`, `:` and `=>` join a name and its value):
  `mapOf("password" to "tigerlily", "h" to MessageDigest.getInstance("MD5"))`, `Map("password" -> "tigerlily", ...)`.
- c) `curl_easy_setopt(c, CURLOPT_PASSWORD, "tigerlily")` and `CURLOPT_KEYPASSWD` (the `,` arm uses a secret name only for calls that compare).
- d) Python `password: Annotated[str, Field(min_length=1)] = "tigerlily"`; TypeScript `const password /* dev */ = "tigerlily"`.
- e) A getter: `String getPassword() { return "tigerlily"; }`, `const getPassword = () => "tigerlily"`.
- Fix: keep the name before `{ get; ... }`; accept `to` and `->` after a literal name; let a secret constant before a comma mark the next argument.

### U1B-4, low: short MySQL address without `tcp(` is shown
- `untrusted.rs:891`. `dsn := "root:tigerlily@/d"` (a common form of the Go driver) is shown, `root:tigerlily@tcp(h:1)/d` is masked. Older. `//u:tigerlily@h/a` is shown as well.

### U1B-5, low: algorithm names are masked in some evidence
- `XMLCipher.getInstance("http://www.w3.org/2001/04/xmlenc#tripledes-cbc")` gives the evidence `XMLCipher.getInstance("[REDACTED]")`, in both binaries: `is_plain_name` (2229) refuses `#`, and `is_algorithm_text` does not know the address.
- `password_hash = "md5"`, `secret_hash = "sha1"`, `auth_token_digest = 'md5'`, `CryptContext(schemes=["des_crypt", "md5_crypt"])` and `PASSWORD_HASHERS = ["...MD5PasswordHasher"]` lose the name too: `hash`, `digest`, `scheme` and `hashers` are not in `ABOUT_WORDS`.
- `key = f("<OID>")` with an OID of 16 characters or more is masked.
- The finding's own algorithm and status stay right, so a reader loses the proof on the line, not the result.
- Fix: add those words; allow `#` and long OIDs in the first argument of a selecting call.

### U1B-6, info: `named_values` takes time as the square of its input
- `untrusted.rs:1372-1396`: `text`, `alone` and the tests after them read the whole value again for every name inside it. `mask_secrets("pin=" repeated, then "(")`: 128 KB 1.4 s, 256 KB 7.0 s, 512 KB 31 s (x4.5 to x4.8 per doubling). Measured on the function, in a test program.
- Not reached in a scan as far as found: excerpts, names and messages are cut to between 4 and 8 KB first. The comment "Linear in the length of `s`" (`secret_spans`) is false, and a new caller without a cut would be exposed.

## Checked and held
- Panics: about 1.7 million random texts of quotes, brackets, escapes, prefixes and characters of two to four bytes through every public function and `Context::redact` with any offset. Of the 1715 panics the ten printed were all U1B-1; 1.2 million further texts without `@tcp(` gave none.
- Offsets between copies: `Visible::whole` (invisible characters), `escaped_quotes` (same length), `Context::before`: by reading, and no fault in the runs above.
- Time of `Context::new` (whole file) on 46 hostile patterns at 128, 256 and 512 KB: linear (x2), at most 0.32 s. `mask_secrets` on the same patterns: roughly linear but for U1B-6. A scan of a 1.2 MB line of `md5.New(); pin=pin=(`: 1.4 s, as in the old binary.
- About 200 single lines in Python, JS/TS, Java, Kotlin, Go, PHP, Ruby, C#, C and Rust: names, defaults (`getenv`, `??`, `?:`, `unwrap_or`), key calls, addresses and JSON in literals were masked but for the lines above. New at this commit and working: `process.env.X ?? "x"`, `.orElse("x")`, `ENV.fetch("X") { "x" }`, `?sig=x`, `add_argument(default="x")`.
- Unclosed quotes, comments and brackets before a secret (36 000 mixes): at most 0.3 % shown for assignments and calls. `--password x` straight after a bracket is shown.
- Secrets over several lines of a call (Go `hmac.New(`, `exec.Command(`): masked.
- 848 names of algorithms and suites (from `openssl list` and `openssl ciphers`, SSH, XML, JCA) alone or in a plain call: one masked (`gss-gex-sha1-...==`, which holds a real hash).
- SARIF, text and Markdown output of the same files held none of the secrets.

## Not checked
- The documented shares of random text; the module's tests; the callers' own code; `--image`, `--ai` and `diff` outputs.
- Shell, PowerShell and YAML files are not scanned as code, so shell commands were tried inside literals only.

## Ungated files that should be gated
None found from this file.
