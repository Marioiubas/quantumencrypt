# V1: keys, certificates and the masking of secrets (candidate 98982a7)

This is an AI review. The author is an AI as well, so author and reviewer may share blind spots.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `1a0c845c011856615b4ab50b737f4bc6ec6d4863b77a64629b37b7d222b84b75` | **changes requested** (V1-1, V1-2, V1-3) |
| `crates/aegisq-discovery/src/material/shapes.rs` | `4dbbea2f65b18130abe7f216f7930e8af8d6d8c4b27eac7fbd18e8a25940043e` | **changes requested** (V1-4) |
| `crates/aegisq-discovery/src/material.rs` | `e2838fc96dd8ea4014c05c670e9e7c826b13eeaa25802e77daecefa2c5c2e29a` | **approved** for the code (no finding; its test module was only partly read) |

**Read:** all code of `untrusted.rs` and `shapes.rs`; `material.rs` up to its test module.
**Read in part:** `finding.rs`, and two lists of tests. **Not read:** most of the test files, `deps.rs`, `source.rs`, `protocols.rs`.
Phase 1 was done before the old report was opened. V1-3 was found in phase 2.
"Leak" means the text is in the JSON report and the CBOM. SARIF, Markdown and text output showed none of the test secrets.

## Findings

| ID | Severity | Where | Since 4cfb921 |
|---|---|---|---|
| V1-1 | medium | `untrusted.rs:2251`, `:2271` | **new** |
| V1-2 | medium | `untrusted.rs:2696`, `:1631-1660` | older, the fix is partial |
| V1-3 | medium | rule 2 in `redact` (`untrusted.rs:474`), used at `deps.rs:187` | older, the fix is partial |
| V1-4 | medium | `shapes.rs:110` | older gap, in new code |
| V1-5 | low | `untrusted.rs`, rule 3 (`mask_literals`, `Reader::literal`) | older |
| V1-6 | low | `untrusted.rs:771` | older |
| V1-7 | low | `untrusted.rs`, several | mixed |
| V1-8 | low | `shapes.rs`, `JWK` | new code |

### V1-1 (medium): one line can make the scan quadratic
Input, 900 KB: `import hashlib`, `hashlib.md5(x)`, then one line of 450,000 spaces and 150,000 times `a//`, then `hashlib.md5(y)`.
Command: `aegisq-6 scan pf --no-syntax -f json`.

| Input | aegisq-6 | aegisq-pin |
|---|---|---|
| spaces, then `a//` (900 KB) | **38.9 s** | 0.07 s |
| spaces, then `a# ` (900 KB) | **31.3 s** | 0.06 s |
| spaces, then `a//` (300 KB) | 4.5 s | not run |

Cause: for each `//` and each `# `, `Reader::read` checks `b[line_start..i]` for white space from the start of the line. With long leading white space each check reads all of it. Three times the size takes nine times as long. The comment "Linear: every byte is passed once" is false, and `two_mebibytes_of_one_piece_are_read_in_linear_time` repeats one piece, so it cannot find this. The file is contrived, but a scanned file is untrusted input. Needs one finding in the file.
Fix: keep a flag "only white space so far on this line", and add this shape to the test.

### V1-2 (medium): the default value of a secret setting is shown
The name on the line says that the value is a secret, but the value is printed. All lines below leak in aegisq-6:

```
const h = crypto.createHash("md5").update(process.env.DB_PASSWORD || "lk316-sunflower")
const x = process.env["SECRET_KEY"] ?? "lk284-sunflower"; crypto.createHash("md5");
x = os.getenv("AES_KEY", "lk200-sunflower"); hashlib.md5(x)
hashlib.md5(os.getenv("AUTH_TOKEN", "lk265-sunflower"))
x = os.environ.get("DB_PASSWORD") or "lk243-sunflower"; hashlib.md5(x)
String x = System.getProperty("ENCRYPTION_KEY", "lk355-sunflower"); MessageDigest.getInstance("MD5");
$x = getenv("DB_PASSWORD") ?: "ln32-sunflower"; md5($x);
let x = env::var("DB_PASSWORD").unwrap_or("ln51-sunflower".into()); Md5::new();
x = ENV.fetch("DB_PASSWORD") { "ln04-sunflower" }; Digest::MD5.hexdigest(x)
p.add_argument("--password", default="ln61-sunflower"); hashlib.md5(x)
password += "lm18-sunflower"; hashlib.md5(x)
```

Of 195 generated lines (13 names, 15 forms; Python, JavaScript, Java), 115 leaked; aegisq-pin leaked 150.
Two causes. (a) A lookup call marks its second argument only if the name has a word of `is_sure`; `*_KEY`, `TOKEN`, `AUTH_TOKEN` and `DB_PASS` have none. (b) After `||`, `??`, `or`, `?:` and `unwrap_or`, only the name on the left of `=` counts, not the setting that was read.
The tests use `const secret = process.env.SECRET || …` and `getenv("DB_PASSWORD", …)`, where one of the two helps.
Module rule 3 ("whatever it looks like", with `getenv("DB_PASSWORD", "x")` as its example) and the answer to U1b-4 ("defaults of `getenv` and `process.env`") are therefore not true in practice.
Fix: for `LOOKUP_CALLS`, accept any name that `named_secret` marks; keep the mark of a setting that was read up to the end of the expression; treat `+=` as `=`.

### V1-3 (medium): a credential in an address is masked in `version` and printed in `evidence`
Input `package.json`: `{"dependencies":{"crypto-js":"https://h/x.tgz?key=lr01sunflower","node-forge":"https://h/y.tgz?sig=lr02sunflower"}}`.
Command: `aegisq-6 scan p5 -f json`. Output of the same finding:

```
"version":  "https://h/x.tgz?key=[REDACTED]"
"evidence": "crypto-js https://h/x.tgz?key=lr01sunflower"
```

Same for `sig`, `code`, `auth`, `t` and `access`, and in the CBOM. `?token=` is masked in both. Random values of 16 or more characters should be caught by rule 5; short or word-like ones are not.
Cause: `url_secrets` runs in `safe_identifier` only; evidence goes through `redact`.
Fix: run `url_secrets` for addresses in `redact` as well, or build this evidence from the cleaned version.

### V1-4 (medium): a WireGuard key with a comment after it is missed without a word
Input `wg0.conf`: `[Interface]`, `PrivateKey = <44 characters> # alice`, `ListenPort = 1`.
Result of `aegisq-6 scan wg --fail-on low`: "No findings at or above 'low'", "Coverage: complete", exit 0. Without `# alice`: one private key, exit 1.
Cause: the pattern allows only white space between the key and the end of the line. WireGuard's tools accept a `#` comment there (from my knowledge of the format, not tested). The list "Not found" in the module comment does not name this.
Fix: allow `[ \t]*(#.*)?` before the line end.

### V1-5 (low): the algorithm is hidden when the result has a secret name
`String password = MessageDigest.getInstance("MD5")…` gives the evidence `MessageDigest.getInstance("[REDACTED]")`. The same happens for `const token = crypto.createHash('md5')`, `const secret = crypto.createCipheriv('des-ede3-cbc', …)`, `SecretKey key = KeyGenerator.getInstance("DESede")` and `secretKey = Cipher.getInstance("RC4")`. The finding keeps its algorithm and priority, so nothing is lost but the proof. The module comment calls hiding the algorithm "a fault too".
Fix: in the first argument of `SELECTING_CALLS`, keep algorithm text whatever the name on the left is; add `createHash` and `hashlib.new` to that list.

### V1-6 (low): two certificates get the same shown subject
`CN=Acme Basic Server2023 CA` and `CN=Acme Basic Server2024 CA` both become `CN=Acme Basic [REDACTED] CA`, because "Basic" before a word of six characters with a digit counts as an HTTP credential, also in `safe_identifier`. Its comment says "so that two identifiers stay two".
Fix: ask for `Authorization` or a colon before `Basic`, or leave this rule out of `safe_identifier`.

### V1-7 (low): smaller gaps in masking
- `password = "a\"lm26"; hashlib.md5(x)` gives `password = "[REDACTED]`: the rest of the line, with the finding, is gone.
- A literal more than 200 lines into a call is shown (`MAX_CALL_LINES`). The limit is not in the module's list of limits.
- `AES.new("secret-tiger-key", …)` and `key = "serpent-tiger"` are shown: every word is in the algorithm list. `is_shown_constant` has a check for this, these paths do not.
- A note about unknown cipher names can repeat a password: `ciphers = RC4-MD5 ; password lm43sunflower1` in `stunnel.conf`. Contrived.

### V1-8 (low): JSON Web Keys in two forms are missed
A C# verbatim string (`@"{""kty"":""EC"",…,""d"":""…""}"`) and Python's `dict(kty='EC', crv='P-256', d='…')` give no finding. The module comment does not name them.

## Old findings

| Old | Result | Check |
|---|---|---|
| U1b-1, U1b-3 | fixed | ARC4, KeyStore, `new_from_slice`, `jwt.encode` over lines, about 40 keyed calls in 9 languages |
| U1b-2 | fixed | `(byte)0x2b`, `0x2bu8`, 32-bit words, `\x4a` |
| U1b-4 | **partly** | V1-2 |
| U1b-5 | **partly** | `version` is clean, `evidence` is not: V1-3 |
| U1b-6 | answer accepted | limits are stated; the measurement was not repeated |
| U1b-7 | fixed | `it's = 1; x = AES.new(b"…")` |
| U1b-8 | fixed | `SSLOpenSSLConfCmd` stays. A diff against a report of the old binary shows the directive once as new and once as resolved |
| U1b-9 | fixed | a `.key` file of plain words is counted, and the scan is incomplete |
| U1b-10 | fixed for the listed forms, but see V1-4 | JWK, base64 PEM (one line and wrapped), base64 DER, `RSAKeyValue`, age, WireGuard. OpenPGP, DNSSEC and GnuPG were read, not run |
| U1b-11 | fixed | header in two literals; the others were read only |
| U1b-12 | fixed | 5000 keys: 2000 findings, 3000 counted, scan incomplete |
| U1b-13 | answer accepted for file names | the rest was not run again, but for unsafe characters below |

**What the fixes broke:** V1-1 only. On the inputs with weak algorithms under secret names, aegisq-6 hid nothing that aegisq-pin showed.

## What held
- No panic in 12 runs over 6 generated sets (8 languages, about 14 MB each) with multi-byte characters, invisible characters, open quotes and cut escapes in long lines.
- 33 other repeated or nested shapes of 900 KB took at most 1.1 s. 45,000 to 50,000 findings in one file took at most 2 s.
- No control or format character in any of the five outputs of a hostile set.
- No part of a private key in the JSON of 21 key files.
- Cipher lists, SSH algorithm lists, curves and key sizes stay readable in evidence.

## Not checked
Live probe replies, `scan --image`, archives, binaries, Terraform and KMS exports, notebooks, Windows, the shares in the table of random text, and the unit tests (none was run). Whether the new masking changes a fingerprint was only seen for U1b-8; by reading, evidence is not part of a finding's identity.

## Lead's check
The lead ran V1-1 to V1-4 again. All four are confirmed. V1-1: 38.5 s against 0.06 s for the previous candidate. V1-2 shows with `process.env.X || "..."`, `os.getenv("AUTH_TOKEN", "...")` and `os.environ.get("X") or "..."`; three other forms that the lead tried first were masked. V1-3 is in JSON and CBOM. V1-4: exit 0 with the comment, exit 1 without it.
