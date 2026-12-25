# U1: secrets and key material

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2`, compared with `98982a7`. Reports of the reviewers, with inputs, lines and fixes for every finding: [U1A](reviewers/U1A.md), [U1B](reviewers/U1B.md), [U1X](reviewers/U1X.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `0f6b256a49737addc7e77099a91e62726f6e788d3411b4c6e753be1c522ae8a5` | **changes requested** | on U1B-3: U1X says low | **U1B-1 high**; U1A-2, U1B-2, U1B-3, U1X-2 medium; U1A-3, U1A-4, U1B-4, U1B-5 low; U1A-6, U1B-6 info |
| `crates/aegisq-discovery/src/material.rs` | `3d7a8e60c93df9d7d7ac562c202c7d6650b749e06db437c628f29e1d6dc6f113` | approved | none | none; U1X-5 low is in `lib.rs` |
| `crates/aegisq-discovery/src/material/shapes.rs` | `dc7ee9bcf6b6195b118ee5b12e497952d740a501735b925f65fb3156a30d8d9a` | **changes requested** | none | U1A-1 medium, new; U1A-5, U1X-4 low |

## Read and checked

`untrusted.rs`: all code, by three reviewers. `shapes.rs`: whole. `material.rs`: the change, and all code by the adversary. Not read: the tests in `untrusted.rs`. The writers of evidence were attacked through the program only.

Held: about 660 templates with 8 kinds of secret, 60 token formats and 1150 key files gave nothing that the old version masked or found and the new one loses.

## Findings

### U1B-1 = U1X-1, HIGH, older: one white-space character ends the whole scan, and the probe
`crates/aegisq-core/src/untrusted.rs:894-895`. Run by the lead.

    import hashlib
    hashlib.md5(b"x")  # dsn<U+00A0>u:p@tcp(h)/db

- **Observed:** panic, exit 101, no report, also not for the other files. The same with U+3000 and U+0085, with `@unix(` and `@udp(`, and in Go, `nginx.conf`, `package.json` and a certificate subject. **A TLS server can end `aegisq probe` with its certificate** (run by the adversary on a local server).
- It can happen by accident: `user:pw@tcp(host)/db` is the usual address of the Go MySQL driver.
- **Cause:** `rfind(..).map_or(0, |i| i + 1)` adds one byte for a character that has two or three.
- **Fix:** add the length of the character. Also catch a panic while evidence is made, so that one file counts as not analysed.

### U1A-1, medium, NEW: a stray bracket in a comment hides a private JSON Web Key
`crates/aegisq-discovery/src/material/shapes.rs:253-265`. Run by the lead. A `)` or `]` in a comment or string before the key: old exit 1, new no finding, complete, exit 0.
**Fix:** do not count brackets inside comments and strings, or go on after a bracket that closes nothing.

### Other findings of medium severity, all older, all run by the lead

| ID | Place | Input whose secret is shown | Fix |
|---|---|---|---|
| U1A-2 | `untrusted.rs`, `KEYED_CALLS` | `jsonwebtoken.sign(p, "secret", …)`, `verify`, `SignJWT…sign` | add these calls |
| U1B-2 | `untrusted.rs:1492` | `gpg --passphrase 'x'`, `openssl enc -k 'x'`, `curl -u 'a:x'`, `IDENTIFIED BY 'x'` inside a literal | read up to the closing quote |
| U1B-3 | `untrusted.rs`, `Reader::read`, `literal` | C# `Password { get; set; } = "x"`, Kotlin `"password" to "x"`, `curl_easy_setopt(c, CURLOPT_PASSWORD, "x")` | keep the name over `{ get; }`; accept `to`, `->` and a secret constant before a comma |
| U1X-2 | `untrusted.rs:3193` | a generated password with symbols in backticks or triple quotes | ask if the content has a line end, not if its kind may |

### Low and info
U1A-3 (secret before the name it is compared with), U1A-4 (names that say "key"), U1A-5 and U1X-4 (JSON Web Key in block YAML and TOML is silent, the comment names only unquoted YAML), U1X-3 (Rust `[u8; N]`, `"x".equals(password)`, `strcpy`), U1B-4 (short MySQL address), U1B-5 (names of algorithms masked), U1X-5 (`lib.rs:561`: `.snk` and PVK keys are silent), U1A-6, U1B-6, U1X-6.

## Dissent

U1X calls forms like those of U1B-3 low. **Decision: medium**, because they are ordinary code and rule 3 promises that they are masked.

## Not checked

HTML output, strings in JAR and ELF files, secrets cut exactly at the limits of an excerpt, files above 480 KB for time. The fix for U1B-1 was not built, so a second panic behind it is possible.
