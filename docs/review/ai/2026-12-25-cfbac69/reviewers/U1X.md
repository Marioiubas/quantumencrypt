# U1X: adversary report for unit U1 (phase 1)

Role: adversary, unit U1 (masking and private-key detection). Commit under review: cfbac69; compared with 98982a7.
This is an AI review. An adversary gives no approval: only findings and failed attacks.

| File | sha256 | How much read | Verdict |
|---|---|---|---|
| crates/aegisq-core/src/untrusted.rs | 0f6b256a49737addc7e77099a91e62726f6e788d3411b4c6e753be1c522ae8a5 | all code (1-4246); tests not | changes requested (U1X-1, -2, -3) |
| crates/aegisq-discovery/src/material.rs | 3d7a8e60c93df9d7d7ac562c202c7d6650b749e06db437c628f29e1d6dc6f113 | code (1 to about 860), some tests | no blocking finding |
| crates/aegisq-discovery/src/material/shapes.rs | dc7ee9bcf6b6195b118ee5b12e497952d740a501735b925f65fb3156a30d8d9a | all | changes requested, comment only (U1X-4) |
| writers of evidence | - | listed by search and attacked through the binary; not read in detail | not reviewed |

All findings are older than 98982a7. I found no regression. The binaries were the prebuilt new-all, new-default and old-all.

## Findings

### U1X-1 (high): one white-space character of 2 or 3 bytes ends the whole scan, and the probe
`untrusted.rs:894-895` (`url_credentials`). Older: old panics at line 845.

Input `a.py`, 55 bytes. The character after `dsn` is U+00A0 (bytes C2 A0):

    import hashlib
    hashlib.md5(b"x")  # dsn<U+00A0>u:p@tcp(h)/db

Observed with `scan DIR`, both new-default and new-all (old-all is the same at line 845):

    thread 'main' panicked at crates/aegisq-core/src/untrusted.rs:895:35:
    start byte index 25 is not a char boundary; it is inside '\u{a0}' (bytes 24..26 of string)
    exit 101

- No report is written. A second, clean directory with an MD5 finding beside it is lost too, and `--json` leaves no file.
- With a normal space the same file gives exit 0 and its finding.
- Characters that trigger it: U+00A0, U+3000, U+2003, U+202F, U+0085. U+2028 does not.
- `@unix(` and `@udp(` panic the same way.
- Also reproduced from Go (`md5.New() // example:<U+00A0>root:pw@tcp(127.0.0.1:3306)/db`), `nginx.conf`, `package.json` (a version text), `sshd_config`, and a PEM certificate whose subject holds the text.
- This can happen by accident: `user:pw@tcp(host)/db` is the usual Go MySQL address, and U+00A0 and U+3000 come with text copied from web pages and CJK comments.
- **A server can do it to `aegisq probe`.** A local TLS server with the certificate subject `CN=a<U+00A0>b@tcp(x` ended the probe with exit 101 and no report. Any other targets of the run would be lost with it.

Cause: `rfind(|c| ends(c) || c == '=').map_or(0, |i| i + 1)`. `ends` accepts every Unicode white space, but `i + 1` assumes one byte.
Fix: step over the character's length (for example `char_indices().rev().find(..)` and `i + c.len_utf8()`). Add a test with U+00A0, U+0085 and U+3000 for all three drivers. Put these driver words and multi-byte white space into the fuzz dictionary. Consider catching a panic per file, so that one file counts as not analysed instead of ending the scan.

### U1X-2 (medium): a generated password in a template or triple-quoted literal is shown
`untrusted.rs:3193`. Older.

    const h=require("crypto").createHash("md5").update(login(`Vq7$kT!2mX#9pLw&Z4rB^c8N`));

The evidence shows the password in full. The same line with `"` gives `login("[REDACTED]")`. Python `login("""Vq7$...""")` is shown too.
In 60 random samples of 24 characters with symbols, 55 were shown in backticks and 10 in double quotes. Letters-and-digits secrets (base64, hexadecimal) are masked in backticks.

Rule 5 of the module comment names "a literal that looks random as a whole (base85, generated passwords)", so the stated rule is false here.
Cause: the test is `l.closed && !l.lines && is_random_literal(..)`, and `lines` says that the literal's kind may span lines, not that this one does.
Fix: test whether the content holds a line end.
Medium, not high: the secret must stand on the evidence line, without a secret name.

### U1X-3 (low): values given to a secret name are shown in some common forms
`untrusted.rs`, rule 3 (`after_type`, `Reader`). Older. Rule 3 says the value is masked "whatever it looks like". Each line below is shown in full:

| Input (crypto call on the same line) | Masked sibling |
|---|---|
| Rust `const PASSWORD: [u8; 10] = *b"wombatlily"; ... Md5::new()` and `static API_KEY: &[u8; 10] = b"wombatlily"` | `const PASSWORD: &[u8] = b"..."` |
| Java `if ("wombatlily".equals(password)) MessageDigest.getInstance("MD5")` | `password.equals("...")` |
| C# `public string Password { get; set; } = "wombatlily"; ... MD5.Create()` | plain field |
| C `strcpy(password, "wombatlily"); ... EVP_md5()` (also `memcpy`, `strncpy`) | `password = "..."` |
| Kotlin `mapOf("password" to "wombatlily")`; JS `const [user, password] = ["a", "wombatlily"]` | - |
| nginx `ssl_ciphers RC4-MD5; proxy_set_header X-Api-Key Wombat9lily;` | `Authorization "Bearer ..."` |

Long random values are still caught by rule 5 in these forms, so only short or word-like ones leak.
Likely cause for Rust (by reading): the `;` in the array type ends the statement for the reader.
Fix: accept `;` inside the brackets of a type, add the reversed `equals`, a property initialiser after `}`, and the copy calls. Otherwise list these forms under "Limits".

### U1X-4 (low): a JWK in block YAML or TOML is silent also when quoted
`shapes.rs:14-18`. Older.

    jwk:
      kty: 'OKP'
      crv: 'Ed25519'
      d: '<43 characters>'

With one ordinary `.py` beside it: no finding, no warning, coverage complete, exit 0 with `--fail-on low --fail-on-incomplete`. The same happens for a list of keys and for a TOML table (`kty = "EC"` / `d = "..."` on own lines). Flow YAML and inline TOML are found.
The module comment says only YAML "without quotes" is missed. COMPLETENESS_MATRIX C35 says "YAML's block style", which is right for YAML; neither names TOML.
Fix: correct the comment and add TOML, or read members on adjacent lines.

### U1X-5 (low): Windows and .NET binary private keys are silent and not named as a limit
`crates/aegisq-discovery/src/lib.rs:561` (`is_key_file`) and the binary dispatch. Older.
A real PVK file and MSBLOB file (made with `openssl rsa -outform PVK` / `MSBLOB`) as `.pvk`, `.snk`, `.bin`, `.dat` or without extension give no finding and no warning. The file is only in `stats.skipped_binary`, coverage is complete, exit 0. Named `.key`, `.pem` or `.py` they are counted.
`.snk` strong-name keys are common in .NET repositories.
Fix: add the magics (`1E F1 B5 B0`; `07 02 00 00` + `RSA2`), or count the extensions `pvk`, `snk`, `keytab`.

### U1X-6 (info): other silent forms, same old and new
- A complete WireGuard file inside a JSON string (`"[Interface]\nPrivateKey = ..."`), `"PrivateKey": "..."` in JSON, `privateKey = "..."` in Nix. The last two are near the documented "only its name says so"; the first is not.
- WireGuard, age, PuTTY and JWK text as base64 (a Kubernetes `Secret`); OpenSSH and legacy encrypted bodies without header lines; DER or PEM as hexadecimal; DER as a C byte array.
- PEM headers with U+00A0 or tabs between the words; base64url of DER; Tink keysets; Tor and Dropbear host keys; seeds of NATS; `xprv`; signify secret keys.

## Attacks that failed

- **Regressions.** About 660 source and config templates with 8 kinds of secret, 60 token formats in 3 contexts, 1150 key files: nothing that old masked, found or counted is lost in new. New masks more (Slack webhook addresses; 332 against 424 leaking files in the largest group).
- **Common leaks.** Provider tokens, JWTs, URL credentials, `Basic` and `Bearer` headers, npm addresses with user info or a random path, and nearly all marked assignments in ten languages were masked. `.env`, plain YAML, Dockerfile and CI files give no evidence at all, so nothing leaks there.
- **Key formats found or counted.** PEM with LF, CRLF, CR, BOM, UTF-16, indentation, comments, one line, escapes, JSON, YAML, XML, diff, base64 and split literals; PKCS#1, PKCS#8, SEC1, encrypted, OpenSSH; DER; PKCS#12 new and legacy; JKS and JCEKS; PuTTY 1-3; OpenPGP armour and binary; ssh.com; age; WireGuard config; JWK and JWKS in JSON; DNSSEC; `RSAKeyValue`.
- **Masking that hides an algorithm.** `const token=c.createHash("md5")`, `secret=hashlib.new("md5")`, `Cipher secret=Cipher.getInstance("DESede/...")` keep their names in new; old hid them. No finding vanished: the finding counts were equal.
- **Panics and lines.** 12 seeds of 600 files without multi-byte white space, and 14 seeds of 600 files with it but without the three driver words: no panic, no line past the end of a file, no control or invisible character in evidence. U1X-1 is the only panic seen.
- **Time.** 58 patterns in 3 file types at 120 KB and 480 KB: worst 1.12 s at 480 KB, worst ratio 6.2 for 4 times the size (mixed text, 0.17 s to 1.03 s). Old is about the same.

## Not checked

- The code of the evidence writers, the tests in `untrusted.rs`, HTML output, and secrets in jar or ELF strings.
- Secrets cut exactly at the 160, 512 or 4096 limits.
- Whether the text at each reported line matches in every random file: an automatic comparison flagged some excerpts, which I did not resolve one by one.
- The U1X-1 fix was not built. A second panic behind it is possible.
- SSH and STARTTLS probes with U1X-1 (TLS only was run). OpenSSH keys came from a library, not `ssh-keygen`.
- Files over 480 KB for time. No off-limits corpus was opened.

## Ungated files that should be gated
None found; I did not compare the gate list.
