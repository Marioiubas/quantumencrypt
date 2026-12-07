# Syntax cases

Small Python, Java and Go files with the patterns that line-based rules get wrong. The end-to-end test `crates/aegisq-cli/tests/syntax_cases.rs` scans them with and without syntax analysis.

| File | Pattern | Line rules (`--no-syntax`) | Syntax analysis (default) |
|---|---|---|---|
| `keys.py:11` | `rsa.generate_private_key(` split over lines, `key_size=LEGACY_KEY_BITS` | RSA, size unknown (high) | RSA-1024 (critical) |
| `keys.py:18` | `"Never use hashlib.md5(data) …"` in a string | MD5 (false positive) | nothing |
| `keys.py:22` | `# replaced hashlib.sha1(data)` in a trailing comment | SHA-1 (false positive) | nothing |
| `LegacyCrypto.java:10` | `Cipher.getInstance(` on one line, `TRANSFORMATION` on the next | missed | 3DES (critical) |
| `LegacyCrypto.java:16` | `new RSAKeyGenParameterSpec(RSA_BITS, …)` | missed | RSA-1024 (critical) |
| `signer.go:13` | `rsa.GenerateKey(` split over lines, `keyBits` constant | missed | RSA-1024 (critical) |

Findings that relied on a constant carry a note such as `syntax analysis resolved LEGACY_KEY_BITS = 1024 (line 6)`.

Constant propagation is intra-file and flow-insensitive. A name is resolved only if every binding in the file gives it the same literal; a name that is reassigned, assigned a non-literal, or used as a parameter or loop variable is left alone.
