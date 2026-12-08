# Syntax cases

Small Python, Java and Go files, TypeScript and JavaScript files under `ts/` and `js/`, C# files under `csharp/` and Rust files under `rust/`, with the patterns that line-based rules get wrong. The end-to-end tests `crates/aegisq-cli/tests/syntax_cases.rs`, `syntax_cases_ts.rs`, `syntax_cases_csharp.rs` and `syntax_cases_rust.rs` scan them with and without syntax analysis; for `ts/`, `js/`, `csharp/` and `rust/` the last three check the exact list of findings in both modes.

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

## TypeScript and JavaScript

Object literals are read as option bags: a WebCrypto algorithm object or Node's key-generation options are matched as one logical line, so the key size or curve and the `name` that says which scheme it belongs to give one finding, at the start of the call (or of the object, outside a call). Property values and shorthand properties (`{ modulusLength }`) resolve like call arguments.

| File | Pattern | Line rules (`--no-syntax`) | Syntax analysis (default) |
|---|---|---|---|
| `ts/webcrypto.ts:6` | `subtle.generateKey(` with `{ name: "RSASSA-PKCS1-v1_5", modulusLength: LEGACY_MODULUS, hash: "SHA-1" }` over several lines | RSA, size unknown (line 8); SHA-1 (line 11) | RSA-1024 and SHA-1, once each |
| `ts/webcrypto.ts:19` | `{ name: "ECDH", namedCurve: "P-256" }` | ECDH-P256 | ECDH-P256 |
| `ts/webcrypto.ts:23` | `{ name: "ECDSA", namedCurve: SIGNING_CURVE }` | ECDSA, curve unknown | ECDSA-P384 |
| `ts/webcrypto.ts:26` | an `RSA-OAEP` algorithm object outside a call, over five lines | RSA (line 27), RSA-2048 (line 28), SHA-256 (line 30) | RSA-2048 and SHA-256 |
| `ts/webcrypto.ts:38-41` | names in a string, a template literal, a regular expression and a trailing comment | SHA-1, RSA-1024, RSA, SHA-1 (false positives) | nothing but the SHA-384 on line 41 |
| `ts/node-crypto.ts:9` | `generateKeyPairSync("rsa", {` with `modulusLength: RSA_BITS` on the next line | RSA, size unknown | RSA-1024 |
| `ts/node-crypto.ts:21` | `createSign(` with `"RSA-SHA1"` on the next line | missed | RSA and SHA-1 |
| `ts/node-crypto.ts:27`, `:31` | `createCipheriv(CIPHER, …)`, `createECDH(CURVE)` with `CURVE = "secp256k1" as const` | missed | 3DES, ECDH-secp256k1 |
| `ts/node-crypto.ts:44-50` | a reassigned name, and a parameter that shadows a constant | nothing | nothing |
| `ts/Fingerprint.tsx:5` | `createHash('md5')` in a JSX attribute and in JSX text | MD5 (false positive) | nothing |
| `js/forge.js:7` | `forge.pki.rsa.generateKeyPair({` with `bits: KEY_BITS` on the next line | missed | RSA-1024 |
| `js/forge.js:21` | `generateKeyPairSync("rsa", { modulusLength })`, a shorthand property bound to 1536 | RSA, size unknown | RSA-1536 |
| `js/jose.mjs:8` | `.setProtectedHeader({ alg: ALG })` in a chain that starts on line 8 | missed | RSA (RS256) |
| `js/jose.mjs:15` | `jwt.sign(…, {` with `algorithm: "HS256"` on the next line | HMAC-SHA-256 on line 16 | HMAC-SHA-256 on line 15 |
| `js/forge.js:24-25`, `js/jose.mjs:25` | names in a block comment, a string and a template literal | SHA-1, RSA-512, RSA (false positives) | nothing |

## C# (`csharp/`)

| File | Pattern | Line rules (`--no-syntax`) | Syntax analysis (default) |
|---|---|---|---|
| `LegacyKeys.cs:7` | `const string` holding `"Never call RSA.Create(512) or MD5.Create() again"` | RSA-512 and MD5 (false positives) | nothing |
| `LegacyKeys.cs:9` | `RSA.Create(LegacyKeyBits)`, `const int LegacyKeyBits = 1024` | RSA, size unknown | RSA-1024 |
| `LegacyKeys.cs:12` | `new RSACryptoServiceProvider(` split over lines, const field | RSA, size unknown | RSA-1024 |
| `LegacyKeys.cs:21` | `SHA1.HashData(data); // was MD5.HashData(data)` | SHA-1 and MD5 (false positive) | SHA-1 |
| `LegacyKeys.cs:24` | `TripleDES.Create()` on a line inside a verbatim string `@"…"` | 3DES (false positive) | nothing |
| `LegacyKeys.cs:27` | `$"MD5.Create() ran {n} times, {Hash(SHA256.Create())}"` | MD5 (false positive) and SHA-256 | SHA-256: the hole of an interpolated string is code, its text is not |
| `LegacyKeys.cs:33` | `RSA.Create(bits)` with `bits` a parameter | RSA | RSA (a parameter is never resolved) |
| `BouncyLegacy.cs:15` | `new RsaKeyGenerationParameters(` over five lines, `const int ArchiveBits = 1024` | missed | RSA-1024 |
| `BouncyLegacy.cs:23` | `CipherUtilities.GetCipher(` with a const transformation on the next line | missed | 3DES |
| `PostQuantum.cs:7` | `MLKem.GenerateKey(` with `MLKemAlgorithm.MLKem1024` on the next line | ML-KEM-768 (guessed) | ML-KEM-1024 |
| `PostQuantum.cs:15` | `ECDiffieHellman.Create()` and `MLKem.GenerateKey(…)` inside a raw string `"""…"""` | ECDH and ML-KEM-768 (false positives) | nothing |

The line naming a parameter set or curve on its own (`PostQuantum.cs:8`, `MLKemAlgorithm.MLKem1024`) is reported in both modes. BouncyCastle's algorithm-neutral `new KeyGenerationParameters(random, 1024)` is not attributed to RSA, because the generator it initialises is a different variable; `new RsaKeyPairGenerator()` is reported as RSA with the size unknown, and `RsaKeyGenerationParameters` carries the size.

## Rust (`rust/`)

| File | Pattern | Line rules (`--no-syntax`) | Syntax analysis (default) |
|---|---|---|---|
| `keys.rs:8` | `const NOTE: &str = "Never call RsaPrivateKey::new(&mut rng, 512) or md5::compute(data) again"` | RSA-512 and MD5 (false positives) | nothing |
| `keys.rs:11` | `RsaPrivateKey::new(rng, LEGACY_BITS)`, `const LEGACY_BITS: usize = 1024` | RSA, size unknown | RSA-1024 |
| `keys.rs:15` | `Rsa::generate(ARCHIVE_BITS)` with `.expect(…)` on the next line, `static ARCHIVE_BITS: u32 = 2048` | RSA, size unknown | RSA-2048 |
| `keys.rs:20` | `RsaPrivateKey::new(` split over four lines | RSA, size unknown | RSA-1024 |
| `keys.rs:27` | `key.encrypt(rng, Pkcs1v15Encrypt, data) // was md5::compute(data)` | RSA and MD5 (false positive) | RSA |
| `keys.rs:31`, `:37` | a parameter, and a `let mut` changed by `*=` | RSA | RSA (never resolved) |
| `keys.rs:42`, `:54` | an immutable `let modulus = 3072`; `LEGACY_BITS as u32` | RSA, size unknown | RSA-3072, RSA-1024 |
| `keys.rs:58`, `:61` | `Dsa::generate(1024)` on a line inside a block comment; `Rsa::generate(768)` inside a raw string `r#"…"#` | DSA and RSA-768 (false positives) | nothing |
| `tls.rs:9` | `kx_group::X25519, // … was kx_group::SECP384R1` | X25519 and ECDH-P384 (false positive) | X25519 |
| `tls.rs:31` | `println!("offering kx_group::SECP256R1MLKEM768 and NamedGroup::secp256r1")` | SecP256r1MLKEM768 and ECDH-P256 (false positives) | nothing: the string argument of a macro is a string |
| `tls.rs:35` | `ctx.set_groups_list(GROUPS)`, with `const GROUPS: &str = "X25519MLKEM768:X25519"` declared after it | missed | X25519MLKEM768, and X25519 as a fallback |
| `pq.rs:18` | `"migrate x25519_dalek::StaticSecret to MlKem768 by 2030"` | X25519 and ML-KEM-768 (false positives) | nothing |
| `pq.rs:21` | `<MlKem768Params as ParameterSet>::K::USIZE // not p384::ecdsa::SigningKey` | ML-KEM-768 and ECDSA-P384 (false positive) | ML-KEM-768 |

A call inside a macro's arguments (`vec![…]`, `assert_eq!(…)`) is a token tree to the grammar: its strings and comments are inert, but it is matched on its physical lines and its identifiers are not resolved. Paths to constants (`Self::BITS`, `consts::BITS`) are not resolved either. Private-key PEM headers inside string literals are still reported (by `pem.private-key`, not a source rule): a key pasted into a string is a leak whatever the syntax.
