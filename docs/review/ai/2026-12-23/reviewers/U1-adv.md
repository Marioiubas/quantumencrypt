# U1-adv: adversary (G-SEC), material.rs and its callers in lib.rs

## Read
| File | SHA-256 | Lines read |
|---|---|---|
| crates/aegisq-discovery/src/material.rs | ed14e38fd18065fc9d9702912e6f83dd66fb1bf50e0f0108a3588e19ce92b6f4 | all 611 |
| crates/aegisq-discovery/src/lib.rs | 3e08c20bd33589541e78da4cfc24354f9f63aec4fad4143957c4d75b0e970c34 | 1-600 and 626-1200 (the callers); not 601-625 nor 1201-1872 |

Followed in part only: aegisq-core `finding.rs` (`redact`), `algorithm.rs` (`from_oid`, `ec_public_key`), `binary/jar.rs` (key stores, class constants), `binary/elf_pe.rs` (PEM part), `deps.rs`, `protocols.rs`, `source.rs` (evidence).

## Verdicts
| Path | Verdict | Reason |
|---|---|---|
| crates/aegisq-discovery/src/material.rs | CHANGES REQUESTED | Keys missed with a complete scan (3), weak signatures missed (4) |
| crates/aegisq-discovery/src/lib.rs (callers of material.rs) | CHANGES REQUESTED | One NUL byte hides a usable private key and the gate passes (2) |

The leak (1) is in `redact()` in aegisq-core, not in material.rs; it breaks the scan-wide statement T1/T2/X-1.

## Findings
All were reproduced with $S/bin/aegisq-all. "Complete" means `coverage.complete = true` when the tree also holds one analysed file (`requirements.txt`: `flask==1.0`); alone, a skipped file gives `nothing-analysed`. Scripts: $S/work/U1-adv/{a,b,d,e,f,g}.py.

### U1-adv-1 Whole private keys reach the JSON and CBOM through source evidence: high
- Where: aegisq-core/src/finding.rs:279 and :290. A run ends at any character outside `[A-Za-z0-9+/=]`, and runs under 24 characters, or with no digit or no letter, are kept. base64url (`-`, `_`), colon hex and `\/` split a key into short runs.
- Input (a.py): `t = jwt.encode(p, {"kty":"OKP","crv":"Ed25519","d":"q6Dw165WbvaWlqpy_qXf_pqOvJ8tuwCKT2j6qeHyp6Q"}, algorithm="EdDSA")` after `import jwt`
- Observed: the evidence holds all 43 characters of `d`, the full private key, in `--json` and `--cbom`. The same with an EC JWK in JavaScript (`jwt.sign(p, crypto.createPrivateKey({key:{...d...},format:"jwk"}), {algorithm:"ES256"})`) and with `bytes.fromhex("07:08:...:26")` in a `jwt.encode(..., algorithm="ES256")` line: all 32 bytes.
- Rate: of 150 random Ed25519 JWKs, 81 showed 12 or more of the 43 characters; the most was 43.
- Partial leaks: a one-line P-224 SEC1 PEM shows its last 16 characters; PEM with `/` escaped as `\/` shows 9 to 21 characters in most cases. Not seen in text, SARIF or Markdown.
- Expected: no byte of a private key in any output (T1, T2, X-1).
- Fix: count `-`, `_`, `:` and `\` as part of a run when judging it (or mask by total key-like characters in a string literal), and blank the values of `d`, `p`, `q`, `dp`, `dq`, `qi`, `k` and everything after a private-key header on the line.

### U1-adv-2 One NUL byte in a PEM private key gives no finding and a complete scan: high
- Where: lib.rs:757-758. Only SSH public-key files are exempt from the binary skip.
- Input: `openssl genrsa -out id_rsa 2048; printf '\0' >> id_rsa` (or `x\0\n` before the header).
- Observed: no finding, `binary` scope exclusion, complete, and `--fail-on low` exits 0 with `passed-for-declared-scope`. OpenSSL 3.0.13 still loads both forms. The same as a JAR member (no exclusion shown there at all), and for certificates in .pem and .crt. A NUL after the first 8192 bytes does not hide it.
- Expected: the key reported, as C34 did for SSH public keys.
- Fix: exempt any file containing `-----BEGIN `, or run the PEM rules on it before the skip. The UTF-16 without BOM case (C12, open) has the same effect.

### U1-adv-3 Only the first private key on a line is reported: medium
- Where: material.rs:108 (`captures`, once per line).
- Input: k.json, minified: `{"a":"-----BEGIN RSA PRIVATE KEY-----\n...","b":"-----BEGIN EC PRIVATE KEY-----\n..."}` with escaped newlines; also one `.env` line, or a file with CR-only line ends.
- Observed: only the RSA key; complete. A .pem file does get the `unreadable` failure.
- Fix: `captures_iter`.

### U1-adv-4 Certificates signed with PSS/SHA-1, MD2 or MD4 are rated low: medium
- Where: algorithm.rs:995 ignores the PSS parameters; `from_oid` has no entry for ...1.1.2 (MD2) and ...1.1.3 (MD4); material.rs:48 and :77.
- Input: `openssl req -x509 -key r.pem -sha1 -sigopt rsa_padding_mode:pss -subj /CN=pss1` (RSA-2048). For MD2/MD4: a SHA-1 certificate with the OID bytes replaced (the signature is then not valid).
- Observed: PSS/SHA-1: signature `RSA`, quantum-vulnerable, priority low, no note. MD2/MD4: signature null, priority low, only the note "unrecognised signature algorithm OID". All complete. The same key with PKCS#1 SHA-1 is critical.
- Fix: read `RSASSA-PSS-params` (absent hash means SHA-1); add MD2 and MD4; count an unrecognised signature OID as not fully read.

### U1-adv-5 Certificates and public keys that do not decode outside a PEM-named file leave a complete scan: medium (documented residual of C29)
- Where: material.rs:151 `continue`; lib.rs:886 onward.
- Inputs: `{"cert":"-----BEGIN CERTIFICATE-----\nMII...\n-----END CERTIFICATE-----\n"}` with JSON-escaped newlines (names c, c.txt, c.yaml, c.json, c.conf); `TRUSTED CERTIFICATE`, `X509 CERTIFICATE` or a CSR after a text line in .txt or .key; a block cut before its END line, which also hides the good certificate after it; a UTF-8 BOM before a CSR in a file without a known extension (`trim_start` keeps the BOM).
- Observed: no finding, complete, `--fail-on low` exits 0 for an RSA-1024/SHA-1 certificate that is critical as c.pem. Private keys in the same JSON are found.
- Fix: turn escaped `\n`, `\r` and `\/` into whitespace or `/` before decoding; restart at a nested BEGIN; count blocks with a body in any file; strip the BOM.

### U1-adv-6 Private-key labels outside `[A-Z0-9 ]` or not ending in `PRIVATE KEY` are missed outside PEM files: medium
- Where: material.rs `PEM_PRIVATE`; lib.rs:886.
- Input: k.txt: a text line, then `-----BEGIN PGP PRIVATE KEY BLOCK-----`, or a label with a hyphen (`ML-DSA-44 PRIVATE KEY`).
- Observed: no finding, complete. PGP blocks at the start of a file are counted as not read (by code; not run).
- Fix: accept `[^-\r\n]` and inner hyphens in the label, and an optional ` BLOCK`.

### U1-adv-7 DER keys and certificates are found or counted only under .der, .cer, .crt, .cert: medium (raw DER keys are a documented residual of T32)
- Where: lib.rs:722-758.
- Input: PKCS#8 DER as k.key, k.pem or k; encrypted PKCS#8 as k.p8; an RSA-1024 certificate in DER as c.pem, c.ca or c; SPKI DER as c.pub; PKCS#7 DER as c.p7b.
- Observed: no finding, `binary` exclusion, complete (k.p8 and c.ca were run alone: `binary`). PuTTY .ppk and private JWK files are likewise only `not-recognised`.
- Fix: recognise the DER prefixes as is done for PKCS#12, and give key and certificate extensions the `unreadable` failure.

### U1-adv-8 Data after the first DER object is ignored: low
- Where: material.rs:154, 159, 220 discard the remainder.
- Input: c.crt = a good DER certificate followed by an RSA-1024 one; c.der = a certificate followed by a PKCS#8 key; a PUBLIC KEY block holding a 2048-bit and then a 1024-bit SPKI.
- Observed: only the first is reported; complete. Fix: a non-empty remainder counts as not read.

### U1-adv-9 Wrong RSA size in PEM and DER when the modulus has no leading zero byte: low
- Where: material.rs:194-195, x509-parser 0.16 `key_size` drops the first byte always.
- Input: `openssl genrsa 2047` public key. Observed RSA-2040 (1023 gives 1016, 1025 gives 1024, 3071 gives 3064). The SSH path is exact (1023). The error is always downwards, so no weak key looks strong.
- Fix: use the SSH bit count (`ssh_modulus_bits`) on the modulus.

### U1-adv-10 Keys of unknown kind or curve carry no note and stay complete: low
- Where: material.rs:31 and :36.
- Input and observed: PKCS#3 DH public key: algorithm none, status unknown, priority low, though Shor-breakable. P-192, brainpoolP256r1 and explicit parameters: `EC`, no curve, no size, no note, so a weak P-192 key is not told apart. RSAES-OAEP and unknown OIDs: algorithm none.
- Fix: a note with the OID and curve, `EC` of unknown size counted like undecoded RSA, and DH and P-192 entries.

### U1-adv-11 Fields other than evidence are not redacted: low
- Key text placed in a certificate's CN (600 characters, all five formats, cut to 21 in text), in a PEM label of up to 64 characters (`-----BEGIN <40 hex> PRIVATE KEY-----`, all formats), in an `ssh-mldsa<text>` type (JSON, CBOM, Markdown), a dependency version, a cipher or host-key list, or `tls_private_key.algorithm` (JSON; version also CBOM) is copied. These need a key in a place where none belongs.
- One realistic case, not a private key: `"jose": "git+https://u:ghp_...@github.com/x/jose.git"` in package.json puts the token in JSON and CBOM (deps.rs:177).
- Fix: apply `redact()` to these fields and drop URL userinfo; allow only known labels and SSH types.

### U1-adv-12 Output about 65 times the input: low
- Input: 2 MiB of `-----BEGIN RSA PRIVATE KEY-----` lines: 63,550 findings, 138 MB CBOM, 92 MB JSON, 41 s for all formats in one run. Time grows about linearly (8k/16k/32k lines: CBOM 3.3/9.5/13.4 s). Fix: cap findings per file, with a coverage failure.

### U1-adv-13 `.crt` with over 4096 bytes of text before the PEM header is called unreadable: low
- lib.rs:722. The certificate is not reported; the scan is correctly incomplete. The same for a UTF-16 .crt. Fix: search the whole (decoded) text.

## Questions answered
- (a) Leak: yes, 1; contrived ones in 11. None from the PEM, OpenSSH or key-store detectors, warnings, errors or fingerprints.
- (b) Unreported with complete: yes, 2, 3, 5, 6, 7, 8; weak signature under-rated, 4.
- (c) Wrong algorithm or size: 4, 9, 10. SSH certificates with mixed types were right.
- (d) No crash, hang or quadratic time found; amplification, 12.

## Considered and rejected (failed attacks)
- Private key as plain, CRLF, CR-only, UTF-16 with BOM, UTF-8 BOM, leading text, JSON-escaped, `.env`: found, header-only evidence.
- PEM body in one-line Python and Go source beside a crypto call, base64 of 24+ characters: masked.
- Broken Terraform, package.json, Cargo.toml and notebook holding a key: warnings carry no key text.
- `--ai`, AIBOM and inventory feed with a PEM and a JWK `d` in `.env`: no leak.
- `aegisq:ignore` above a private key: still reported.
- PKCS#12 under another name: found. YAML-indented certificate: found. Multiple blocks in a .pem with one damaged: incomplete.
- RSA modulus non-minimal, negative, zero or empty: unknown size and incomplete, never inflated. Exponent 0, 1, negative or 4000 bytes: size right (a bad exponent itself is not reported).
- RSA-PSS keys, DSA, X25519, Ed448, ML-DSA-44/65 certificates: right algorithm.
- OpenSSH certificates, all 16 pairs of RSA-1024, RSA-3072, P-384, Ed25519: right. Outer and inner SSH type differing, webauthn type, negative modulus: incomplete.
- `openssl x509 -text` output of a small certificate as .crt: found.
- 2 MiB of unclosed BEGIN lines, long labels, empty blocks, `AAAA` or `ssh-rsa` repeats, one huge block: 0.1 s or less, except many `RSA PUBLIC KEY` blocks (output cost, 12).

## Not checked
- ssh-keygen and puttygen are not installed: SSH inputs came from Python cryptography or by hand; the .ppk was a stub.
- SLH-DSA certificates, real MD2/MD4 signatures, X.509 CRLs, real PGP keys.
- ELF/PE and OCI paths by experiment; `--include-tfstate` and `--kms-export` leaks; archives beyond one JAR.
- lib.rs outside the lines listed; the other files beyond the parts named. No fuzzing.
