# U1, adversary role (candidate 4cfb9218338a)

Reviewer and author are both AI models, possibly of the same family. This is not a human review.

## 1. What was read and how it was tested

Read in full, except test code:
- `crates/aegisq-core/src/untrusted.rs` b5159701af12363b64983d07aa378518942e9d58ba369d7a81740f97ee0880d4
- `crates/aegisq-discovery/src/material.rs` f1ba13f18b8ec660a8429a8da7cd6219cca7536a57ecf00b585dff97da6f6054 (tests from line 837: first part only)

Read in part: `aegisq-discovery/src/{lib,source,suppress,notebook}.rs`, `walk.rs`, `ai/mcp.rs`, `aegisq-core/src/finding.rs`, `untrusted/tests.rs`, `aegisq-report/src/markdown.rs`, `aegisq-cli/tests/untrusted_output.rs`, THREAT_MODEL T1/T2/T32, SECURITY_INVARIANTS X-1..X-4, COMPLETENESS_MATRIX C5..C34.

Tested with `bin/aegisq-pin` (sha256 19c82532...), with `--ai` unless noted. All secrets are synthetic. No code was changed. `old-findings` and other reports were not opened (only the file names in `reports/` were listed).

## 2. Verdict

- `aegisq-core/src/untrusted.rs`: **changes requested** (1 to 5)
- `aegisq-discovery/src/material.rs`: **changes requested** (6, 7)

## 3. Findings

### U1-adv-1, high: the signing key of a call written over several lines is printed
`source.rs` `scan_segment` (`with_evidence_from(seg.shown, ..)`), `untrusted.rs` `key_arguments` (rule 4).

    import jwt
    def tok(p):
        return jwt.encode(
            p, "Sup3rS3cret!", algorithm="HS256"
        )

`aegisq-pin scan DIR -f json` gives two findings for the one call:

    "evidence": "jwt.encode( p, \"[REDACTED]\", algorithm=\"HS256\" )"
    "evidence": "p, \"Sup3rS3cret!\", algorithm=\"HS256\""

- Same for Python `hmac.new(\n b"...", m, hashlib.md5\n)`, JS `jwt.sign(\n {..}, "...", { algorithm: "HS256" }\n)`, Rust `ring::hmac::Key::new(\n ALG, b"...")`, Ruby `OpenSSL::HMAC.hexdigest(\n Digest::MD5.new, "...", d)`, Kotlin, and notebooks. Java `signWith(\n ALG, "...")` leaks with `--no-syntax` only.
- Runtime selections too: `hmac.new(\n b"tigerlily...", m, hashlib.new(alg))` puts the key in JSON and SARIF.
- Formats: JSON and CBOM (`additionalContext`); SARIF for runtime selections.
- Expected: rule 4, "literals in the arguments of a call that takes a key", and T2. This is a form that code formatters produce, with default options. It is not the documented limit (a secret "that nothing marks"), because rule 4 marks it, and the tool masks it in the neighbouring finding.
- Cause: the rules see the physical line only; the call's name is on an earlier line. The existing test uses one-line calls.
- Fix: give the redactor the text before the line (open calls and names), or do not report the physical line inside a rendered call, or take literal ranges from the syntax tree. Add multi-line cases to `untrusted_output.rs`.

### U1-adv-2, high: a token in a dependency's URL is masked in the evidence and printed in the version
`finding.rs:171-191` (`AssetKind::Library` through `safe_identifier`), `untrusted.rs` `safe_identifier`.

    {"dependencies":{"node-forge":"https://git.example/x.tgz?private_token=Zk3qT9xLw2VbRnPy7Hs"}}
    "version":  "https://git.example/x.tgz?private_token=Zk3qT9xLw2VbRnPy7Hs"
    "evidence": "node-forge https://git.example/x.tgz?private_token=[REDACTED]"

- JSON and CBOM. Also `?token=`, a token in the URL path, and Cargo `git =`. User and password before `@` are masked, and so are tokens with a known prefix.
- The comment on `safe_identifier` assumes that "no secret" is expected there. For a URL that is false, and T2 says values given to secret names are masked in every name.
- Fix: apply rules 3 and 5 to the path and query of an identifier that is a URL.

### U1-adv-3, medium: rule 3 ("whatever it looks like") misses ordinary forms
`untrusted.rs` `named_values`, `literal_at`, `mask_literals`. Each line also has an MD5 call; output is the evidence:
- Rust raw string: `let password = r#"Sup3rS3cret!"#` gives `let password = [REDACTED]"Sup3rS3cret!"#`. The prefix is masked and the secret is shown.
- `passwords = ["x", "Sup3rS3cret!"]`: shown.
- `user, password = "bob", "Sup3rS3cret!"`: `bob` is masked, the password shown.
- `password = (` or `password = \`, value on the next line: shown.
- Ruby `password: %q(...)`; `secret = cfg.x or "..."`: shown.
- `# password: tigerlilymarigold, rotate` and `# aegisq:ignore password tigerlilymarigold`: shown. The second also reaches Markdown and SARIF.

### U1-adv-4, medium: rule 5 misses random text it says it covers
`untrusted.rs` `is_random`, `noise`, `is_identifier`. 1500 random strings each, in `x = f("..."); h = hashlib.md5(m)`; share shown whole:

| alphabet | 16 chars | 20 | 24 | 32 |
|---|---|---|---|---|
| base32 (named in the rule) | 21% | 12% | 0.6% | 0 |
| base64 | 1.3% | 0.8% | 0 | 0 |
| a-z0-9 | 12% | 3.6% | 0.1% | 0 |
| a-z only | 21% | 13% | 8% | 2.5% |

- 16-character base32 is a usual form of a TOTP seed (`IT26YGKZJ63ZHDFS` is shown).
- Also shown: Java `(byte)0x4d, (byte)0x1f, ...` ("lists of byte values"), arrays of 32-bit words, `4d1f 9ac0 7be2 ...` in groups of 4 or 8, base64 with `%2B`/`%2F` or `\u002B` (Azure `sig=`): pieces of up to 15 characters.
- Fix: accept the byte casts and escapes; treat text of one alphabet without separators as random unless it is made of known words; state the measured miss rate in the module documentation.

### U1-adv-5, medium: a password with `/` in a URL is printed
`untrusted.rs:613`. `postgres://svc:Tig3r/Li1y@db.internal/x` is shown whole, since the search for `@` stops at the first `/`. Such a URL is malformed (`/` should be `%2F`), but it is written often. Fix: if `user:` was seen and an `@` follows before a space or quote, mask up to it.

### U1-adv-6, medium: a file named as a key and not read counts as nothing
`lib.rs:548-551` and `scan_bytes_xref`. The comment on `is_key_file` says "One of these that is not read is a coverage failure". This holds only for files with a NUL byte. As text, these give no finding, `complete: true` and exit 0 with `--fail-on low`:
- `server.key` with base64 of a PKCS#8 key without a PEM header (also `.pem`, `.p8`, `.priv`, `.pfx`, `.csr`, `.p7b`); `.crt` is counted correctly;
- `a.ppk` with a UTF-8 byte-order mark before `PuTTY-User-Key-File-2:` (`OTHER_PRIVATE` allows only spaces and tabs there).

The only trace is the exclusion "text that no detector recognised".
Fix: `unread = true` when `is_key_file` and no key rule matched; allow U+FEFF in the pattern.

### U1-adv-7, medium: private keys in Kubernetes secrets and other common wrappers are silent, and not documented
`material.rs` `read_pem_text`, `pem_label`. No finding, `complete: true`, exit 0 with `--fail-on low`:
- `kind: Secret` with `tls.key: LS0tLS1CRUdJTi...`, and `client-key-data` in a kubeconfig (certificates too);
- `"-----BEGIN " + "PRIVATE KEY-----\n" "MIIE..."`: the header is counted in `unread`, but not in `unread_data`, so a source file drops it without a word, although the body is there;
- JWK with `d`, WireGuard `PrivateKey =`, age keys, DNSSEC keys, a key in a string without a header, PuTTY text inside JSON or a comment.

The documents claim detection from headers only, so this is a plausible miss and an undocumented limit, not a broken claim. I found no line in README, SECURITY_ASSUMPTIONS or COMPLETENESS_MATRIX that names base64-wrapped PEM or private JWKs as not found.
Fix: search for `LS0tLS1CRUdJTi` (the header alone is enough); count a header with an unreadable label when data follows; list the rest as limits.

### Low and info
- **U1-adv-8, low**, `untrusted.rs` `markdown_text`: "no address becomes a live link by itself" is false. A certificate with subject `CN=evil@evil.example` becomes `evil\@evil.example`, which cmark-gfm (cmarkgfm) renders as `<a href="mailto:evil@evil.example">`. `mailto:` and `xmpp:` are the same. Fix: write `&#64;`, or use inline code.
- **U1-adv-9, low**, `material.rs` `read_ssh_public_keys`: no `MAX_FINDINGS`. A 1.9 MiB `x.pub` of one repeated line gives about 240 MiB over all outputs in 5 s. `MAX_FINDINGS` exists to stop this for PEM. Source lines are the same (137 MiB). Inside a zip it stayed bounded.
- **U1-adv-10, low**, `lib.rs` `unsupported_languages`: a notebook's kernel name is a JSON key without cleaning, so a token there appears in JSON; the other formats mask it.
- **U1-adv-11, info**: file and archive member names are never masked (a documented choice in `safe_warning`). A token in a name reaches text, JSON, CBOM, SARIF, Markdown and the feed. THREAT_MODEL T2 should say so.
- **U1-adv-12, info**: U+3164, U+115F and variation selectors pass `is_unsafe_char`; they are invisible but do not reorder text.

Compared with the previous candidate (same inputs): 1 to 4 are not new. The new version masks more, but the physical line, the raw string and the version still leak.

## 4. What held

- **Private key bodies**: 2142 generated files (RSA, EC, Ed25519, encrypted, OpenSSH; one line, escaped, concatenated, hexadecimal, without header; 11 source types, 20 config, manifest, KMS, MCP, notebook and Terraform forms, plus a zip), in 3 option sets, 8 outputs, any 12-character window. No piece came through source evidence. Hits came only from key text put where a version, a cipher list or group name, a kernel name or an MCP command belongs.
- **Found or counted**: UTF-16 with and without a byte-order mark, CR, CRLF, NUL bytes, indentation, comment signs, JSON escapes, no or odd extension, past the size cap, PNG/ELF/zip/tar with a key added, DER of five kinds, PKCS#12, JKS, several objects in a file, PGP, ssh.com, `aegisq:ignore` on a key.
- **Injection**: 27 hostile names as files, zip members, dependencies, SSH algorithms and MCP servers. No control or bidirectional character in any output; no live HTML, no extra table cell with cmark-gfm.
- **Resources**: 29 inputs of up to just under 2 MiB aimed at quadratic behaviour: 5.3 s at most (the SSH file of finding 9; the rest under 4 s). 10,000 mutated key files: no panic. Zips of about 170 KiB: 16 s and 364 MB at most.

Not checked: `scan --image`, `probe`, `policy`, `diff`, `--ai-user-configs`, Windows, GitHub's own Markdown rendering, HCL parser time (known, U4).
