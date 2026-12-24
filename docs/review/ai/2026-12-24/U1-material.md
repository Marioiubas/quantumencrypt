# U1: keys, certificates and the masking of secrets

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U1-r1](reviewers/U1-r1.md) (both files), [U1-r2](reviewers/U1-r2.md) (`untrusted.rs`), [U1-adv](reviewers/U1-adv.md) (adversary, both). None saw another's result.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `b5159701af12363b64983d07aa378518942e9d58ba369d7a81740f97ee0880d4` | **changes requested** (3 of 3) |
| `crates/aegisq-discovery/src/material.rs` | `f1ba13f18b8ec660a8429a8da7cd6219cca7536a57ecf00b585dff97da6f6054` | **changes requested** (2 of 2) |

What held: no private-key **body** came through source evidence in 2,142 generated files and 8 outputs. No control or bidirectional character, live HTML or extra table cell came from hostile names. No panic in 240,000 random lines and 10,000 changed key files, and cost grew linearly.

## Findings (consolidated)

"Leak" means that the text is in the JSON report and in the CBOM; the text and Markdown reports do not show evidence.

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U1b-1 | **high** | The literal key of common keyed calls leaks: `ARC4.new(b"…")`, `KeyStore.load(in, "…".toCharArray())`, `Hmac::<Sha1>::new_from_slice(b"…")` (`untrusted.rs:941-1012`). Reproduced by the lead (ARC4) | When a rule captured the call as a cipher, MAC or KDF, mask every literal argument that is not algorithm text | r1-2, r2-1 |
| U1b-2 | **high** | Key bytes with a cast, a suffix or more than one byte per number leak: `(byte)0x2b`, `0x2bu8`, 32-bit words (`untrusted.rs:1087-1142`). Reproduced by the lead (Java) | Let casts, suffixes and quotes belong to the separator; count bytes, not items | r1-1, r2-2, adv-4 |
| U1b-3 | **high** | The key of a call written over several lines leaks. The same call gives one masked finding and one that shows the key (`source.rs` `scan_segment`, rule 4). Reproduced by the lead with `jwt.encode` | Take literal ranges from the syntax tree, or give the rules the text before the line | adv-1 |
| U1b-4 | **high** (r2: medium) | The value of a name that says it is secret leaks in common forms: `os.getenv("DB_PASSWORD", "…")`, `process.env.SECRET \|\| "…"`, `props.put("password", "…")`, Rust raw strings, a value on the next line (`untrusted.rs:882-937`). Rule 3 says "whatever it looks like" | After a secret name, mask every literal up to the end of the statement | r1-3, r2-3, adv-3 |
| U1b-5 | **high** (r1: medium, r2: low) | A token in the query of a dependency address is masked in the evidence and printed in `version` (`untrusted.rs:105`, `finding.rs:171-191`). Reproduced by the lead | Mask query values in `safe_identifier` | adv-2, r1-7, r2-6 |
| U1b-6 | medium | Random keys pass `is_random`: 87 % of 40-character base85 and about 22 % of 16-character base32 strings are shown, though rule 5 names base32. A password in an address that contains `/` is shown (`untrusted.rs:613`) | Judge a literal as a whole too; state the measured limit | r1-4, adv-4, adv-5 |
| U1b-7 | medium | An apostrophe earlier on the line switches rule 4 off (`untrusted.rs:980-995`) | Read the line again without a quote that has no partner; join both results | r2-4 |
| U1b-8 | medium | **New fault:** the real Apache directive `SSLOpenSSLConfCmd` becomes `[REDACTED]`. The fingerprint changes, and `diff --fail-on-new low` exits 1 for an unchanged file. Reproduced by the lead | Do not mask a directive the parser matched from its own list | r2-5 |
| U1b-9 | medium | A `.key`, `.pem`, `.p8` or `.ppk` file that no detector reads is a coverage failure only if it holds a NUL byte, against the comment at `is_key_file` (`lib.rs:548-551,898`). A `server.key` with base64 DER passes `--fail-on low` | Apply the check at the end of the scan of a file | r1-5, adv-6 |
| U1b-10 | medium | Private keys in other common forms give no finding and a complete scan: private JWK, base64 PEM in a Kubernetes `Secret` or kubeconfig, `RSAKeyValue`, age, WireGuard, binary PGP (`material.rs`) | Recognise them by shape, or name them in the documents as not covered | r1-6, adv-7 |
| U1b-11 | low | Headers missed without a count (non-ASCII label, header split over two literals, PuTTY in JSON) | See the report | r1-8 |
| U1b-12 | low | No cap on SSH public keys: a 1.9 MiB file gives about 240 MiB of reports (`read_ssh_public_keys`) | Cap as for private keys | adv-9 |
| U1b-13 | low | Masking runs before cleaning, so an invisible character splits a token and the pieces stay; credentials in `--feed-subject` are copied; a notebook's kernel name and a PEM key in a certificate name are shown; an e-mail address becomes a live link; algorithm names outside the word list are hidden in evidence; some invisible characters pass | See the reports | r1-9 to 11, r2-7 to 9, adv-8, 10 to 12 |

## The findings of 2026-12-23

| Finding | Result | Why |
|---|---|---|
| U1-F1 | **partly** | The original inputs are clean. Key material still reaches evidence in other spellings (U1b-1 to 3) |
| U1-F2 to F7, F9, F10, F12 | fixed | Original inputs and variants. For F3, MD2 and MD4 were checked by reading only |
| U1-F8 | **partly** | DER keys are found. "An unreadable key file is a coverage failure" is not true without a NUL byte (U1b-9) |
| U1-F11 | **partly** | A token in an address query is still printed (U1b-5) |
| U2-F1 | **partly** | A constant is no longer copied. The same key as a literal in the call is (U1b-1) |
| U3-F8, U5-F3 | fixed | Low rest of U3-F8: a `digest` holding key text is shown in a warning |

## Dissent

U1b-4 and U1b-5 were rated high, medium or low by different reviewers. The lead takes high: a short password or a deploy token in a report that is meant to be shared is what T1 and T2 say cannot happen. U1b-1 to 5 were in the old candidate as well, so they are not regressions; U1b-8 is one.

## Not checked

Live probe replies, `scan --image`, `aibom.rs`, GitHub's own Markdown renderer, Windows, coverage-guided fuzzing.
