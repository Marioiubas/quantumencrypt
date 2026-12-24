# U1: certificates and keys in scanned files

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U1-r1](reviewers/U1-r1.md) (reviewer), [U1-adv](reviewers/U1-adv.md) (adversary). Neither saw the other's result.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-discovery/src/material.rs` | `ed14e38fd18065fc9d9702912e6f83dd66fb1bf50e0f0108a3588e19ce92b6f4` | **changes requested** (2 of 2) |

`crates/aegisq-discovery/src/lib.rs` and `crates/aegisq-core/src/finding.rs` are not gated. Both reviewers read only the parts of `lib.rs` that use this file, so there is no verdict on it.

What held: `material.rs` itself puts no private-key content in a report, an error or a fingerprint. No panic and no quadratic growth in 400,000 mutated certificates and 160,000 random SSH blobs. SSH certificate fields are read in the order that OpenSSH documents. All 16 faults the reviewer injected made a test fail, in a separate build folder with a marker per build.

"Silent" means: no finding, no uncertainty record, coverage `complete`.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U1-F1 | **high** | Private keys reach JSON and CBOM through source evidence: `redact()` (`finding.rs:279,290`) does not mask base64url or colon-separated hex. Same root as U5-F3; reproduced there by the lead. T1, T2 and X-1 are false | Judge a run with `-`, `_`, `:` and `` as part of it; blank the values of private fields | adv-1 |
| U1-F2 | **high** (r1: medium) | One NUL byte appended to a PEM private key hides it: silent, the gate passes, and openssl still reads the key (`lib.rs:757-758`). Reproduced by the lead | Look for `-----BEGIN ` before skipping a file as binary | adv-2, r1-4 |
| U1-F3 | medium | SHA-1 in a certificate signed with RSASSA-PSS is not reported: priority low, `--fail-on high` passes. With PKCS#1 v1.5 and the same key it is critical. MD2 and MD4 are missed too (`algorithm.rs:995`). Reproduced by the lead for PSS | Read the PSS parameters (no hash means SHA-1); add MD2 and MD4 | r1-1, adv-4 |
| U1-F4 | medium | In a file that is not a PEM file, a sentence that mentions the BEGIN line before a valid certificate hides the certificate, silently (`material.rs:151`). Reproduced by the lead | Start again at a nested BEGIN; count every block that does not decode | r1-2, adv-5 |
| U1-F5 | medium | Control characters in a certificate name reach the terminal and Markdown unchanged, also from a probed server; links stay live. T3 is false. Reproduced by the lead | Escape control characters and Markdown in names | r1-3 |
| U1-F6 | medium | Only the first private key on a line is reported (`material.rs:108`) | Go through all matches | adv-3, r1-8 |
| U1-F7 | medium | Outside PEM files these are silent: certificates with escaped line ends, `TRUSTED` and `X509` labels, private-key labels with a hyphen, PGP blocks | Accept these forms, or count them | adv-5, adv-6 |
| U1-F8 | medium (r1: low) | DER keys, and DER certificates under other names, are silent. For raw DER keys T32 documents this | Recognise the DER prefix; count key extensions that cannot be read | adv-7, r1-8 |
| U1-F9 | low | Data after the first DER object is ignored and not counted, a private key included | Read on, or count it | r1-5, adv-8 |
| U1-F10 | low | An unknown key type or curve has no note; the certificate is shown with the algorithm of its signature | Note the OID | r1-6, adv-10 |
| U1-F11 | low | Free text from the file reaches names and other fields (`ssh-mldsa\S*`), without redaction | Allow known types only; redact | r1-7, adv-11 |
| U1-F12 | low | A 2047-bit RSA key is shown as 2040, P-521 as 512; 65 times more output than input; a `.crt` with 4 KiB of text before the PEM is called unreadable | See the reports | r1-9, r1-10, adv-9, adv-12, adv-13 |

## Dissent

U1-F2: r1 rated it medium. The lead follows the adversary, because a usable private key passes the gate with one byte added.

## Not checked

Certificates made by `ssh-keygen`, 5 of the 18 faults in the review guide, coverage-guided fuzzing, `lib.rs` as a whole, and any fix.
