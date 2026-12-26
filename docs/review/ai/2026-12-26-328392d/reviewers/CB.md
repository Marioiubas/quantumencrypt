# CB: cryptography and protocols (algorithm names, signing, TLS probe)

> AI review, one reviewer of several. No human reviewed anything recorded here. Reviewer and author are AI models, possibly of the same family, and can share blind spots. A clean result is not proof of security. Where reviewers differ, the summary of the lead decides.

Candidate 328392d, compared with the previous one. Binaries: `aegisq-new` e140bf59…, `aegisq-old` 8112d57d…. All commands below were run with these. Keys, certificates and servers were made for the review, on 127.0.0.1.

## Read

| File | SHA-256 | What was read |
|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | `a51a108bf968b5895adda05c6907284d072759e9605bbda062a463cf2f16b151` | changes, every hybrid-pq and quantum-resistant row, KMS rows |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | `0b5a41c9d0afbaf1b2490427b8cd63b3aa7fc6cda804f03cd20a57f0b425aebf` | changes, every line whose parts are all of a safe status; the others compared by machine |
| `crates/aegisq-core/src/algorithm.rs` | `2c18a8d92a099cb051f60552921334eaac87d82d76566c748db5cb87a51340ce` | all code; of the tests only the changes |
| `crates/aegisq-core/src/algorithm/names.rs` | `cc631755a9a41d96d5c1892f3db8acff8c3913df3151e2d71f7f9ee902450d7f` | whole |
| `crates/aegisq-policy/src/document.rs` | `4994776634d7a424366900b54a8555fa70bbd0729ef72903d6c2f74e46a9edfe` | whole |
| `crates/aegisq-report/src/attest.rs` | `a10258f0ce8e977c44b645438e4c6d7605e8228624a77eea2ab375c26c47e97d` | all code; of the tests only the names |
| `crates/aegisq-cli/src/cmd/attest.rs` | `8fdec676b5636364886494a29b07b3e1820b5403443bc5dd7ec56d3d607fb764` | whole |
| `crates/aegisq-probe/src/tls.rs` | `4007d3e3a67cc6346994ac08745743f4862f4a5ce2dfe5dc4e6e4fec41546a97` | whole |
| `crates/aegisq-probe/src/legacy.rs` | `31e4aa3dbb79b74bb1a6dabc2e6d175cce429f40bcbfc2e085358b9126461c94` | whole |
| `crates/aegisq-probe/src/tls12.rs` | `e0115714d9b402308f1e52ae0b33ad96dab14365aaec00b95051c9636a055e7b` | whole |

Also read, without a verdict: the TLS part of probe `lib.rs`, `one_reading.rs`, `cmd/diff.rs`, `evidence.rs` (`Claims`), most of `classification_snapshot.rs`.

## Phase 1 findings

### CB-1, low, older: a digest of a TLS suite name that is not SHA-1 or MD5 goes unread, and the name stays quantum-resistant
`crates/aegisq-core/src/algorithm/names.rs`, `suite()`, the `match ending` near its end (about line 1960).

- Command: `aegisq-new classify NAME`. Old gives the same.

| Name | Observed |
|---|---|
| `TLS_AES_256_GCM_SM3`, `…_WHIRLPOOL`, `…_RIPEMD160`, `…_MD4`, `…_SHA-1` | one line: AES-256-GCM, quantum-resistant, level 5 |
| `TLS_PSK_WITH_AES_256_CBC_SM3`, `…_RMD160` | one line: AES-256-CBC, quantum-resistant, level 5 |
| `AES-256-GCM-SM3`, `AES-256-GCM-RIPEMD160` (no suite) | the digest is listed as well, as unknown or classically broken |
| `TLS_AES_256_GCM_SHA1` | HMAC-SHA-1 is listed |

- Expected: the digest is listed, or the name is unknown. The header of the file says "Every part of a name has to be understood before the name may get a safe status". That is false here.
- Cause: only the endings `sha`, `sha1` and `md5` add a line. A digest is a known word, so `unexplained` and `says_more` do not object.
- With a second digest after a correct name, MD2, MD4, Tiger, Streebog, SipHash and UMAC are lost too (`TLS_AES_256_GCM_SHA384_MD4`).
- The same loss outside suites, also in old: `HKDF-SHA512-SM3`, `HMAC-SHA512-UMAC-32`, `HMAC-SHA512-ECB` and `ML-KEM-768-PBKDF1` give only the first part, quantum-resistant. `PBKDF1` alone is unknown.
- Refutation tried: none of these names is registered, and registered suites with such a digest have a classical key exchange or an unknown cipher, which is reported. Of 47,168 generated names, the only post-quantum ones with such a loss were those with PBKDF1. So the effect is small.
- Fix: add every digest and MAC of the name that is unrated or weak, as `identify_one` does for a cipher.
- List B.

### CB-2, low, older: a report with an `aegisq:ignore` always gets a warning that it was changed, and a finding that was removed can stay unnoticed
`crates/aegisq-policy/src/evidence.rs`, `Claims::counted` (about line 499). The file is not in my scope; I met it while testing signed reports.

- `summary.total` counts active findings only. It is compared with all findings, suppressed ones included.
- Input: a scan of a small directory with 4 findings, one of them with `# aegisq:ignore test`. The report is not changed.
  `aegisq-new scan proj2 --format json -o r.json; aegisq-new diff r.json r.json`
- Observed: "the report's summary counts 3 finding(s) and the report has 4: findings may have been added to it, or the summary changed". `policy check` prints the same as WARNING. A CBOM gives the same. Old gives the same.
- The other direction: from this report I removed the active RSA-1024 finding. `diff --fail-on-new low` exits 0 and says nothing about the count. Without a suppression, the same change gives "findings may have been taken out of it".
- `docs/POLICY.md`, line 40, promises the warning for a report "whose summary counts other numbers of findings than it lists". It is false both ways.
- Refutation tried: exit codes do not depend on it, and somebody who can edit an unsigned report can edit the count as well. So it is low. But it is an ordinary report, and a warning that is always there is not read.
- Fix: compare `total + suppressed` with the number of findings, and `suppressed` with the suppressed ones. For a CBOM use `aegisq:summary.suppressed`.
- List A: a small change in code; writing it down would not make the text true.

### CB-3, low, new: a server with TLS 1.0 or 1.1 only is not asked for its second certificate, and the probe says "complete"
`crates/aegisq-probe/src/tls.rs`, `other_key` (line 548): `obs.kinds` has only kinds seen in TLS 1.2 and 1.3.

- Input: `openssl s_server -tls1 -cert ec.pem -key ec.key -dcert rsa.pem -dkey rsa.key -cipher ALL:@SECLEVEL=0`, with an RSA-1024 key and a SHA-1 signature.
- `aegisq-new probe --allow-list a.toml --fail-on-incomplete`: exit 0, "complete for the declared scope", only the ECDSA-P256 certificate. `openssl s_client -tls1 -cipher ECDHE-RSA-AES128-SHA` gets the RSA-1024 one. The same with `-tls1_1`.
- Old: exit 1, incomplete, no certificate read. So the new version reads more, and it now calls the result complete.
- `docs/ALLOWLIST.md`, line 72: "When all certificates seen are of one kind of key …, at most two more connections ask for one of the other kind". That is false here. The scope text on the report ("that no answer in TLS 1.2 and 1.3 showed") can be read either way.
- Refutation tried: TLS 1.0 itself is a critical finding, so a gate at `critical` fails anyway, and such servers with two kinds of key are rare. That keeps it low.
- Fix: count kinds seen in old versions and ask with the suites of the other kind; or add a `certificate-not-read` gap; or correct the two texts.
- List B, if the text is corrected.

### CB-4, info, new: small points of the probe
- `other_key`: after a full TLS 1.2 answer, a `protocol_version` alert (70) to the question for the other kind counts as "none" without a word (complete, tried with a fake server). `tls12::says_none` does not list 70, so its comment is not true for it. Treat `NotAccepted` like `Unknown` there.
- An ECDSA certificate beside an RSA-PSS (`id-RSASSA-PSS`), DSA or Camellia-only RSA certificate: only ECDSA is shown, complete. The ClientHello offers no `rsa_pss_pss_*` scheme. The scope text says "or of further kinds" and "other … cipher suites", so it is a stated limit. RSA-PSS keys could be named.
- `lib.rs:1270`: the note on `probe.tls.version` says that the probe "read only its version and cipher suite". It now reads the certificate too.

### CB-5, info: what the snapshot test does not bind
The test compares the text exactly and changes the files only with `AEGISQ_UPDATE_SNAPSHOT=1`. The gate hashes only the two snapshot files. A change of `names.rs` for a name in neither file passes test and gate; CB-1 is such a place. `identify_suite` and the TLS group lists of configuration files are not in the snapshots. List B.

## Verdict

| File | Verdict | Reason |
|---|---|---|
| `classification.txt` | approved | every safe row is right, from my knowledge of the standards |
| `spellings.txt` | approved | the same; 1965 of 1965 lines agree with the program |
| `algorithm.rs` | approved | no finding |
| `names.rs` | approved | CB-1 is low and needs invented names; the header should be corrected or the code |
| `document.rs` | approved | one test decides the kind, for `attest`, `verify`, `diff`, `policy` and the claims |
| `report/src/attest.rs` | approved | no finding |
| `cli/src/cmd/attest.rs` | approved | no finding |
| `tls.rs` | approved | CB-3 and CB-4 are low and info |
| `legacy.rs` | approved | no finding |
| `tls12.rs` | approved | one comment, CB-4 |

## Phase 2: old findings

| ID | Result | Original input | Variation |
|---|---|---|---|
| CB-1 = CA-1 | fixed | `runs:1` or `runs:[]` with `Coverage`; `BomFormat` with `Components`: accepted by old, now `diff` 2 and `verify` 1 | `$schema`, `version`, `runs` and `Coverage`; `RUNS` with `COVERAGE`; `{"tool","runs","Findings"}`: refused |
| CB-2 = CA-2 | fixed | repeated `findings` with `1e999`, a lone surrogate, a byte-order mark: refused | UTF-16, `NaN`, byte 0 at the end, form feed or no-break space in front: refused. A comment (`/*x*/`, `#`) or U+200B in front still verifies; no JSON reader takes that, so no finding |
| CB-3 = CA-3 | fixed | SM3, BLAKE2s, Whirlpool, Tiger, GOST beside HashML-DSA and HashSLH-DSA: unknown | BLAKE2b-512, SHA256-SHA512 in both orders, `SM3withMLDSA65`: unknown; `ML-KEM-768-SM3` lists SM3 |
| CB-4 | partly | all names of the report are unknown now | `TLS_AES_256_GCM_40_SHA384`, `PSK-AES256-56-CBC-SHA384`: unknown. A digest in a suite is still lost: CB-1 above |
| CB-5 | fixed | a repeat on line 2 of JSON Lines: refused | line 3, other case, CR LF and an empty line: refused |
| CB-6 | fixed | `AES-192-XTS`: unknown | `AES-192-XTS-PLAIN64`: unknown |
| CB-7 | not changed, info | `HMAC-SHA256-32` quantum-resistant, `UMAC-64` reduced-margin | `HMAC-SHA512-80` quantum-resistant |
| CB-8 | fixed | the KMS row is HashSLH-DSA-SHA2-128s | `classify` gives the same name |
| CB-9 | fixed | `tool` with `bomFormat` CycloneDX: `cyclonedx` in `attest`, a CBOM in `diff` | `bomFormat: null`: native in both |
| CA-4 | fixed | DSA-7680 and DSA-15360: 128 bits | DSA-3072: 128, DSA-1024: 80 |
| U68A-1 = PB-3 | fixed | ECDSA first, RSA-1024 for TLS 1.2: both shown (old: one) | RSA first, TLS 1.3 only, client certificate demanded: both shown. TLS 1.0 or 1.1 only: CB-3 |
| U68A-3 | fixed | TLS 1.2 with a client certificate demanded (Python server that closes at once; not Go): old 23 of 30 runs incomplete, new 30 of 30 complete | OpenSSL with `-verify_return_error`: 30 of 30 complete |
| U68A-5 | fixed | TLS 1.2 connection cut after the certificate: old nothing, new ECDSA-P256 and a gap | cut inside the certificate, or after 100 bytes: a gap, no certificate |

## Checked and found sound

**Names.** 47,168 generated names (32 safe names with 134 words, 11 ways to join them): none became safer than in old. What stayed safe was looked through by word; see CB-1. DSA, RIPEMD, SM3, short pre-hash digests: right.

**Signing.** The order of checks: principal, allowed signers, private-key file, digest, statement, signature (armour at byte 0, version 1, empty reserved field, namespace, key type, key, principal, signature), then the one-reading check. File bytes are read once, and `diff` parses the bytes that were checked.
- About 45 documents through `verify` and `diff --require-signed`: byte-order mark, data after the end, repeated and escaped keys, other case, U+017F, U+212A, `bomFormat` in every form, SARIF, JSON Lines. No case where the check and the reader took a different kind.
- Every key of a real report (110) and CBOM (45), one at a time in upper case: each key that changes the result of `diff` is refused, except the two inside `assumptions.thresholds`, which are only compared.
- About 40 allowed-signers forms: patterns, negation, validity dates, `cert-authority`, options twice, quotes, CR, tab, byte 0, invisible characters, wrong key type. Each is honoured or refused (exit 2).
- 9 Ed25519 keys of small order, among them forms that are not canonical: refused. Signature with S+L, zero bytes, other namespace, version 0 or 2, reserved data, two signatures, text around it: refused. Exit codes 0, 1 and 2 as documented.

**Probe.** The ClientHellos for TLS 1.0 to 1.2 were taken from the wire and parsed: all lengths fit, no extension twice.
- 40 fake answers: fragments, empty records, alerts, wrong lengths, 16 MB announced, empty or junk certificate, other message in place of the certificate, suite or version that was not offered. Never a false "accepted" or "not offered"; every certificate that was not read is a gap.
- Slow, silent, endless servers: stopped at four timeouts, 16 MB of memory.
- 41 certificates: 32 read, a gap for the other 9.
- The report nowhere claims trust. Each certificate says "the probe does not validate trust", and where no handshake was completed, that nothing shows who holds the key.

## Not checked

- `ssh-keygen` is not installed, so OpenSSH was compared from knowledge. The inside of `ssh-key`, `ed25519-dalek`, `p256`, `rustls`.
- P-256 signatures were not made by me; only the code was read.
- STARTTLS and SOCKS routes, a Go server, servers other than OpenSSL, Python and my fakes.
- The standards themselves were not opened. The unit tests of `attest.rs`. Rows of the snapshots that are not of a safe status.

## Doubts and dissent

- FN-DSA is quantum-resistant while its standard is not published, and Falcon is reduced-margin. Two names for nearly one scheme get two answers. The owner decided this; I would prefer one answer.
- CB-3: another reviewer may call it medium, because the result changed from incomplete to complete. I keep low, since the critical finding for TLS 1.0 is always there.
