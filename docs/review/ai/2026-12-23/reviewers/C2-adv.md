# C2-adv: adversary (G-CRYPTO)

AI review. Reference: `ssh-keygen` OpenSSH 9.6p1 (Ubuntu 1:9.6p1-3ubuntu13.20, unpacked in the work directory). Target: `$S/bin/aegisq-all`.
Throwaway keys only. Harness: `$S/work/C2-adv/{h,as,sig,st}.py`.

## Read
| File | SHA-256 | Lines |
|---|---|---|
| crates/aegisq-report/src/attest.rs | 639ceff7cdee0ac40d18b1796b33b147fc1b30922f802c72d5eb6825673ef9ea | all non-test code; test module only in part (tool output was cut) |
| crates/aegisq-cli/src/cmd/attest.rs | f2c598afb2034b2faf3d7b2e5d221d2b782bbd92af440e2fe4458267cbc56528 | 1-176 |
| crates/aegisq-cli/src/cmd/diff.rs | 33835cf0d0344fd901e1ab5e1238409a7f32cd9d4647013dd6b2d06da600fa28 | 1-96 |
| docs/design/signing.md | 12dbcf1ba848f59dbd3578734823e0b88d51335a6c2d71e560ac84fa3649717b | all |
| docs/review/AQ11_AQ12_GCRYPTO_PACKET.md | 74494282b01d3b22778176b57b3ab2146d818a0b100d047a9fdf2b0f8b2eaca0 | all |

Also `read_capped` in cmd/mod.rs and the T28 row of THREAT_MODEL.md.

## Verdicts
| Path | Verdict | Reason |
|---|---|---|
| crates/aegisq-report/src/attest.rs | CHANGES REQUESTED | C2-adv-1: restrictions documented as errors are silently dropped |
| crates/aegisq-cli/src/cmd/attest.rs | CHANGES REQUESTED | its accept decision inherits C2-adv-1; own defects are low (C2-adv-5) |
| crates/aegisq-cli/src/cmd/diff.rs | CHANGES REQUESTED | only by inheriting C2-adv-1 through `require_signed`; bytes verified = bytes compared held |

## Findings
Setup for all (K = public key of the signer):

    ssh-keygen -t ed25519 -N '' -C '' -f ed; K="$(cat ed.pub)"
    ssh-keygen -Y sign -n aegisq-report -f ed r.json      # likewise a2.json
    aegisq verify r.json --allowed-signers as.x
    aegisq diff r.json a2.json --require-signed --allowed-signers as.x
    ssh-keygen -Y verify -n aegisq-report -I alice -f as.x -s r.json.sig < r.json

"Accepted" below means both AegisQ commands exit 0; ssh-keygen exits 255.

### C2-adv-1: options after a quoted principal with no space are swallowed; the restriction is dropped
- Severity: medium. attest.rs:344-366 (`tokens`), 445-458. Reproduced.
- Input, each accepted:
  - `"alice"namespaces="git" $K`: ssh-keygen: key is not permitted for use in signature namespace "aegisq-report"
  - `"alice"cert-authority $K`: ssh-keygen: could not verify
  - `"alice"valid-before="20200101" $K`: ssh-keygen: key has expired
  - `"alice"bogus $K`: ssh-keygen: bad options: unknown key option
- Cause: OpenSSH ends a quoted principals field at the closing quote. `tokens` ends it only at whitespace, so the options become part of the principal and are never parsed. Output shows `principals: alice"namespaces="git`.
- Control: `"alice"namespaces="aegisq-report" $K` is accepted by ssh-keygen, so this is a valid OpenSSH line, not a malformed one.
- Expected: exit 1 for the namespace case, exit 2 for the others, as signing.md and T28 say ("errors rather than ignored").
- Effect: a holder of a key the operator limited to git, expired, or listed only as a CA can sign accepted reports. Needs the operator to have written such a line; an attacker does not control this file.
- Fix: refuse a principals token that has a `"` anywhere but as its first and last character.

### C2-adv-2: names in a `namespaces` list are trimmed; OpenSSH does not trim
- Severity: low. attest.rs:409. Reproduced.
- Accepted: `alice namespaces="git, aegisq-report" $K` (also `" aegisq-report"`, `"aegisq-report "`, and with U+00A0). ssh-keygen: not permitted for this namespace.
- Fix: do not trim; refuse whitespace in a name.

### C2-adv-3: other lines accepted that OpenSSH refuses
- Severity: low. Reproduced.
  - a. `<U+FEFF>#alice $K` (UTF-8 BOM, first line commented out): accepted with principal `<BOM>#alice`. attest.rs:438-439. A key disabled by commenting it out still counts. Without the BOM it is refused. U+200B does the same. OpenSSH also parses the line, but it matches only the literal principal `<BOM>#alice`. Fix: refuse a BOM and invisible format characters.
  - b. `alice namespaces="aegisq-report,git\" $K`: `\"` is an escaped quote in OpenSSH (invalid options), a closing quote here. attest.rs:344, 373. Fix: refuse a backslash in options.
  - c. `alice<U+00A0>$K`, or U+3000 between type and key: Unicode whitespace separates fields here. attest.rs:352. Fix: split on space and tab only.
  - d. `!alice $K`: no identity can match in OpenSSH (`-I alice` and `-I bob` both 255). Special case of F-7. Fix: refuse `!`, `*`, `?` in principals until they are matched.

### C2-adv-4: the DSSE fallback hides a duplicated statement field and gives one file two meanings
- Severity: low; extends F-4/F-5 and defeats control C-1. attest.rs:252-267. Reproduced (st.py).
- Input, signed by an allowed key: one JSON object with `_type` twice, a statement for report r, and `payloadType` + `payload` of a statement for report b. `verify b.json` exits 0, r exits 1. Expected: refused for the duplicated `_type`.
- With `_type` once, `verify r.json` exits 0 although a DSSE reader sees a statement about b.
- JSON arrays (`[_type, [[{"sha256":..}]], predicateType]`) are also accepted as statements.
- Needs an allowed signer to sign the crafted file.
- Fix: choose the form by its keys once, refuse a file with both, no fallback after an error, require objects.

### C2-adv-5: file names and the signed subject reach the terminal raw
- Severity: low. cmd/attest.rs:142-148, 165-168; aegisq-report/src/diff.rs:639, 698-704. Reproduced.
- A report named `evil\nverified: prod.json (sha256 00), signed by ...\n.json` fails with exit 1, but stderr holds a whole forged line starting `verified: prod.json`. A name with ESC[2K CR prints raw on success.
- `diff --require-signed` prints ESC, OSC and BEL (and, in text, newlines) from the signed `subject` in text and Markdown. Same without signing.
- Principals: control characters are refused, but bidi/zero-width characters and text such as `"alice), namespace aegisq-report, sha512 (reviewed"` print as written.
- Fix: escape control and format characters in paths and subjects; quote principals.

### C2-adv-6: quadratic principal de-duplication
- Severity: low (trusted file). attest.rs:557-562. Reproduced.
- One key on many lines with distinct short principals, inside every cap: 256 KB (60,800 principals) took 22-26 s; 1,045,265 bytes (208,000) took 325 s, exit 0. Shared machine, supplied binary, whose build profile I did not establish. The time is spent only when that key's signature verifies.
- Fix: a set, or a cap on principals.

### C2-adv-7: small-order Ed25519 public keys are accepted as signers
- Severity: low; same as OpenSSH 9.6p1. attest.rs:462-485, 553-556. Reproduced (sig.py).
- With the identity point (`01 00..00`) allowed, R = identity, S = 0 verified 4 of 4 different messages with no private key, in both tools. Orders 2, 4 and 8 verified for some messages.
- Needs an operator to add a key someone hands them. After that anyone, not only that person, can sign.
- Fix: refuse weak keys when parsing the file.

### C2-adv-8: signature-file forms accepted that OpenSSH refuses
- Severity: info. attest.rs:534. Reproduced. Bytes and key are still verified in each case.
- Text or a blank line before the armour; bare CR line ends; a non-empty `reserved` field that the key holder signed.
- signing.md's "signature is altered: rejected" is therefore not exact. ECDSA (r, n-s) and a zero-padded r also pass, as in OpenSSH.

## Questions answered
- Bytes verified = bytes used? Yes. With 10,803 atomic swaps of a good and an altered report during 200 `verify` and 200 `diff` runs: 113 + 95 accepted, 87 + 105 refused, 0 with the wrong digest, 0 diffs showing altered content.
- Can a missing or bad signature pass `--require-signed`? Not in the cases tried (list below).
- Known F-1 to F-9: F-1 seen again; the others not repeated.

## Considered and rejected
Attacks that failed (refused, exit 1 or 2):
- Options: cert-authority, valid-after, valid-before, unknown, upper case, duplicate namespaces, negation and patterns, unquoted or empty list, trailing comma, two option fields, mid-word quotes, unterminated quote.
- File bytes: NUL, CR inside a line, leading VT before `#`. CRLF line ends are accepted by both tools.
- Key labels: Ed25519 blob labelled cert, RSA, P-256, sk, ML-DSA or upper case; trailing bytes, junk or extra padding in the key.
- Namespaces: git, file, prefix, suffix, case, trailing NUL, space or newline, empty, and each relabelled as aegisq-report.
- Algorithms: P-384, RSA-3072, RSA-1024, SHA-1, hash label swap, sk algorithm or key, algorithm/key mismatch both ways.
- Signature values: Ed25519 S+L (OpenSSH accepts it), ECDSA zero, r=s=n, s+n, SHA-512 inner hash, signature over the raw message.
- Encoding: trailing bytes at every level, versions 0, 2 and 2^31, unsigned reserved field, bad magic, trailing text or second signature, BOM, headers, other label, base64url, raw blob, empty.
- Statements: nested DSSE, duplicate payload, duplicate key through a \u escape, trailing data, BOM, NUL, upper-case digest, 1025 subjects, no subject match, report signature reused for a statement. 100,000-deep nesting in an ignored field: no crash.
- diff: signature missing, from another report, empty, a directory or a dangling link; empty or missing signers file; one flag without the other. All exit 2 with no diff.
- Inputs: /dev/zero as report (2) or signature (1); stdin for two inputs (refused); private key as signature (2).

Not counted as findings:
- `<input>.sig` as a FIFO blocks forever (stopped at 20 s). Ordinary for file tools; fails closed.
- `verify` with stdout on /dev/full panics, exit 101 instead of 2. Fails closed.
- A signed statement passed as the report verifies: those bytes were signed.
- A namespace list with a name over 1,024 bytes before `aegisq-report` is accepted here and refused by OpenSSH: no practical effect.

## Not checked
- OpenSSH versions other than 9.6p1; real hardware keys and certificates.
- `ssh-key`, `ed25519-dalek` and `p256` source; black box only.
- Fuzzing beyond the hand-made cases; Windows and macOS; `attest` output.
- Swapping the statement, signature or signers file during a run (each is read once in the code).
- diff report parsing after verification, beyond the subject field.
