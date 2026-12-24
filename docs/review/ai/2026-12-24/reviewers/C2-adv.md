# C2-adv: adversary, experimental signing (G-CRYPTO)

## 1. Role and limits

Attack role only: try to make `attest`, `verify` and `diff --require-signed` say yes wrongly. Tested with the pinned release binary and OpenSSH 9.6p1, synthetic keys only. Reviewer and author are AI models, possibly of the same family. This is not a human review.

| File | SHA-256 | Read |
|---|---|---|
| `crates/aegisq-report/src/attest.rs` | `be287ed37967e34c068e052a185fefd21081f6b712b4833c00ad35ad0765e327` | All non-test code; the unit tests only in part |
| `crates/aegisq-cli/src/cmd/attest.rs` | `e705a46f08279c0b2e5642bc255fa1b89228f707a9e885e9c60170a77ad2dfd7` | In full |
| `cmd/diff.rs`, `docs/design/signing.md`, THREAT_MODEL T28 | | In full |
| `cmd/mod.rs`, `core/untrusted.rs`, `report/diff.rs`, `report/cbom_in.rs`, `ssh-key` 0.7.0 `sshsig.rs` | | The parts the targets call |

## 2. Verdict

- `crates/aegisq-report/src/attest.rs`: **changes requested** (C2-adv-1, medium).
- `crates/aegisq-cli/src/cmd/attest.rs`: **approved, with low findings open** (C2-adv-3, -4, -5).

Nothing made `verify` or `diff --require-signed` exit 0 for bytes that the named signer did not sign.

## 3. Findings

In the commands, `D` is `--allowed-signers as --signer alice@x`.

### C2-adv-1 (medium): a signed statement can still have two readings, through keys that differ only in case

`attest.rs:389` and `check_statement`. Unknown fields of the statement and its subject are ignored without looking at their names. Go's `encoding/json` matches struct fields without regard to case and keeps the last match, so for a Go reader `Subject` replaces `subject`.

Input: AegisQ's own statement for `new.json`, plus one member, signed by alice:

    , "Subject":[{"name":"prod.json","digest":{"sha256":"000...0"}}]}

`aegisq verify new.json --statement st/Subject.json D` prints `verified: sha256 ce9b18a0..., ... as 'new.json'`, exit 0. A 10-line Go program (`json.Unmarshal` into a struct tagged `subject`) reads the same bytes as `prod.json`, `sha256:000...0`.

The same works for:
- `Digest` and `Name` inside the subject
- `PredicateType`
- `Predicate` (Go reads `review: APPROVED`)
- `\u017fubject` (long s, which Go folds to `s`)

`"Payload"` also gets past the DSSE check in another case.

Expected: refused. `signing.md:57` says "whoever signed it and AegisQ must not read it differently", and T28 says "a statement must have one reading".

Not refuted: in-toto lets a consumer ignore unknown fields, but AegisQ already refuses envelope members and repeated keys for this very reason. Limit: the signer has to sign such a statement, for example a signing service that checks it with Go. I tested Go's standard decoder, not cosign or an in-toto library; a protobuf-JSON reader may behave differently.

Fix: refuse a key of the statement, subject or digest that equals a known name after case folding (include U+017F and U+212A) but is not that name, and do the same for the DSSE names.

### C2-adv-2 (low): `attest` uses about 90 times the report's size in memory

`attest.rs`, `ReportHead`: `tool`, `schema_version`, `version` and `bomFormat` are read as `serde_json::Value`, so a large value there is built in full. The comment says that everything else is skipped unread; these four are not bounded.

`{"tool":[{"":0},{"":0},...]}`: 20 MB took 1.9 GB; 100 MB (the cap is 256 MiB) under an 8 GB limit aborted with `memory allocation of 632 bytes failed`, status -6. `verify --statement` calls the same code, but only once the signature and digest are right.

Low because the file is large and is one the operator chose to attest. Fix: a visitor that keeps a short string and ignores any other value.

### C2-adv-3 (low): a FIFO as an input hangs the gate without end

`cmd/attest.rs:121` (`read_sig`) and `read_capped`. `mkfifo q.json.sig; aegisq verify q.json D` and `aegisq diff old.json q.json --require-signed D` both hang (killed by `timeout 3`, 124). The default signature path is not named by the operator, so whoever can write next to the report can do this. It fails closed. Fix: open with `O_NONBLOCK` and refuse a FIFO, or accept only regular files for the default `.sig` path.

### C2-adv-4 (low): two different CBOM subjects can count as equal

`cmd/attest.rs:260` compares subjects that `cbom_in.rs:325` (`clean`) has already shortened to 1024 characters and in which unsafe characters became spaces. Two signed CBOMs named `"p"*2000+"SYSTEM-A"` and `...SYSTEM-B` compare with exit 0 and no warning; so do `prod<U+200B>A` and `prod A`. In native reports a subject of only U+200B passes the "declares no subject" check.

`signing.md` says a pair is refused if "the subject values differ, or one is empty". Low: real names are rarely that long and the subject is the signer's word. Fix: compare the raw values, and refuse a subject that was shortened or has no visible character.

### C2-adv-5 (low): output lines and exit codes

- `cmd/attest.rs:246`: the declared time is free text printed before the subject. With `--allow-unordered`, a `generated` of `2030-01-01T00:00:00Z, signer-declared subject 'x'` prints a false subject before the real one. A warning does follow. Print the time only if it parses.
- A failed write to stdout panics: `aegisq verify new.json D >/dev/full` exits 101 with a panic message (`attest` too). The documented codes are 0, 1 and 2. It is never 0.

### C2-adv-6 (info): smaller points

- `check_principal` (`attest.rs:558`) says a character "that is not visible" is refused, but U+3164, U+115F, U+2800, U+FE0F, U+E0100, U+034F and U+180B are accepted in `--signer` and in the file. Comparison stays exact, so no wrong signer passes. The gap is in `is_unsafe_char`.
- `verify` prints nothing about age. The limit is documented in `signing.md`, but an old signed report gives the same line as a new one. Printing the declared time, as `diff` does, would leave a trace.
- The JSON array `["aegisq","1","9.9",null,[]]` is attested as `report_format: aegisq-json`.
- `attest r.json -o r.json` replaces the report with its statement without asking.

## 4. What held

- **(A)** Refused: another key, principal, namespace, RSA and P-384 keys, a signature or statement of another report, a list or pattern as `--signer`, swapped inputs, the same input twice, `--signer` without `--require-signed`. Each `--allow-*` flag excuses only its own problem, with a warning.
- **(B)** About 19,500 generated allowed-signers files and 20,300 generated signature files (`work/C2-adv/fuzz.py`: quoting, options, white space, key types, base64, armour, wrapping, SSHSIG fields, r/s and S variants), each also given to `ssh-keygen -Y verify`. **None was accepted by AegisQ and refused by OpenSSH.** About 7,900 were the other way round. No exit code but 0, 1 and 2.
- **(C)** Refused: repeated keys (also escaped, also deep), trailing data, a byte-order mark, a lone surrogate, comments, NaN, 1e999, an upper-case digest, 200,000 nested arrays. Repeated keys in reports and CBOMs tested with `diff` were refused.
- **(D)** File names with line breaks, ESC, U+202E, U+2028 and U+009B in 8 commands: no unsafe character and no forged line. Long subject names are cut.
- **(E)** 1 MiB statements: at most 103 MB and 0.1 s. 1 MiB allowed-signers files: 0.1 s or less. `/dev/zero` stops at the cap.
- **(F)** `strace` of `verify` shows the report and the signature opened once each. 200 runs while a symlink was swapped: 107 verified, all with the digest of the signed file. `/dev/stdin` given twice never verified unsigned bytes; the second read is empty, so only a real signature over an empty file passes, and the digest of the empty file is shown.

Not checked: the vendored cryptography, small-order keys, Windows, the author's tests and fuzz targets, OpenSSH versions other than 9.6p1.
