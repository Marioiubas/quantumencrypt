# Design: tamper-evident reports (experimental-signing)

Status: **UNREVIEWED**. Written for the human cryptographic reviewer of the G-CRYPTO gate ([REVIEW_GATES.md](../REVIEW_GATES.md)). Everything here is behind the non-default CLI feature `experimental-signing`, is outside the stability contract, and labels its output `UNREVIEWED` until a ledger entry exists. Workstream 05-05-attest of [PLAN_1.0.md](../PLAN_1.0.md).

## Goal and non-goals

A scan report is evidence: an auditor compares the report from before a migration with the one after it (`aegisq diff`). The goal is that a changed byte is detected and that a report can be tied to a key listed in an allowed-signers file. It does not identify a person: the principal is a label from that file, and whoever holds the key can sign.

Non-goals:

- **AegisQ never signs.** It has no signing code path, takes no key, and never generates, stores or reads a private key. There is no `--key` option (outside `#[cfg(test)]` there is no key handling at all, and the tests use committed signatures, not keys). Signing is done by tools built for it: `ssh-keygen` (with a file key, a PIV token or an ssh-agent backed by a KMS), `cosign`, or an HSM.
- No new cryptography. AegisQ hashes with `sha2` and verifies with the RustCrypto `ssh-key` crate's `PublicKey::verify`. It composes no primitive, no signature scheme, and no composite or dual signatures.
- It does not say anything about whether a report is *correct*: a signature says who vouched for exactly these bytes.

## What is signed

Two ways, both with the SSHSIG namespace `aegisq-report`:

1. **The report itself.** `ssh-keygen -Y sign -f KEY -n aegisq-report report.json` writes `report.json.sig`. `aegisq verify report.json --allowed-signers FILE --signer PRINCIPAL` checks it. This is the simple path and the one `diff --require-signed` uses.
2. **An in-toto statement about the report.** `aegisq attest report.json > report.statement.json`, then sign the statement (`ssh-keygen -Y sign ... report.statement.json`), then `aegisq verify report.json --statement report.statement.json --allowed-signers FILE --signer PRINCIPAL`. AegisQ checks the signature over the statement's exact bytes, then that those bytes are AegisQ's report statement, with the SHA-256 of the report's exact bytes as its one subject.

The namespace binds the purpose: a signature an allowed key made for a git commit (`git`), a file (`file`) or anything else does not verify as a report signature.

## The statement

`aegisq attest REPORT [--format statement|dsse|predicate] [--policy FILE] [--reproducible]` writes an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md):

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{ "name": "bank.json", "digest": { "sha256": "<hex of the exact bytes>" } }],
  "predicateType": "https://github.com/marioiubas/quantumencrypt/attestation/report/v0",
  "predicate": {
    "tool": "aegisq",
    "tool_version": "<version of AegisQ that wrote the statement>",
    "report_format": "aegisq-json | cyclonedx | sarif | other",
    "report_schema_version": "1 or null",
    "report_tool_version": "<version that wrote the report, or null>",
    "policy_sha256": "<SHA-256 of --policy FILE, or null>",
    "reproducible": false,
    "review": "UNREVIEWED"
  }
}
```

- The digest covers the **exact bytes**: there is no JSON canonicalisation, so re-serialising a report (even to an equal JSON value) changes its digest. Reports are deterministic with `--reproducible`, which makes a digest reproducible from the same input.
- `report_schema_version` and `report_tool_version` are copied from a native JSON report only when they are plain version strings (`[0-9A-Za-z.+-]`, at most 64 characters); otherwise they are null. They are informational: the digest is what binds.
- `reproducible` is **declared by the operator, not checked**.
- `policy_sha256` lets a reader check which policy file (an `aegisq.toml` or a `policy check` rule file) the operator says was used.
- The statement has no clock and no random value, so the same inputs give the same bytes.
- `predicateType` is version 0 while the feature is experimental; it is an identifier, not fetched.

`--format dsse` wraps the statement's exact bytes, base64 encoded, as the payload of an unsigned [DSSE](https://github.com/secure-systems-lab/dsse) envelope (`payloadType` `application/vnd.in-toto+json`, `signatures: []`) for signers that add DSSE signatures. Those are checked with the tool that made them: AegisQ does not verify DSSE signatures, and `verify --statement` refuses an envelope, even one with a valid SSHSIG beside it, so that nobody takes the envelope's own signatures for checked. `--format predicate` prints the predicate alone, for `cosign attest-blob --predicate FILE --type <predicateType> report.json`, which builds and signs its own statement.

### What `verify --statement` accepts

A signed document must have one meaning: whoever signed it and AegisQ must not read it differently. So a statement is refused if it repeats a key in any object, however deep and however the key is escaped (RFC 8259 leaves the meaning open), if two keys of one object, or a key and a field that AegisQ reads, differ only in case (Go's `encoding/json` ignores case, so it would read `"Subject"` as `subject`), if it is not a JSON object throughout where one is expected, or if it has any member of a DSSE envelope. Beyond that:

- **One subject**, with a name and exactly one digest, `sha256`, of 64 lower-case hexadecimal digits. The name is shown (`as '...'`) and not compared with the report's file name, which says nothing about its content. A statement about several reports is not something AegisQ writes, and it is refused.
- **AegisQ's own predicate, version 0, exactly:** the eight fields above and no other, `tool` `aegisq`, `review` `UNREVIEWED`, and `report_format`, `report_schema_version` and `report_tool_version` as AegisQ derives them from the report's bytes. `tool_version`, `policy_sha256` and `reproducible` are what the signer declares; only their type is checked. The predicate's specification is this document, so it may be strict: a field such as `approvedForDeployment` in signed bytes would look verified to a reader. A field cannot be added without a new version of the predicate type.
- **Unknown fields of the statement and its subject are ignored**, as in-toto Statement v1 requires of a consumer. They are never printed or passed on. `verify` vouches for the report's digest and nothing else in the statement.

## Verification

`aegisq verify REPORT [--sig FILE] --allowed-signers FILE --signer PRINCIPAL [--statement FILE]`:

1. Prints the `UNREVIEWED` label (stdout), whatever the outcome.
2. Checks that `--signer` is one exact principal, and reads the allowed-signers file (1 MiB cap), refusing it before parsing if it holds a private-key header.
3. Reads the report (256 MiB cap) and computes its SHA-256; with `--statement`, reads the statement (1 MiB cap). Either is refused if it is a private key, by its first line (a report may quote such a header).
4. Reads the signature (`--sig`, default `<report>.sig` or `<statement>.sig`; 64 KiB cap; refused if it holds a private-key header). At the default path it must be a regular file: whoever can put a pipe there would make the check wait for ever.
5. Requires the signature file to start with `-----BEGIN SSH SIGNATURE-----` and a line end (LF or CRLF), as OpenSSH does; `ssh-key` alone would skip text before it. Parses the armour with `ssh-key`, then requires: version 1 (the version is outside the signed data; `ssh-key` and OpenSSH accept lower versions, which would let a signature file be altered without failing); an empty reserved field; namespace `aegisq-report`; key type Ed25519 or ECDSA P-256; and one allowed-signers entry that holds the signature's public key, permits the namespace and lists the `--signer` principal. All three must be on one line.
6. Calls `PublicKey::verify("aegisq-report", message, &sig)` of that allowed key. `ssh-key` hashes the message with the signature's hash (SHA-256 or SHA-512), rebuilds the SSHSIG signed data (magic, namespace, reserved, hash algorithm, hash) and verifies the signature with `ed25519-dalek` or `p256`.
7. With `--statement`: only now parses the statement, from the same buffer the signature was checked over, and checks it as described above.
8. If the report is one JSON object, refuses it (exit 1) when an object repeats a key, also in another case, or when a field that AegisQ reads stands in another case, or when it is nested too deeply to find that out (V5-3).

A signature file is not a unique name for a signature. For ECDSA, (r, n-s) verifies wherever (r, s) does, as in OpenSSH, and the armour can be wrapped differently. That changes neither the signed bytes nor the key; do not use the hash of a signature file as an identifier.

Exit codes: 0 verified; 1 any verification failure (altered report, altered or malformed signature, unknown signer, a signer other than `--signer`, wrong namespace, unsupported key type, a statement that is refused or does not name the report, oversized signature); 2 a usage or configuration error (missing file, malformed or oversized allowed-signers file, oversized report or statement, a `--signer` that is not one exact principal, a private key passed as an input, a signature at the default path that is no regular file, or a result that cannot be written).

A program that is started with its standard output closed (`>&-`) can not tell: the Rust runtime opens `/dev/null` in its place, in the same way as a caller that discards the output on purpose (Python's `subprocess.DEVNULL`, for example). Then the result line is lost, and the exit status still says whether the signature verified (V5-5).

The result line starts with `verified:` and puts the names of files and subjects last, on one line and without control or invisible characters, so that a name cannot forge a result.

### Signed diffs

`aegisq diff BEFORE AFTER --require-signed --allowed-signers FILE --signer PRINCIPAL` reads each input once, checks the signature at `<input>.sig` over exactly those bytes, and only then parses and compares them. An input that repeats a key in any object is refused, also in a field that AegisQ does not read, and also when the two keys, or a key and a field that AegisQ reads, differ only in case (V5-2). A signature alone does not show that a report is the one to compare, so the pair is checked as well:

| Check | Refused | Explicit exception |
|---|---|---|
| Signer | An input not signed by `--signer` | `--before-signer A --after-signer B` (both, in place of `--signer`), for example after a change of signer |
| Order | `generated` of the later input is before that of the earlier one, compared as instants (RFC 3339) | None: the two are swapped |
| Order | Both have the same time, or one has none | `--allow-unordered`, for example for two `--reproducible` reports, which carry the same fixed time |
| Subject | The `subject` values differ, one is empty, or one has invisible characters or (in a CBOM) more characters than are compared | `--allow-subject-change`, for example after a rename |
| Which baseline | Only with `--before-sha256 HEX`: the earlier input has another SHA-256 | Leave the flag out |
| Which report | Only with `--after-sha256 HEX`: the later input has another SHA-256 | Leave the flag out |
| How old | Only with `--after-not-before TIME`: the later input declares an earlier time, or none | Leave the flag out |
| Whose | Only with `--subject NAME`: an input declares another subject | Leave the flag out |

Any failure is an error with exit 2, and no diff is printed. An exception that was needed prints a warning. Signer, declared time and declared subject of both inputs are printed on stderr in every case. The diff itself says in every format, under *Signatures (experimental, UNREVIEWED)* or `signed` (schema `schemas/experimental/aegisq-diff-signed.v1.schema.json`), who signed each input with which key, its SHA-256 and declared time, the exceptions that were used, and the limits below.

`generated` and `subject` are **declared by the signer**, and what follows from them is little:

- **The later input need not be the latest report.** With reports of three times, t0 < t1 < t2, and a regression in t2, somebody who cannot sign can offer t1 in place of t2: it is validly signed and later than t0, so it is accepted. The order check stops only two inputs that are swapped, and the earlier report offered again as the later one. To rule the others out, the gate must know which report it wants: take its SHA-256 from the job that wrote it and give it as `--after-sha256`, or give the start of the pipeline as `--after-not-before`. Without either, the output says that nothing shows it. The bound of `--after-not-before` is compared with the declared time, so it stops an old report, not a signer who writes a wrong time.
- **The earlier input need not be the right baseline (V5-1).** Of three reports, b0 with a finding, b1 without it and b2 with it again, somebody who cannot sign can offer b0 in place of b1: the finding is then no longer new. Take the SHA-256 of the baseline from the record of the last scan that was accepted and give it as `--before-sha256`. Without it, the output always says that nothing shows it.
- **There is no `--max-age` flag:** an age computed from a time that the signer writes would look like a freshness check. Trusted time needs a time-stamping authority or a transparency log, and AegisQ uses neither. A declared time in the future is accepted and named as a limit, because it orders nothing.
- **An equal subject does not show that the reports are of one system.** Without `scan --subject NAME`, the subject is the name of the scanned directory, and two systems that are both scanned in `app/` have the same. Give each system its own name in `scan`, and the name you expect with `--subject` in `diff`; without it, the output says so.
- **Scans of different scope** are noticed whether signed or not: a later scan that left out more makes `--fail-on-new` fail ([MIGRATING.md](../MIGRATING.md#110-diff---fail-on-new-also-fails-when-the-later-scan-covered-less)).

### Allowed signers

The format is OpenSSH's (`ssh-keygen(1)`, ALLOWED SIGNERS): `principals [options] keytype base64-key [comment]`. AegisQ implements a strict subset. Where OpenSSH and AegisQ could read a line differently, AegisQ refuses it (exit 2):

- Fields end at a space or tab. Other white space, control characters, invisible characters, a byte-order mark at the start and a backslash in the principals or options are errors. So is a quote inside the principals: `"alice"namespaces="git" ssh-ed25519 ...` is a restricted entry for OpenSSH, and reading it as one long principal would lose the restriction.

- Ed25519 and ECDSA P-256 keys are used. Lines with other OpenSSH key types (RSA, DSA, P-384, P-521, FIDO security keys `sk-*`, certificates) are skipped and counted on stderr; a signature by such a key fails (exit 1). A FIDO token therefore does not work with `verify`; a PIV token that signs through an agent with a plain P-256 key makes ordinary signatures.
- The key must be of the type that the line names, and an ECDSA P-256 key an uncompressed point of the curve, as OpenSSH writes and requires it (SEC 1 also has a compressed form, which `p256` reads). A line of these two types with any other key is an error, not a skipped line.
- An Ed25519 key of small order is an error (`ed25519-dalek`'s `is_weak`): anyone can make signatures for it. OpenSSH 9.6 accepts such keys.
- `namespaces="a,b"` with exact names is honoured: an entry whose list lacks `aegisq-report` does not authorise reports. As in OpenSSH, the option name is compared without case and the namespaces with case, so `AegisQ-Report` is another namespace. Namespace patterns (`*`, `?`, `!`), empty names and white space in a name are refused: OpenSSH takes ` aegisq-report` after a comma for another namespace.
- `cert-authority`, `valid-after`, `valid-before` and unknown options are **errors** (exit 2): ignoring a restriction would widen trust. (OpenSSH compares a validity window with the current time, or with one it is told; an SSHSIG carries no signing time. Remove an expired key from the file.)
- Principals are matched, as with `ssh-keygen -Y verify -I`: `--signer` must equal one principal of the entry exactly, with case. Principal patterns (`*`, `?`, `!`) are refused, in the file and on the command line, as are principals that are empty, longer than 256 characters or hold white space, and more than 64 on a line.
- Errors name the line number, never the line, so a secret pasted by mistake is not echoed.

## Algorithms

Ed25519 and ECDSA P-256, as `ssh-keygen` and common hardware tokens (PIV) emit them, with SHA-256 or SHA-512 as the SSHSIG message hash. These are classical signatures on post-quantum migration evidence: a future quantum computer could forge them. That is accepted for now (owner decision in [PLAN_1.0.md](../PLAN_1.0.md)) because reports are short-lived evidence and standard signing tools do not yet emit ML-DSA. ML-DSA will be accepted only as a single signature from standard tooling once it emits one; there will be no composite or dual-signature semantics. `ssh-key`'s `mldsa` features are not enabled (RustCrypto `ml-dsa` is banned outside `aegisq-bench` by `deny.toml`).

Sigstore bundles are not verified by AegisQ: use `cosign verify-blob --bundle report.json.bundle ... report.json` (or `cosign verify-blob-attestation` for a statement made with `cosign attest-blob`). AegisQ does not reimplement Sigstore.

## Threats (T28 in THREAT_MODEL.md)

| Threat | What stops it |
|---|---|
| A report is altered after signing | The signature is over its exact bytes (or a statement names its SHA-256); any change fails verification (tested: first, middle and last byte) |
| The signature is altered or truncated | `ssh-key` rejects it; version must be 1 (tested: every alphanumeric base64 character of an Ed25519 signature, every truncation). Another encoding of the same signature may pass; see "Verification" |
| The signature is stripped | `diff --require-signed` refuses unsigned input (exit 2); plain `diff` has no such guarantee |
| A signature from another context is replayed | The namespace must be `aegisq-report` |
| A signature over another report is swapped in | Verification fails; a statement must name this report's digest, and only this one |
| A signed statement reads differently in another tool | Repeated keys, keys that differ only in case, a second subject or digest, a predicate AegisQ would not write, and DSSE envelopes are refused |
| A signer trusted for one role signs for another | `--signer` names the principal; a key listed for another principal does not count |
| A key not trusted for reports signs | Only keys in the allowed-signers file whose namespaces permit `aegisq-report` count |
| The allowed-signers file is edited by an attacker | Out of AegisQ's control: keep it outside the code under review (as with policy files, T26) |
| A signing key is stolen | Out of AegisQ's control: remove the key from allowed signers; AegisQ has no revocation list or time check |
| The two inputs of `diff --require-signed` are swapped, or the earlier report is passed as the later one as well | The declared times must be in order; no flag accepts a reversal ("Signed diffs") |
| An old, validly signed report that is later than the earlier input is passed as the later one | **Not stopped by the order check**, and the output says so. `--after-sha256` stops it; `--after-not-before` stops one that declares an earlier time than that |
| A report of another system is compared | The declared subjects must be equal, and with `--subject` the one that is named. **Not stopped** when both systems have the same one, as the names of scanned directories often are: use `scan --subject` |
| An old, validly signed report is passed as the earlier input of a diff, so that a finding that is back is not new | **Not stopped without `--before-sha256`**, and the output says so in every format |
| An old, validly signed report is presented to `verify` as if it were current | **Not stopped.** Nothing shows freshness: the signer declares the time, and AegisQ has no trusted clock. The gate must fetch the report it means to check |
| A signed report reads differently in another tool | Repeated keys and keys in another case are refused, by `diff --require-signed` and by `verify` |
| A signer writes a wrong time, or gives another system's report this subject | **Not stopped.** Both are the signer's word |
| An accepted exception is not seen by whoever reads the saved diff | The diff names the signers, the exceptions and the limits in every format |
| A crafted signature, statement or allowed-signers file attacks the parser | Size caps, typed parsing (`ssh-key`, `serde_json`), errors not panics (tested with truncations and garbage), no content echoed |
| A private key is passed in place of a signature or allowed signers | Refused before parsing on its header; never read |

## Open questions for the reviewer

The independent AI review of 2026-12-23 answered the four questions this section used to ask, and those of the packet [AQ11_AQ12_GCRYPTO_PACKET.md](../review/AQ11_AQ12_GCRYPTO_PACKET.md). The owner has not decided them one by one; they approved fixing what the review found (2026-12-24), and the code follows the reviewer's answers. The code has not been reviewed since, and a reviewer may change them:

- `verify` and `diff --require-signed` require an identity (`--signer`), as `ssh-keygen -Y verify -I` does.
- RSA and FIDO (`sk-*`) signatures are not accepted for now. An `sk-*` signature carries flags (user presence, user verification) that a verifier would have to interpret, and no user has asked for them.
- Only SSHSIG version 1 is accepted.
- `predicateType` stays version 0 under the repository URL until the human review.
- There is no `--max-age` ("Signed diffs").

After the third AI review (V5-1 to V5-5, 2026-12-24), `--before-sha256` exists, signed reports are held to the same rule about the case of keys as statements, and `verify` checks it too; these are open in the same way.

The second AI review (2026-12-24, C2b-1 to C2b-10) led to these further choices, which are open in the same way: keys that differ only in case are refused; a proven reversal is refused whatever the flags; `--after-sha256`, `--after-not-before`, `--subject` and `scan --subject` exist, and leaving them out is accepted and named as a limit, not refused.
