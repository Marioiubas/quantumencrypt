# Design: tamper-evident reports (experimental-signing)

Status: **UNREVIEWED**. Written for the human cryptographic reviewer of the G-CRYPTO gate ([REVIEW_GATES.md](../REVIEW_GATES.md)). Everything here is behind the non-default CLI feature `experimental-signing`, is outside the stability contract, and labels its output `UNREVIEWED` until a ledger entry exists. Workstream 05-05-attest of [PLAN_1.0.md](../PLAN_1.0.md).

## Goal and non-goals

A scan report is evidence: an auditor compares the report from before a migration with the one after it (`aegisq diff`). The goal is that a changed byte is detected and that a report can be tied to a key listed in an allowed-signers file. It does not identify a person: the listed principal is a label from that file, and whoever holds the key can sign.

Non-goals:

- **AegisQ never signs.** It has no signing code path, takes no key, and never generates, stores or reads a private key. There is no `--key` option (outside `#[cfg(test)]` there is no key handling at all, and the tests use committed signatures, not keys). Signing is done by tools built for it: `ssh-keygen` (with a file key, a hardware token or an ssh-agent backed by a KMS), `cosign`, or an HSM.
- No new cryptography. AegisQ hashes with `sha2` and verifies with the RustCrypto `ssh-key` crate's `PublicKey::verify`. It composes no primitive, no signature scheme, and no composite or dual signatures.
- It does not say anything about whether a report is *correct*: a signature says who vouched for exactly these bytes.

## What is signed

Two ways, both with the SSHSIG namespace `aegisq-report`:

1. **The report itself.** `ssh-keygen -Y sign -f KEY -n aegisq-report report.json` writes `report.json.sig`. `aegisq verify report.json --allowed-signers FILE` checks it. This is the simple path and the one `diff --require-signed` uses.
2. **An in-toto statement about the report.** `aegisq attest report.json > report.statement.json`, then sign the statement (`ssh-keygen -Y sign ... report.statement.json`), then `aegisq verify report.json --statement report.statement.json --allowed-signers FILE`. AegisQ checks the signature over the statement's exact bytes, then that the statement is AegisQ's report statement and names the SHA-256 of the report's exact bytes among its subjects.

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

`--format dsse` wraps the statement's exact bytes, base64 encoded, as the payload of an unsigned [DSSE](https://github.com/secure-systems-lab/dsse) envelope (`payloadType` `application/vnd.in-toto+json`, `signatures: []`) for signers that add DSSE signatures. `--format predicate` prints the predicate alone, for `cosign attest-blob --predicate FILE --type <predicateType> report.json`, which builds and signs its own statement.

## Verification

`aegisq verify REPORT [--sig FILE] --allowed-signers FILE [--statement FILE]`:

1. Prints the `UNREVIEWED` label (stdout), whatever the outcome.
2. Reads the allowed-signers file (1 MiB cap), refusing it before parsing if it holds a private-key header.
3. Reads the report (256 MiB cap) and computes its SHA-256; with `--statement`, reads the statement (1 MiB cap).
4. Reads the signature (`--sig`, default `<report>.sig` or `<statement>.sig`; 64 KiB cap; refused if it holds a private-key header).
5. With `--statement`: checks the statement (or a DSSE envelope around one) is UTF-8 JSON, an in-toto Statement v1 with AegisQ's predicate type, and names the report's SHA-256.
6. Parses the SSHSIG armour with `ssh-key`, then requires: version 1 (the version is outside the signed data; `ssh-key` and OpenSSH accept lower versions, which would let a signature file be altered without failing); namespace `aegisq-report`; key type Ed25519 or ECDSA P-256; the signature's public key equal to a key in the allowed signers whose entry permits the namespace.
7. Calls `PublicKey::verify("aegisq-report", message, &sig)` of that allowed key. `ssh-key` hashes the message with the signature's hash (SHA-256 or SHA-512), rebuilds the SSHSIG signed data (magic, namespace, reserved, hash algorithm, hash) and verifies the signature with `ed25519-dalek` or `p256`.

Exit codes: 0 verified; 1 any verification failure (altered report, altered or malformed signature, unknown signer, wrong namespace, unsupported key type, statement that does not name the report, oversized signature); 2 a usage or configuration error (missing file, malformed or oversized allowed-signers file, a private key passed as an input).

`aegisq diff BEFORE AFTER --require-signed --allowed-signers FILE` reads each input once, checks the signature at `<input>.sig` over exactly those bytes, and only then parses and compares them. A missing (stripped) or invalid signature is an error with exit 2, and no diff is printed.

### Allowed signers

The format is OpenSSH's (`ssh-keygen(1)`, ALLOWED SIGNERS): `principals [options] keytype base64-key [comment]`. AegisQ implements a strict subset:

- Ed25519 and ECDSA P-256 keys are used. Lines with other OpenSSH key types (RSA, DSA, P-384, P-521, security keys, certificates) are skipped and counted on stderr; a signature by such a key fails (exit 1).
- `namespaces="a,b"` with exact names is honoured: an entry whose list lacks `aegisq-report` does not authorise reports. As in OpenSSH, the option name is compared without case and the namespaces with case, so `AegisQ-Report` is another namespace. Namespace patterns (`*`, `?`, `!`) are refused.
- `cert-authority`, `valid-after`, `valid-before` and unknown options are **errors** (exit 2): ignoring a restriction would widen trust. (An SSHSIG carries no signing time, so validity windows cannot be checked against it.)
- Principals are displayed, not matched: any listed key that permits the namespace is accepted. There is no `-I identity` equivalent yet.
- Errors name the line number, never the line, so a secret pasted by mistake is not echoed.

## Algorithms

Ed25519 and ECDSA P-256, as `ssh-keygen` and common hardware tokens (PIV) emit them, with SHA-256 or SHA-512 as the SSHSIG message hash. These are classical signatures on post-quantum migration evidence: a future quantum computer could forge them. That is accepted for now (owner decision in [PLAN_1.0.md](../PLAN_1.0.md)) because reports are short-lived evidence and standard signing tools do not yet emit ML-DSA. ML-DSA will be accepted only as a single signature from standard tooling once it emits one; there will be no composite or dual-signature semantics. `ssh-key`'s `mldsa` features are not enabled (RustCrypto `ml-dsa` is banned outside `aegisq-bench` by `deny.toml`).

Sigstore bundles are not verified by AegisQ: use `cosign verify-blob --bundle report.json.bundle ... report.json` (or `cosign verify-blob-attestation` for a statement made with `cosign attest-blob`). AegisQ does not reimplement Sigstore.

## Threats (T28 in THREAT_MODEL.md)

| Threat | What stops it |
|---|---|
| A report is altered after signing | The signature is over its exact bytes (or a statement names its SHA-256); any change fails verification (tested: first, middle and last byte) |
| The signature is altered or truncated | `ssh-key` rejects it; version must be 1 (tested: every alphanumeric base64 character of an Ed25519 signature, every truncation) |
| The signature is stripped | `diff --require-signed` refuses unsigned input (exit 2); plain `diff` has no such guarantee |
| A signature from another context is replayed | The namespace must be `aegisq-report` |
| A signature over another report is swapped in | Verification fails; a statement must name this report's digest |
| A key not trusted for reports signs | Only keys in the allowed-signers file whose namespaces permit `aegisq-report` count |
| The allowed-signers file is edited by an attacker | Out of AegisQ's control: keep it outside the code under review (as with policy files, T26) |
| A signing key is stolen | Out of AegisQ's control: remove the key from allowed signers; AegisQ has no revocation list or time check |
| An old, validly signed report is replayed as current, or the two inputs of `diff --require-signed` are swapped or come from different signers | **Not stopped** (code review of 2026-12-14, AQ-12). Verification has no freshness check, does not require one signer for both inputs, does not bind a report to a subject, scope or the other diff input, and does not match the principal against an expected one. Changes to this are G-CRYPTO and wait for the review. Until then, check dates, the subject and the signer of both reports by hand |
| A crafted signature, statement or allowed-signers file attacks the parser | Size caps, typed parsing (`ssh-key`, `serde_json`), errors not panics (tested with truncations and garbage), no content echoed |
| A private key is passed in place of a signature or allowed signers | Refused before parsing on its header; never read |

## Open questions for the reviewer

- Is it acceptable that principals are not matched (any allowed key passes), or should `verify` require an identity like `ssh-keygen -Y verify -I`?
- Should RSA (`rsa-sha2-512`) or security-key (`sk-*`) signatures be accepted?
- Is rejecting SSHSIG versions other than 1 right, given OpenSSH accepts lower versions?
- Is `predicateType` version 0 under the repository URL the right identifier until review?
