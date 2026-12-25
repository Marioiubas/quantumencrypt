# U6: the probe

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2`, compared with `98982a7`. Reports of the reviewers, with inputs, lines and fixes for every finding: [GX](reviewers/GX.md), [PB](reviewers/PB.md), [U68A](reviewers/U68A.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-probe/src/lib.rs` | `27d1351ab33c32487eb68095e7cc565a40eedfc2bd03379a6a1d66e23a7cc1de` | **changes requested** | U68A does not approve, PB does | U68A-1 medium; U68A-5 low |
| `crates/aegisq-probe/src/tls.rs` | `70bc7f966fe7e861ed00457028486e18d5e5e8a39f852eae3df26c37e6ac5a54` | **changes requested** | none | U68A-1 medium; U68A-3 low, new |

## Read and checked

`tls.rs` in full and all code of `lib.rs`, by two reviewers who did not see each other's work. The bytes that the probe sends are unchanged. The other gated files of the probe are unchanged and carried over.

## Findings

### U68A-1 = PB-3, medium, older: the certificate for TLS 1.2 clients is not seen, and the probe says "complete"
`crates/aegisq-probe/src/tls.rs:387`, `lib.rs:1043-1067`; the text of the scope in `cmd/probe.rs:104-118` is false. The rest of V10-1. Run by the lead.

- **Input:** `openssl s_server` with an RSA-1024 and an ECDSA P-256 certificate. A TLS 1.2 client gets RSA-1024.
- **Observed:** `--fail-on critical --fail-on-incomplete` exits 0, complete. Only ECDSA-P256 is reported, beside the finding that TLS 1.2 chose `TLS_ECDHE_RSA_…`.
- **Fix:** read the certificate in the TLS 1.2 handshake. At least count a gap when the suite needs a kind of key that no reported certificate has, and correct the text.

### Low
- **U68A-3**, NEW, `tls.rs:233`, `:331`: a Go server with TLS 1.2 that demands a client certificate is incomplete at random (27 of 60 runs). It came with the fix of V10-3.
- **U68A-5**, `lib.rs`: a certificate received before the handshake breaks off is dropped.
- **U1B-1** (unit U1, high) also ends the probe, by the subject of a certificate.

## Dissent

PB approves `lib.rs`, U68A does not. **Decision: changes requested**: part of the cause is there.

## Not checked

SSH and STARTTLS with the certificate of U1B-1. Servers other than OpenSSL and Go.
