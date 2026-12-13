# P0a remediation matrix

Status: **agent-written remediation proposals; nothing is approved.** Input:
[p0a-owner-design-review-2026-12-13.md](p0a-owner-design-review-2026-12-13.md)
(the owner's P0a design review input, disposition "changes requested"). Plan:
[PLAN_2.0.md](../PLAN_2.0.md), workstreams P0A-R-tls, P0A-R-pseudonymization,
P0A-R-ledger, P0A-R-vault and P0A-R-packet.

Each finding has five fields: **Evidence** (file and line or section, in the
current text, not only the review baseline), **Proposed correction**,
**Acceptance test**, **Remaining assumptions**, and **Status**. The status of
every entry is "proposed, awaiting human review" until the owner records a
named, independent human review in `docs/reviews/LEDGER.toml`. This document,
a passing test or an agent review never approves a finding.
`crates/aegisq-cli/tests/p0a_remediation.rs` checks that every entry has the
five fields and that a standards table states what was checked.

Sections: TLS (P0A-R-tls, this revision). The PS, LD and VK sections are added
by their workstreams; P0A-R-packet completes the matrix.

## TLS

Design changed: [privacy-architecture.md](../design/privacy-architecture.md)
section 11 (rewritten 2026-12-13), threat rows P57, P58, P93 (corrected) and
P101 to P105, gaps G51 to G55 in
[privacy-threat-model.md](../design/privacy-threat-model.md). Review baseline
of the input: commit `bb412bc`; the evidence below cites the text on
`dev/2.x` as of 2026-12-13.

### TLS standards and library versions

Checked on 2026-12-13 against the RFC Editor (rfc-editor.org) and against
docs.rs for the exact crate versions in this workspace's `Cargo.lock`.
"Verified" means the section number and title, and the statement the design
relies on, were read in the primary source on that date. Library statements
must be re-checked against the versions the gateway repository pins.

| Source | Version or date | Sections | What the design relies on | Verification |
|---|---|---|---|---|
| RFC 10024, Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3 (Standards Track) | August 2026 | 4.1 Client Share; 7.1 X25519MLKEM768; 7.2 SecP256r1MLKEM768 | The X25519MLKEM768 group, codepoint 4588 (0x11EC); the ML-KEM share comes first in its key_exchange value. The RFC says nothing on HelloRetryRequest, key-share reuse or fallback | verified 2026-12-13 (rfc-editor.org/rfc/rfc10024) |
| RFC 9954, Hybrid Key Exchange in TLS 1.3 (Informational) | July 2026 | 1.4 Goals; 3.2 Transmitting Public Keys and Ciphertexts; 6 Security Considerations | Fallback to a non-hybrid secret happens only if the client is willing to downgrade (1.4), which `strict-hybrid` never is; key shares for the same algorithm may be reused across entries (3.2). No downgrade discussion | verified 2026-12-13 (rfc-editor.org/rfc/rfc9954) |
| RFC 9846, The Transport Layer Security (TLS) Protocol Version 1.3 (Standards Track; obsoletes RFC 8446) | July 2026 | 2.2 Resumption and Pre-Shared Key (PSK); 2.3 0-RTT Data; 4.2.4 Hello Retry Request; 4.3.7 Supported Groups; 4.3.8 Key Share; 4.3.9 Pre-Shared Key Exchange Modes; 4.3.10 Early Data Indication; 4.5.2 Certificate Verify; 4.5.3 Finished; 4.7.1 New Session Ticket Message; 8 0-RTT and Anti-Replay | `psk_ke` has no key share and `psk_dhe_ke` runs a fresh key establishment (4.3.9); 0-RTT replay (2.3, 8); tickets used for at most 7 days (4.7.1) | verified 2026-12-13 (rfc-editor.org/rfc/rfc9846; table of contents and 4.3.9, 4.7.1 text read) |
| RFC 9846 section 4.2.3 Server Hello, downgrade sentinel | July 2026 | 4.2.3 | The ServerHello random sentinel that a TLS 1.3 client checks on a downgraded handshake. The heading was verified; the requirement text was not re-read in this pass | unverified (section heading only) |
| RFC 8446, TLS 1.3 | August 2018 | 2.2; 2.3; 4.1.3 Server Hello; 4.1.4 Hello Retry Request; 4.2.7 to 4.2.11; 4.6.1 New Session Ticket Message; 8; Appendix E.5 | Obsoleted by RFC 9846 (rfc-editor.org/info/rfc8446). Section numbers differ between the two; the design cites RFC 9846 | verified 2026-12-13 (status and table of contents) |
| RFC 5280, Internet X.509 PKI Certificate and CRL Profile | May 2008, updated by RFC 6818, 8398, 8399, 9549, 9598, 9608, 9618, 9925, 10007 | 6 Certification Path Validation | Path validation to configured roots | verified 2026-12-13 (rfc-editor.org/info/rfc5280; section title and status) |
| RFC 9525, Service Identity in TLS (obsoletes RFC 6125) | November 2023 | 6 Verifying Service Identity; 6.2; 6.3 Matching the DNS Domain Name Portion | DNS-ID matching of the destination's exact host | verified 2026-12-13 (rfc-editor.org/info/rfc9525) |
| rustls `ClientConfig` | 0.23.48 | fields `resumption`, `enable_early_data`, `send_ticket_request`; method `dangerous(&mut self)` | `enable_early_data` defaults to false; `dangerous()` exists on `ClientConfig` itself, not only on the builder; the default resumption store keeps up to 256 server names and 8 tickets each; a store shared between configs with different verifiers can let a weaker session resume under a stricter config | verified 2026-12-13 (docs.rs/rustls/0.23.48, struct ClientConfig) |
| rustls `Resumption` | 0.23.48 | `Resumption::disabled()` | "Disable all use of session resumption" | verified 2026-12-13 (docs.rs, struct Resumption) |
| rustls `CommonState` and `HandshakeKind` | 0.23.48 | `is_handshaking`, `negotiated_key_exchange_group`, `handshake_kind`; variants `Full`, `FullWithHelloRetryRequest`, `Resumed` | Plaintext written during the handshake is buffered and sent after it; the group is `None` while handshaking and for TLS 1.2 resumptions | verified 2026-12-13 (docs.rs, struct CommonState and enum HandshakeKind) |
| rustls `WebPkiServerVerifier` builder | 0.23.48 | `with_crls`, `allow_unknown_revocation_status`, `enforce_revocation_expiration`, `only_check_end_entity_revocation` | CRL checking with unknown status an error by default; expired CRLs are not errors unless enforced. The documentation does not mention OCSP | verified 2026-12-13 (docs.rs, struct ServerCertVerifierBuilder) |
| rustls aws-lc-rs provider groups | 0.23.48 | `crypto::aws_lc_rs::kx_group` (X25519MLKEM768, SECP256R1MLKEM768, MLKEM768, MLKEM1024, X25519, SECP256R1, SECP384R1); `DEFAULT_KX_GROUPS` | The hybrid groups exist as shipped statics; `DEFAULT_KX_GROUPS` lists X25519MLKEM768 first and excludes standalone MLKEM768. The design pins its own list and does not rely on the default order | unverified (statics verified on docs.rs; the default order was read from the 0.23.48 source through a summarising tool and must be re-read by the reviewer) |
| aws-lc-rs | 1.19.0 (aws-lc-sys 0.47.0) | none | The provider behind the rustls groups. No statement about its validation status is made or relied on | unverified (version from Cargo.lock only) |
| Whether rustls with a hybrid-only group list sends any classical key share; whether it enforces the RFC 9846 4.2.3 sentinel | 0.23.48 | none | TLS-03 assumptions; each has an acceptance test | unverified |

### TLS-01: Separate authenticated gateway TLS from record-only probe TLS

**Severity:** Critical (review input).

**Evidence:** `crates/aegisq-probe/src/tls.rs` lines 67 to 105: `RecordOnly`
implements `ServerCertVerifier` and `verify_server_cert` returns
`ServerCertVerified::assertion()` (line 81); lines 107 to 118 install it with
the builder's `.dangerous().with_custom_certificate_verifier(..)`;
`aegisq_probe::tls::handshake` (line 125) is public. Before this revision,
`docs/design/privacy-architecture.md` section 11 said the gateway uses rustls
"as `aegisq-probe` already does" and specified no certificate validation for
the gateway. rustls 0.23.48 also exposes `dangerous()` on `ClientConfig`
itself (standards table).

**Proposed correction:** privacy-architecture.md section 11.2: the gateway
repository does not depend on `aegisq-probe` (cargo-deny ban and a
`cargo tree -i` check); one module builds the gateway's rustls configuration
from trust roots and a profile only; `dangerous()` on the builder and on
`ClientConfig` is a disallowed method, with a source test for
`ServerCertVerified::assertion` and custom verifier impls; WebPKI path
validation (RFC 5280 section 6), DNS-ID of the exact host (RFC 9525 section
6.3), validity, configured CRLs; no accept-any option in any mode; no
application byte before `Verified` (11.8). The probe is not changed. Threat
row P101, gap G51.

**Acceptance test:** section 11.11 tests 1 and 2: wrong hostname, untrusted
root, expired certificate and a CRL-revoked certificate are rejected in every
mode, `observe` included, with zero application bytes at the test server; the
gateway's dependency and source checks fail on a planted `aegisq-probe`
dependency and on a planted `dangerous()` call (negative control).

**Remaining assumptions:** OCSP is not checked by rustls' WebPKI verifier (its
documentation does not mention OCSP), so revocation depends on customer CRLs
and short-lived certificates; this is a residual for the reviewer. A CA that
misissues a certificate for a destination is outside what path validation
detects; SPKI pins (G-SEC) reduce it per destination. The gateway repository
does not exist yet, so the CI checks are requirements on W1-10, not code.

**Status:** proposed, awaiting human review

### TLS-02: Formalize resumption and disable early data

**Severity:** High (review input).

**Evidence:** Before this revision, `docs/design/privacy-architecture.md`
section 11 stated that "a resumed session inherits the key-exchange strength
of the original full handshake" and judged a resumption by the original group;
threat row P93 in `docs/design/privacy-threat-model.md` said the same, and
neither said anything about 0-RTT, tickets or connection pools. RFC 9846
section 4.3.9 shows that `psk_ke` performs no key exchange and `psk_dhe_ke`
performs a fresh one, so strength is not simply inherited.

**Proposed correction:** privacy-architecture.md sections 11.3, 11.5 and 11.6:
resumption, ticket storage and 0-RTT disabled on every gateway leg in W1
(`Resumption::disabled()`, `enable_early_data = false` set explicitly); a
later resumption proposal needs its own lifecycle review and `psk_dhe_ke` only,
with the fresh group checked and the original group, fresh-agreement flag,
ticket age and current policy decision recorded; pools partitioned by
destination, host, SNI, trust roots, profile, policy bundle hash, credential
context and client identity; connections marked stale on policy change, kill
switch, credential rotation and pin change, with a per-request comparison of
the partition key. Threat rows P93 (corrected), P102, P104; gaps G52, G54.

**Acceptance test:** section 11.11 tests 5 and 6: with a server that issues
tickets, a second connection performs a full handshake and early data is never
sent; after a policy change that tightens a destination's profile, the next
request opens a new connection; a request under another tenant's credential
never reuses a pooled connection.

**Remaining assumptions:** disabling resumption costs a full handshake per new
connection; the latency budget of section 10 must absorb it (not measured). In
a distributed deployment, replicas learn of an invalidation at different
times; the per-request partition check bounds this to requests already being
written. What rustls reports from `negotiated_key_exchange_group()` for a
TLS 1.3 resumption is not stated in its documentation; it matters only if
resumption is enabled later.

**Status:** proposed, awaiting human review

### TLS-03: Enforce hybrid negotiation before application transmission

**Severity:** High (review input).

**Evidence:** Before this revision, `docs/design/privacy-architecture.md`
section 11 checked a `require` policy "on the group actually negotiated in the
completed handshake" but did not say when the gateway may write, and the group
list was "`X25519MLKEM768` first, then classical groups" for every leg. rustls
0.23.48 buffers plaintext written during the handshake and sends it when the
handshake completes (`CommonState::is_handshaking` documentation), so an
early write would leave before the check.

**Proposed correction:** privacy-architecture.md sections 11.3, 11.4, 11.7 and
11.8: a `strict-hybrid` profile offers only approved hybrid groups (proposal:
X25519MLKEM768, RFC 10024 section 7.1) over TLS 1.3 only and never falls back
to a classical group; the connection type exposes no writer before `Verified`,
which requires a validated chain, an allowed version, a full handshake and an
approved negotiated group; failures close without writing and deny, with no
retry under a weaker profile; a state machine with named failure classes.
Threat rows P57 (corrected), P103; gap G53.

**Acceptance test:** section 11.11 tests 3 and 4: a `strict-hybrid` leg
against a classical-only server is denied, and the server's capture holds zero
application-data bytes, no prompt canary and no credential canary; the same
with a hybrid-capable server presenting an invalid certificate; the captured
ClientHello lists only approved groups in `supported_groups` and `key_share`.

**Remaining assumptions:** that rustls sends no classical key share when the
configured group list has none (test 4 checks it); that rustls enforces the
RFC 9846 section 4.2.3 downgrade sentinel (to confirm in the G-CRYPTO item);
whether `observe` scopes deny a non-hybrid `strict-hybrid` result or only
record it is an owner decision (privacy-architecture.md section 15 decision
14; the proposed default is deny in every mode). Downgrade protection rests on
the classical transcript signature.

**Status:** proposed, awaiting human review

### TLS-04: Preserve per-leg plaintext and authentication limitations

**Severity:** Informational (review input).

**Evidence:** `docs/design/privacy-architecture.md` section 11 already listed
what hybrid TLS does not protect (authentication, plaintext at the gateway and
provider) before this revision, and threat row P58 in
`docs/design/privacy-threat-model.md` listed the gateway's own legs, but the
negotiated group was recorded only in the request's audit record (section 4.1
step 9), not per actual connection, and there was no wording rule against
presenting one hybrid leg as end-to-end protection.

**Proposed correction:** privacy-architecture.md sections 11.1, 11.9 and
11.10: one posture record per actual connection on every leg (client,
provider, KMS, secret manager, MCP servers, policy service, ledger storage,
taint store, kill-switch channel, SIEM export) with profile, outcome, version,
group, handshake kind, leaf SPKI digest, trust-root set and library versions,
and no content or credential; decision records reference it; user interfaces,
reports and audit reports state posture per leg and never call a request
end-to-end protected or post-quantum secure. Threat rows P58 (corrected),
P105; gap G55.

**Acceptance test:** section 11.11 test 7: every connection on every leg
produces exactly one posture record, and a canary run over every record shows
no credential, prompt or response marker; a wording review of the gateway's
reports finds no end-to-end claim.

**Remaining assumptions:** legs to cloud endpoints the customer cannot
configure may never offer hybrid groups; their records will say `classical`.
Hybrid key exchange terminates wherever TLS terminates (a load balancer in
front of the gateway, the provider's edge), which the gateway's record cannot
see beyond its own connection.

**Status:** proposed, awaiting human review
