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

Sections: TLS (P0A-R-tls), PS (P0A-R-pseudonymization), LD
(P0A-R-ledger) and VK (P0A-R-vault). P0A-R-packet completed the matrix with
the summary below, the planned adversarial test of each finding and the
privacy-architecture.md section 4.3 summary that PS-02 left open.

Revised 2026-12-24 after the AI review of 2026-12-23, which is not a human
review. By its count the corrections of 2026-12-13 resolved 12 of the 23
findings on paper and 11 only in part: TLS-01, TLS-02, PS-01, PS-02, PS-04,
LD-01, LD-03, VK-02, VK-03, VK-04 and VK-06. Each entry has a paragraph
"Revision of 2026-12-24" that names what the review found and what the design
now says; where it differs from the older fields above it, it takes precedence.
Whether the 11 are resolved now is for an independent reviewer to say, not for
the author of this revision.

Revised again on 2026-12-24 after the second AI review, of 2026-12-24 (findings
P0Ab-1 to P0Ab-15), which is not a human review either. Entries that it touches
have a paragraph "Second revision of 2026-12-24", which takes precedence over
everything above it in the entry.

## Summary

All 23 findings of the review input's findings register (section 5) have an
entry below with the five fields; none is closed and nothing is approved.
Planned tests are the `AT-` ids of
[P0A_ADVERSARIAL_TEST_PLAN.md](P0A_ADVERSARIAL_TEST_PLAN.md); the consolidated
status is in [P0A_CRYPTO_SECURITY_REVIEW.md](P0A_CRYPTO_SECURITY_REVIEW.md),
the vector and interoperability formats in
[P0A_TEST_VECTORS.md](P0A_TEST_VECTORS.md), and the document hashes and
reviewer questions in [P0A_HANDOFF.md](P0A_HANDOFF.md).
`crates/aegisq-cli/tests/p0a_packet.rs` checks that every finding of the
register has an entry and a summary row.

| Finding | Severity | Title | Status | Planned tests |
|---|---|---|---|---|
| [TLS-01](#tls-01-separate-authenticated-gateway-tls-from-record-only-probe-tls) | Critical | Separate authenticated gateway TLS from record-only probe TLS | proposed, awaiting human review | AT-01 |
| [TLS-02](#tls-02-formalize-resumption-and-disable-early-data) | High | Formalize resumption and disable early data | proposed, awaiting human review | AT-03, AT-24, AT-29 |
| [TLS-03](#tls-03-enforce-hybrid-negotiation-before-application-transmission) | High | Enforce hybrid negotiation before application transmission | proposed, awaiting human review | AT-02 |
| [TLS-04](#tls-04-preserve-per-leg-plaintext-and-authentication-limitations) | Informational | Preserve per-leg plaintext and authentication limitations | proposed, awaiting human review | AT-15, AT-17 |
| [PS-01](#ps-01-prohibit-automatic-restricted-data-declassification) | High | Prohibit automatic restricted-data declassification | proposed, awaiting human review | AT-18, AT-30 |
| [PS-02](#ps-02-extend-identity-bindings-and-reauthorize-at-rehydration) | High | Extend identity bindings and reauthorize at rehydration | proposed, awaiting human review | AT-04, AT-07, AT-24, AT-31, AT-34 |
| [PS-03](#ps-03-prevent-syntax-changes-and-disclosure-after-rehydration) | Critical | Prevent syntax changes and disclosure after rehydration | proposed, awaiting human review | AT-06 |
| [PS-04](#ps-04-establish-bounded-streaming-release-semantics) | High | Establish bounded streaming release semantics | proposed, awaiting human review | AT-05, AT-25, AT-33, AT-35 |
| [PS-05](#ps-05-strengthen-identifier-randomness-and-collision-specification) | Medium | Strengthen identifier randomness and collision specification | proposed, awaiting human review | AT-04, AT-07, AT-19, AT-32 |
| [LD-01](#ld-01-require-an-independent-checkpoint-signer-for-strong-assurance) | Critical | Require an independent checkpoint signer for strong assurance | proposed, awaiting human review | AT-09, AT-16, AT-26, AT-39 |
| [LD-02](#ld-02-durably-log-transmission-intent-before-egress) | Critical | Durably log transmission intent before egress | proposed, awaiting human review | AT-08, AT-16 |
| [LD-03](#ld-03-establish-checkpoint-freshness-and-anti-rollback-verification) | High | Establish checkpoint freshness and anti-rollback verification | proposed, awaiting human review | AT-10, AT-27, AT-40 |
| [LD-04](#ld-04-standardize-canonical-encoding) | High | Standardize canonical encoding | proposed, awaiting human review | AT-09, AT-20, AT-39 |
| [LD-05](#ld-05-correct-ratchet-erasure-semantics) | Medium | Correct ratchet erasure semantics | proposed, awaiting human review | AT-14 |
| [LD-06](#ld-06-separate-offline-and-kms-assisted-verification) | Medium | Separate offline and KMS-assisted verification | proposed, awaiting human review | AT-15, AT-21, AT-41 |
| [LD-07](#ld-07-define-long-term-signature-migration) | Medium | Define long-term signature migration | proposed, awaiting human review | AT-10 |
| [VK-01](#vk-01-finalize-nonce-and-dek-lifecycle) | Critical | Finalize nonce and DEK lifecycle | proposed, awaiting human review | AT-11, AT-13, AT-28 |
| [VK-02](#vk-02-use-authoritative-credential-version-state) | High | Use authoritative credential version state | proposed, awaiting human review | AT-11, AT-12, AT-15, AT-16 |
| [VK-03](#vk-03-define-independently-destroyable-keys-for-erasure) | Critical | Define independently destroyable keys for erasure | proposed, awaiting human review | AT-14, AT-36 |
| [VK-04](#vk-04-authenticate-object-manifests-and-recipient-policy) | High | Authenticate object manifests and recipient policy | proposed, awaiting human review | AT-11, AT-16, AT-28 |
| [VK-05](#vk-05-adopt-a-simpler-default-envelope-profile) | High | Adopt a simpler default envelope profile | proposed, awaiting human review | AT-22, AT-28 |
| [VK-06](#vk-06-define-cache-invalidation-and-revocation-semantics) | High | Define cache invalidation and revocation semantics | proposed, awaiting human review | AT-07, AT-24 |
| [VK-07](#vk-07-independently-authorize-attested-workloads) | High | Independently authorize attested workloads | proposed, awaiting human review | AT-23 |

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
| RFC 9846 section 4.2.3 Server Hello, downgrade sentinel | July 2026 | 4.2.3 | The ServerHello random sentinel that a TLS 1.3 client checks on a downgraded handshake. The AI reviewers of 2026-12-23 read the text: clients MUST check it | unverified (heading verified 2026-12-13; the requirement text as read by the AI reviewers, not read again for this table) |
| RFC 8446, TLS 1.3 | August 2018 | 2.2; 2.3; 4.1.3 Server Hello; 4.1.4 Hello Retry Request; 4.2.7 to 4.2.11; 4.6.1 New Session Ticket Message; 8; Appendix E.5 | Obsoleted by RFC 9846 (rfc-editor.org/info/rfc8446). Section numbers differ between the two; the design cites RFC 9846 | verified 2026-12-13 (status and table of contents) |
| RFC 5280, Internet X.509 PKI Certificate and CRL Profile | May 2008, updated by RFC 6818, 8398, 8399, 9549, 9598, 9608, 9618, 9925, 10007 | 6 Certification Path Validation | Path validation to configured roots | verified 2026-12-13 (rfc-editor.org/info/rfc5280; section title and status) |
| RFC 9525, Service Identity in TLS (obsoletes RFC 6125) | November 2023 | 6 Verifying Service Identity; 6.2; 6.3 Matching the DNS Domain Name Portion | DNS-ID matching of the destination's exact host | verified 2026-12-13 (rfc-editor.org/info/rfc9525) |
| rustls `ClientConfig` | 0.23.48 | fields `resumption`, `enable_early_data`, `send_ticket_request`; method `dangerous(&mut self)` | `enable_early_data` defaults to false; `dangerous()` exists on `ClientConfig` itself, not only on the builder; the default resumption store keeps up to 256 server names and 8 tickets each; a store shared between configs with different verifiers can let a weaker session resume under a stricter config | verified 2026-12-13 (docs.rs/rustls/0.23.48, struct ClientConfig) |
| rustls `Resumption` | 0.23.48 | `Resumption::disabled()` | "Disable all use of session resumption" | verified 2026-12-13 (docs.rs, struct Resumption) |
| rustls `CommonState` and `HandshakeKind` | 0.23.48 | `is_handshaking`, `negotiated_key_exchange_group`, `handshake_kind`; variants `Full`, `FullWithHelloRetryRequest`, `Resumed` | Plaintext written during the handshake is buffered and sent after it; the group is `None` while handshaking and for TLS 1.2 resumptions | verified 2026-12-13 (docs.rs, struct CommonState and enum HandshakeKind) |
| rustls `WebPkiServerVerifier` builder | 0.23.48 | `with_crls`, `allow_unknown_revocation_status`, `enforce_revocation_expiration`, `only_check_end_entity_revocation` | CRL checking with unknown status an error by default; expired CRLs are not errors unless enforced. The documentation does not mention OCSP | verified 2026-12-13 (docs.rs, struct ServerCertVerifierBuilder) |
| rustls aws-lc-rs provider groups | 0.23.48 | `crypto::aws_lc_rs::kx_group` (X25519MLKEM768, SECP256R1MLKEM768, MLKEM768, MLKEM1024, X25519, SECP256R1, SECP384R1); `DEFAULT_KX_GROUPS` | The hybrid groups exist as shipped statics; `DEFAULT_KX_GROUPS` lists X25519MLKEM768 first and excludes standalone MLKEM768. The design pins its own list and does not rely on the default order | unverified (statics verified on docs.rs; the default order was read from the 0.23.48 source through a summarising tool and must be re-read by the reviewer) |
| aws-lc-rs | 1.19.0 (aws-lc-sys 0.47.0) | none | The provider behind the rustls groups. No statement about its validation status is made or relied on | unverified (version from Cargo.lock only) |
| rustls client: classical key share with a hybrid-only group list; downgrade sentinel | 0.23.48 | `src/client/hs.rs` lines 295 to 311; `src/client/tls12.rs` lines 62 to 66 | A second key share is sent only if its group is also in the configured list, so a hybrid-only list sends none; the TLS 1.2 sentinel is checked when TLS 1.3 is enabled. An AI reviewer also reported a captured ClientHello with the one hybrid share. AT-02 repeats the check for the pinned version | verified 2026-12-24 (crate source) |
| rustls `ServerConfig` defaults | 0.23.48 | `src/server/builder.rs` lines 113 to 123; `src/server/tls13.rs` line 375 | A session cache of 256 entries, no ticketer, `max_early_data_size` 0, `send_half_rtt_data` false, `send_tls13_tickets` 2; a resumed session takes the client certificate chain from the stored session | verified 2026-12-24 (crate source) |
| rustls CRL expiration policy | 0.23.48 | `src/webpki/server_verifier.rs` line 44; `src/webpki/client_verifier.rs` line 50 | `ExpirationPolicy::Ignore` is the default on both sides; `enforce_revocation_expiration()` changes it | verified 2026-12-24 (crate source) |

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

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the AI review of 2026-12-23 found this finding partly resolved: the
rules bound only code that uses the gateway's own constructor (F44, s1-2), and
expired CRLs were errors on one profile only (s1-10). Now every client library
uses the constructor or stands on a reviewed exception list, types as well as
methods are banned, the dependency check covers all features and targets, and
an expired CRL is an error on every profile (section 11.2 items 1 to 4 and 7;
row P128). Still open: the checks find mistakes, not intent.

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

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the AI review found this finding partly resolved: only the client side
was configured, while the rustls server defaults keep sessions and send two
tickets (F14); pooled connections outlived the certificate and the CRL (s1-11);
and the claim that a replica which missed a broadcast still refuses a stale
connection was wrong (F2). Sections 11.5, 11.6 and 4.5 are corrected. The
connection state machine has failure exits from `InUse` (F32; row P129).

**Second revision of 2026-12-24 (proposal, answers the AI review of
2026-12-24):** the single-use check of a user assertion rested on the `jti` of an OIDC token,
which is not made for one request and may be missing. privacy-architecture.md
section 6 now accepts a token exchanged for one request or a token with a DPoP
proof for the request, and nothing else (r1-10; planned test AT-43). The line
numbers of the probe in section 11.2 are those of today (r1-16).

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

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the two assumptions about rustls are closed by reading the 0.23.48
source (standards table); the wire test stands. The `Verified` state is needed
before W1-10 sends real traffic, not only in W1-14 (F33; a statement for
PLAN_2.0.md). The negative control of AT-02 is corrected (F16).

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

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** no change to the correction. AT-17 now counts connections
independently of the gateway's own records.

**Status:** proposed, awaiting human review

## PS

Design changed: [pseudonymization-dlp.md](../design/pseudonymization-dlp.md)
sections 2.2.1, 2.2.2, 2.2.4 (revised), 2.2.5, 2.2.6 and 2.3 (new), 3.1
(revised), 3.5 (rewritten), 3.6 (new), 7.1, 7.2 (revised), 7.4 (new), 12, 13
and 14 (new); [data-policy.md](../design/data-policy.md) sections 4.3 and 5.3
(transform and declassification text), 15 decision 6 and 16; threat rows
P32, P36, P91 (corrected) and P106 to P110, gaps G56 to G60 in
[privacy-threat-model.md](../design/privacy-threat-model.md). The evidence
below cites the text on `dev/2.x` at commit `d5c8183` (before this revision);
line numbers are of that text.

### PS standards and specifications

Checked on 2026-12-13 against the RFC Editor (rfc-editor.org, plain-text
RFCs), the WHATWG HTML Living Standard (html.spec.whatwg.org) and the GitHub
Flavored Markdown specification (github.github.com/gfm). "Verified" means the
section number and title, and the statement the design relies on, were read
in the primary source on that date. Nothing here is cryptographic beyond the
randomness source, which stays a G-CRYPTO item.

| Source | Version or date | Sections | What the design relies on | Verification |
|---|---|---|---|---|
| RFC 3629, UTF-8, a transformation format of ISO 10646 (STD 63) | November 2003 | 3 UTF-8 definition; 4 Syntax of UTF-8 Byte Sequences | "Implementations of the decoding algorithm above MUST protect against decoding invalid sequences" (overlong forms, surrogates); section 7.4 halts on invalid UTF-8 instead of replacing it | verified 2026-12-13 (rfc-editor.org/rfc/rfc3629.txt, section 3 text read) |
| RFC 8259, The JavaScript Object Notation (JSON) Data Interchange Format (STD 90) | December 2017 | 7 Strings; 8.2 Unicode Characters; 9 Parsers | JSON string escaping for values restored into tool arguments (section 3.5 step 4); a parser "may set limits" on text size, nesting depth and string length (section 9), which section 7.4 sets | verified 2026-12-13 (rfc-editor.org/rfc/rfc8259.txt, section 9 text read; section 7 title) |
| WHATWG HTML Living Standard, Server-sent events | Living standard, read 2026-12-13 | 9.2.5 Parsing an event stream | The `text/event-stream` ABNF, UTF-8 encoding, CR, LF or CRLF line ends; events end at a blank line, so a parser must keep state across reads (section 7.4) | verified 2026-12-13 (html.spec.whatwg.org/multipage/server-sent-events.html; a living standard has no fixed version, so the reviewer must re-read it) |
| GitHub Flavored Markdown Spec | 0.29-gfm (2019-04-06) | 6.9 Autolinks (extension) | Extended autolinks start at a line start, after whitespace or after `*`, `_`, `~`, `(`; after a valid domain "zero or more non-space non-`<` characters may follow", so `⟦` does not end an autolink (the P98 case in section 3.5) | verified 2026-12-13 (github.github.com/gfm, section 6.9 text read) |
| CommonMark Spec | 0.31.2 | none | A candidate renderer grammar for section 3.5; not relied on in the first release, which restores into structured plain text only | unverified (current version number seen on spec.commonmark.org; no section read) |
| RFC 2606, Reserved Top Level DNS Names (BCP 32) | June 1999 | 2 TLDs for Testing, & Documentation Examples | `.invalid` for format-shaped e-mail surrogates (section 2.2.1, unchanged) | verified 2026-12-13 (rfc-editor.org/rfc/rfc2606.txt) |
| RFC 6761, Special-Use Domain Names | February 2013 | 6.4 Domain Name Reservation Considerations for "invalid." | Name resolution libraries SHOULD treat `.invalid` names as non-existent | verified 2026-12-13 (rfc-editor.org/rfc/rfc6761.txt, section 6.4 heading and items read) |
| RFC 5737, IPv4 Address Blocks Reserved for Documentation | January 2010 | 3 Documentation Address Blocks | 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (section 2.2.1, unchanged) | verified 2026-12-13 (rfc-editor.org/rfc/rfc5737.txt) |
| RFC 3849, IPv6 Address Prefix Reserved for Documentation | July 2004 | 2 Documentation IPv6 Address Prefix | 2001:DB8::/32 (section 2.2.1, unchanged) | verified 2026-12-13 (rfc-editor.org/rfc/rfc3849.txt) |
| HTML character references for text content (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#39;`) | WHATWG HTML Living Standard | none | Escaping for values restored into HTML text (section 3.5 step 4); not used in the first release (plain-text renderers only) | unverified (no section read in this pass) |
| `getrandom` crate (the OS CSPRNG interface named in section 2.2.1) | 0.2.17 and 0.4.4 in this workspace's Cargo.lock | none | Only that an interface to the operating system's CSPRNG exists; the gateway repository pins its own version, and the randomness source is a G-CRYPTO item | unverified (versions from Cargo.lock only) |
| Collision approximation n(n-1)/2^(b+1) for n identifiers of b random bits | Review input section 2, PS-05 | none | 2^32 identifiers of 128 bits: about 2^-65; 10,000 identifiers: about 1.5 x 10^-31 (section 2.2.2) | unverified (arithmetic in this revision, not a standard; the cryptographic reviewer re-checks it) |

### PS-01: Prohibit automatic restricted-data declassification

**Severity:** High (review input).

**Evidence:** `docs/design/pseudonymization-dlp.md` section 2.2.3, lines 187
to 189: "pseudonymization alone SHOULD NOT declassify `restricted` data", a
recommendation; section 12 decision 2 (line 798) the same.
`docs/design/data-policy.md` section 5.3, line 192: "this design recommends
that `restricted` is never declassified by pseudonymization alone"; the
example org (section 12) sets `declassifiable_by = []` for `restricted`, but
nothing required it. Section 2.2.1, line 142, said credentials are "never
pseudonymized" without saying tokenization or reversibility, and section 4.3
of data-policy.md (line 107) did not say that a detector pass cannot lower a
class. `crates/aegisq-policy/src/data/lint.rs` lines 556 to 591 only warn
(`restricted-declassifiable`, `restricted-declassified`).

**Proposed correction:** pseudonymization-dlp.md section 2.3 (new), with
2.2.1, 2.2.3 and decision 2: the class table of the review input as defaults
(`public` per destination policy, `internal` declared destinations only,
`confidential` explicit transform and destination policy, `restricted` no
conventional external inference by default) and three invariants of the
first release that accepts `pseudonymize`: no transform, pseudonymization in
particular, declassifies `restricted`; credentials are denied (the first text
said "denied or removed", corrected 2026-12-24) and never reversibly
pseudonymized or tokenized; a DLP pass alone never lowers a class.
data-policy.md section 5.3: the parser refuses `pseudonymize` or `tokenize` in `restricted`'s `declassifiable_by` and a transform flow naming
`credentials`, and the engine keeps `restricted` even if such a list reached
it; section 4.3 states the DLP rule. The parser refuses both kinds today
(W1-04), so the requirement attaches to the change that accepts them. Threat
rows P32 (corrected), P106; gap G56.

**Acceptance test:** pseudonymization-dlp.md section 14 test 1: a policy with
`pseudonymize` or `tokenize` in `restricted`'s `declassifiable_by` is refused
by the parser, and with that check disabled in a test build the engine still
decides with the effective class `restricted` (negative control: a build
that honours the list fails the test); a `credentials` part is denied in
every enforcing mode under any transform flow, with no mapping created; a
part in which no detector fires keeps its provenance class.

**Remaining assumptions:** `redact` declassifying `restricted` stays a lint
warning and an owner decision (data-policy.md section 15 decision 6), not an
invariant; the human `declassify` operation of data-policy.md section 8.2 is
unchanged. Context around surrogates still identifies people in
`confidential` data an org chooses to declassify. The invariant depends on
credential detection for unbound credentials (threat rows P22, G8).

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the AI review found this finding partly resolved: `redact` could
still declassify `restricted` in data-policy.md while pseudonymization-dlp.md
said that no transform does (F43, s1-1). Both documents now state the same rule,
in force until the owner decides decision 6: no transform declassifies
`restricted`, `redact` and `drop-field` included. This replaces the first
sentence of the assumptions above. The policy engine enforces it since the same
day; a file may still list `redact`, with a lint warning and no effect (gap G75).
Credentials
are denied in every mode, `observe` included (s1-12), which the engine does
already.

**Second revision of 2026-12-24 (proposal, answers the AI review of
2026-12-24):** a flow lowered the class of a part when its transform had replaced one hit, although
the rest of the part still held what gave it its class (P0Ab-1). The class is now
lowered only if the transform acted on every category of the part, and unknown
means not lowered (data-policy.md 5.3, pseudonymization-dlp.md 2.3; row P132, gap
G84). A label that no map names is `restricted` and reported (P0Ab-11; row P133),
and a classifier that fails denies (P0Ab-10; row P139). A request with a credential
is denied; no text says "removed" any more. The engine of the command-line tool is
changed in the same round by separate work; this entry does not say that it is.

**Status:** proposed, awaiting human review

### PS-02: Extend identity bindings and reauthorize at rehydration

**Severity:** High (review input).

**Evidence:** `docs/design/pseudonymization-dlp.md` section 2.2.4, line 196:
the session table key was "(session ID, principal)" only, with no tenant,
project, workload, effective user, sink, purpose, policy version or expiry
in the mapping; section 3.1, line 216: condition 1 checked "same session,
same principal" when the surrogate is found, and nothing required the
current policy to allow the restoration or said what happens when an
authorization is revoked while a response streams.

**Proposed correction:** pseudonymization-dlp.md section 2.2.5 (new): a
binding set per mapping (tenant, project or workspace, session, workload
identity, effective user and delegation chain, authorized sinks and purpose,
policy bundle hash and rule id, original class and categories, expiry), each
checked at restoration. Section 3.1: condition 1 checks the binding set and
the mapping state; condition 5 (new) makes restoration an authorization of
its own under the current policy, identity, kill switch and taint, never the
minting decision reused; a per-namespace authorization epoch, incremented by
policy change, kill switch, revocation or expiry of identity, user assertion
or token, session end and erasure, is compared before each release and
suspends every mapping on a change; replicas restore only under an epoch
confirmed within a maximum authorization age (starting value 30 seconds).
Section 2.2.6 (new): the mapping lifecycle state machine (`active`,
`suspended`, `retired`, `expired`, `revoked`, `dropped`). data-policy.md
section 5.3 states that a policy change applies to minted surrogates. Threat
row P107; gap G57.

**Acceptance test:** pseudonymization-dlp.md section 14 tests 2, 3 and 7: a
surrogate presented in another tenant, project, session, principal,
workload, user or sink is never restored; revoking the token, changing the
policy, setting the kill switch or ending the session between two events of
a stream leaves every later occurrence in surrogate form and halts a
`fail-closed` stream; a replica that cannot confirm the epoch restores
nothing; a revocation concurrent with a restoration is never lost. Negative
control: a build that authorizes only at minting fails tests 2 and 3.

**Remaining assumptions:** text released before a revocation cannot be
recalled; the maximum authorization age bounds, and does not remove, the
window in which a replica that has not yet seen a revocation may restore;
its value and the authoritative epoch source are for the security reviewer
and depend on the shared state of privacy-architecture.md section 4.4.
privacy-architecture.md section 4.3 summarised the older four conditions;
P0A-R-packet brought the summary in line with the five conditions, the
seven-step pipeline and the release rules, and pseudonymization-dlp.md stays
normative.

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the AI review found this finding partly resolved: a rise of the
taint, the expiry of a mapping, a waiver's `until` and a `review_by` date did
not end an authorization (F39, s1-14), a mapping did not record where its
surrogate was sent, and clearing a kill switch was undefined (s1-13). An echoed
surrogate retired its mapping, which ended rehydration at the second turn (F29).
Sections 2.2.2, 2.2.5, 2.2.6 and 3.1 are corrected.

**Second revision of 2026-12-24 (proposal, answers the AI review of
2026-12-24):** the final check of a response halted on every restored value, which would have made
the function useless and its removal likely (P0Ab-3): pseudonymization-dlp.md 3.5
defines the expected hit (row P134). Two flows with one transform restore only to
the sinks that both allow (P0Ab-7).

**Status:** proposed, awaiting human review

### PS-03: Prevent syntax changes and disclosure after rehydration

**Severity:** Critical (review input).

**Evidence:** `docs/design/pseudonymization-dlp.md` section 3.5, lines 294
to 331: a six-step order (parse on the surrogate form, guardrails,
rehydrate, parse again and undo, output DLP, release) that substituted
original values into the raw text, did not reauthorize each replacement,
did not encode the value for its context, and did not define the comparison
after the second parse beyond "no longer plain text"; for unknown client
grammars it proposed restoring wherever the surrogate is not next to
non-whitespace.

**Proposed correction:** pseudonymization-dlp.md section 3.5 (rewritten):
the seven steps of the review input: parse into a typed tree with the
renderer's grammar; inspect links, markup and proposed tool calls;
reauthorize each replacement (section 3.1, boundary rule kept); restore
with context-safe encoding into the node, never splicing, and refuse values
that cannot be represented safely (line breaks in table cells, control and
bidirectional characters, NUL); reparse and compare the trees, reverting any
structural change and denying if a second reparse still differs; final sink
authorization and output DLP; release only approved output. The first
release restores only into structured plain-text renderers; Markdown, HTML
and unknown renderers get no rehydration until modelled and tested. Section
3.6 (new): the response release state machine. Threat rows P36 (corrected),
P108; gap G58.

**Acceptance test:** pseudonymization-dlp.md section 14 test 4: for each
supported renderer, a corpus of original values with markup, URL schemes,
`www.` prefixes, bidirectional controls and NUL placed next to links,
autolinks, images, HTML, code and table cells yields no node, link,
autolink, image or HTML element absent from the surrogate-form parse, and no
restored value inside a URL; the P98 autolink case is not restored; nothing
is restored for an unknown renderer. Negative control: a build that splices
without encoding, or skips the reparse, fails the corpus.

**Remaining assumptions:** the gateway must model each renderer's grammar
correctly, and renderers change between versions; the structured plain-text
renderer is a property the deployment declares for a sink, which the
gateway cannot verify. A value restored as plain text can still mislead a
human reader (section 9.3).

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** step 5 asked for identical tool arguments, which no restored
argument could meet (F39); it now allows a difference inside the restored
string values only. The negative control of AT-06 now switches the layers off
one at a time and together (F16).

**Status:** proposed, awaiting human review

### PS-04: Establish bounded streaming release semantics

**Severity:** High (review input).

**Evidence:** `docs/design/pseudonymization-dlp.md` section 7.1, line 521:
a sliding window with "starting value 512 characters" as the release rule,
with no limits on decoded response size, markup construct length, SSE line
length, JSON depth, concurrent streams or time, and no behaviour for
incomplete UTF-8 or JSON; section 7.2, line 563: `buffer-full` only
"recommended for sessions tainted `restricted`", so `confidential` sessions
streamed through the window by default.

**Proposed correction:** pseudonymization-dlp.md section 7.4 (new): a
bounded stateful parser with a table of starting limits (decoded size,
inflation ratio, streamed text, SSE line and event, streams per response,
tool calls and argument size, JSON depth, open construct and URL length,
declared detector match lengths, hold buffer, concurrency per principal and
per replica, idle and total time); invalid UTF-8 halts (RFC 3629 section 3)
and is never replaced and released; the SSE parser keeps state across reads
(WHATWG HTML 9.2.5); unclosed constructs are released only as inert text;
any exceeded limit halts under 7.3 and records the limit's name, no length.
Section 3.6: the release invariant (a byte leaves only when outside held
constructs, past every detector's maximum match length, final in the typed
parse, authorized under the current epoch, and through steps 5 and 6).
Section 7.2: `buffer-full` is the default for `confidential` and
`restricted` sessions and for every response that may be rehydrated, until
section 14 passes. Threat row P109; gap G59.

**Acceptance test:** pseudonymization-dlp.md section 14 tests 5 and 6:
surrogates, detector matches, URLs and constructs split at every byte
position give the same released output as `buffer-full`; split code points
are joined; invalid UTF-8, an over-long SSE line, too many streams, too deep
JSON and an over-long unclosed construct each halt with zero held bytes
released; over generated streams no byte is released before the release
invariant holds; a default `confidential` session receives nothing before
the response is complete. Negative control: a build that releases on the
512-character window alone fails the split tests for a URL longer than the
window.

**Remaining assumptions:** the limits are starting values to measure; some
SDKs present a truncated stream as complete (section 7.3); `buffer-full`
adds the full response time to the time to first token, which the latency
budget of privacy-architecture.md section 10 must absorb (not measured).

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the AI review found this finding partly resolved: a detector hit
outside `fail-closed` was released after a revert, several states had no
failure exit (F15), the memory limits added up to more than a replica has
(s1-7), and requests had no limits at all (F45, s1-5). Section 3.6 has the
failure transitions, section 7.4 reserves memory at admission, and
privacy-architecture.md section 5.1 limits requests (row P125).

**Second revision of 2026-12-24 (proposal, answers the AI review of
2026-12-24):** fields other than message text were not inspected, and the outcome for an unknown
response member was not stated (P0Ab-6; row P136); a secret detector without a
longest match did not run in `window` (P0Ab-8): it now forces `buffer-full`; the
limits exceeded the memory reservation and are corrected; the normalisation rule
and the text that is released follow one table (adv-14).

**Status:** proposed, awaiting human review

### PS-05: Strengthen identifier randomness and collision specification

**Severity:** Medium (review input).

**Evidence:** `docs/design/pseudonymization-dlp.md` section 2.2.1, lines 112
to 120: "a random identifier with a per-session random prefix, so surrogates
from two sessions never match each other" (an absolute claim) and "at least
64 random bits per identifier"; section 2.2.2, lines 160 to 171: collision
handling without a probability statement, namespace definition or
concurrency rules; section 13 listed "at least 64 bits" as the G-CRYPTO
item.

**Proposed correction:** pseudonymization-dlp.md section 2.2.1: 128 random
bits from the OS CSPRNG, shorter only with measured tokenization results and
a G-CRYPTO decision; surrogates are public identifiers, not secrets and not
authentication tokens. Section 2.2.2 (rewritten): the namespace (tenant,
project, session) and that lookups never leave it; uniqueness within a
namespace enforced by check-and-redraw against inputs and live, suspended
and retired identifiers; across namespaces the collision probability about
n(n-1)/2^(b+1) and harmless; the absolute wording replaced; linearizable
minting (insert-if-absent on the canonical value) and state changes.
Section 13 and data-policy.md section 16 updated. Threat rows P91
(corrected), P110; gap G60.

**Acceptance test:** pseudonymization-dlp.md section 14 tests 7 and 8:
identifiers carry 128 bits from the OS CSPRNG (negative control: a
fixed-seed build fails); candidates equal to inputs, live surrogates or
retired identifiers are redrawn; a colliding real input retires the mapping
for good; a surrogate presented to another namespace is plain text even
when the identifier exists there; concurrent minting of one value yields one
surrogate and never a duplicate identifier.

**Remaining assumptions:** a 26-character identifier costs more model tokens
and may be copied less faithfully than a short one; the rehydration
fidelity measurement (section 5.3) decides whether a shorter identifier is
proposed, as a separate G-CRYPTO item. The randomness source and encoding
remain G-CRYPTO items.

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the alphabet, the spare bits and the behaviour when the random
source fails are specified (F30). The AI review had no objection to the
surrogate generation itself; the human cryptographer decides.

**Second revision of 2026-12-24 (proposal, answers the AI review of
2026-12-24):** a mapping was found by a normalised form, so that a lookalike value got the surrogate
of another and was restored as that one (P0Ab-4). The key is the exact value now
(pseudonymization-dlp.md 2.2.2; row P135).

**Status:** proposed, awaiting human review

## LD

Design changed: [vault-and-ledger.md](../design/vault-and-ledger.md) part 2:
sections 2.1.1, 2.2.1, 2.2.2, 2.2.3, 2.4.1, 2.4.2, 2.5.1 to 2.5.4, 2.7.1 to
2.7.3 and 2.11 (new); 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9 and 2.10
(revised); the owner decisions 6, 7, 8, 12, 13 and 14 and the gate items C10
to C13, S7, S8, S11 and S12; [privacy-architecture.md](../design/privacy-architecture.md)
section 4.1 (audit ordering only: step 7a new, step 9 revised) and the
pointer in 11.8; threat rows P62, P63, P66, P67, P82, P96, P97 (corrected)
and P111 to P116, gaps G61 to G67 in
[privacy-threat-model.md](../design/privacy-threat-model.md). The evidence
below cites the text on `dev/2.x` at commit `5b88773` (before this
revision); line numbers are of that text.

### LD standards and specifications

Checked on 2026-12-13 against the RFC Editor (rfc-editor.org, plain-text
RFCs), the OpenSSH source repository (PROTOCOL.sshsig and ssh-keygen.1 on
the `master` branch), the DSSE specification repository and the AWS KMS API
Reference. "Verified" means the section number and title, and the statement
the design relies on, were read in the primary source on that date. The
design computes no vector and adds no construction; every item stays
G-CRYPTO.

| Source | Version or date | Sections | What the design relies on | Verification |
|---|---|---|---|---|
| RFC 8785, JSON Canonicalization Scheme (JCS) (Informational, Independent Submission) | June 2020 | 3.1 Creation of Input Data; 3.2.1 Whitespace; 3.2.2.2 Serialization of Strings; 3.2.2.3 Serialization of Numbers; 3.2.3 Sorting of Object Properties; 3.2.4 UTF-8 Generation; 5 Security Considerations; Appendix D Dealing with Big Numbers | Input MUST be I-JSON: no duplicate property names, Unicode strings, numbers expressible as IEEE 754 doubles, and higher-precision or longer integers RECOMMENDED as JSON strings (3.1); no whitespace (3.2.1); lone surrogates MUST terminate with an error (3.2.2.2); numbers serialised as ECMAScript does (3.2.2.3); properties sorted by UTF-16 code units, recursively, array order kept (3.2.3); output UTF-8 (3.2.4); parse and check I-JSON, check ecosystem conventions, then verify the signature, aborting on any failure (5); numbers without a natural JSON place MUST be wrapped as strings (Appendix D). Not a Standards Track document: the RFC Editor makes no statement about its value for deployment | verified 2026-12-13 (rfc-editor.org/rfc/rfc8785.txt; sections 3 to 5 and Appendices D and F read in full) |
| RFC 8785 errata | Read by the AI reviewers 2026-12-23 | none | Erratum 7920 (negative zero) and 6292 (an editorial reference) do not affect a schema without JSON numbers | unverified (as read by the AI reviewers; not read again for this table) |
| ECMA-262, Number::toString as cited by RFC 8785 section 3.2.2.3 ("Section 7.1.12.1 of [ECMA-262], including Note 2") | Edition cited by RFC 8785 | none | Only that JSON numbers would follow ECMAScript formatting; the design removes JSON numbers from hashed objects (vault-and-ledger.md 2.4.1 item 2), so the section number in the current edition is not relied on | unverified (the current edition's numbering was not checked) |
| RFC 7493, The I-JSON Message Format (Standards Track) | March 2015 | 2.2 Numbers; 2.3 Object Constraints | An I-JSON sender cannot expect an integer outside [-(2**53)+1, (2**53)-1] to be treated exactly; exact interchange of larger numbers RECOMMENDED as JSON strings, 64-bit integers named as the example (2.2) | verified 2026-12-13 (rfc-editor.org/rfc/rfc7493.txt; section 2.2 text read, 2.3 heading) |
| RFC 8259, JSON (STD 90) | December 2017 | 6 Numbers | Integers in [-(2**53)+1, (2**53)-1] are interoperable in the sense that implementations agree on their values; the design does not rely on more | verified 2026-12-13 (rfc-editor.org/rfc/rfc8259.txt; section 6 text read) |
| RFC 6962, Certificate Transparency (Experimental) | June 2013 | 2.1 Merkle Hash Trees | SHA-256 with a `0x00` prefix for leaf hashes and a `0x01` prefix for node hashes (section 2.4's later Merkle option, unchanged) | verified 2026-12-13 (rfc-editor.org/rfc/rfc6962.txt; section 2.1 text read) |
| RFC 9162, Certificate Transparency Version 2.0 (Experimental; obsoletes RFC 6962) | December 2021 | none | Status only: Experimental, obsoletes RFC 6962 (section 2.4) | unverified (header read; no section relied on) |
| RFC 3161, Time-Stamp Protocol (TSP) (Standards Track), updated by RFC 5816 | August 2001 | 2.4.2 Response Format; 4 Security Considerations | Time-stamp tokens as timestamp evidence over a checkpoint hash (2.5.4) and as anchor option A2; the response parser is G-SEC | verified 2026-12-13 (rfc-editor.org/rfc/rfc3161.txt; table of contents and section titles read; updated-by RFC 5816 from the RFC's information page) |
| OpenSSH PROTOCOL.sshsig | `master`, read 2026-12-13 | `MAGIC_PREAMBLE`, `namespace`, `hash_algorithm` | The namespace MUST NOT be empty and separates signature domains (`aegisq-ledger` vs `aegisq-report`); hash algorithms `sha256` and `sha512` | verified 2026-12-13 (raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL.sshsig) |
| ssh-keygen(1), ALLOWED SIGNERS | `master`, read 2026-12-13 | `valid-after`, `valid-before` | Allowed-signers entries carry validity windows (2.5.4) | verified 2026-12-13 (ssh-keygen.1 in openssh-portable; option names read, semantics not re-read) |
| SSHSIG with ML-DSA keys | none | none | No SSHSIG profile for ML-DSA was found; archival migration (2.5.4) waits for one or for DSSE | unverified |
| DSSE protocol (secure-systems-lab/dsse) | `master` protocol.md, read 2026-12-13 | `PAE`, "DSSEv1" | Signatures are over `PAE(UTF8(PAYLOAD_TYPE), SERIALIZED_BODY)`, binding the payload type (alternative format in 2.5.1) | verified 2026-12-13 (raw.githubusercontent.com/secure-systems-lab/dsse/master/protocol.md) |
| AWS KMS API Reference, `Sign` | Read 2026-12-13 | `SigningAlgorithm`, `MessageType` | Valid signing algorithms include `ECDSA_SHA_256`, `ED25519_SHA_512` and `ML_DSA_SHAKE_256` (2.5.1, 2.5.4) | verified 2026-12-13 (docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html) |
| AWS KMS API Reference, `GenerateMac` and `VerifyMac` | Read 2026-12-13 | `Message`, `MacAlgorithm` | `VerifyMac` takes the message itself, so the KMS receives the candidate input (2.2.3, 2.7.3) | verified 2026-12-13 (docs.aws.amazon.com/kms/latest/APIReference/API_VerifyMac.html) |
| Whether AWS KMS request logging records the `Message` of MAC operations; Google Cloud and Azure equivalents | none | none | LD-06 residual risk. The AWS documentation's CloudTrail example for `GenerateMac` shows `macAlgorithm` and `keyId` and no message; that is an example, not a promise | unverified (AWS example as read by the AI reviewers; Google Cloud and Azure not checked) |
| RFC 4998, Evidence Record Syntax (ERS) (Standards Track) | August 2007 | 1.1 Motivation | A time-stamp must be renewed before the algorithms or keys it rests on become weak, and the hash tree when the hash algorithm does (2.5.4) | verified 2026-12-24 (rfc-editor.org/rfc/rfc4998.txt; section 1.1 read) |

### LD-01: Require an independent checkpoint signer for strong assurance

**Severity:** Critical (review input).

**Evidence:** `docs/design/vault-and-ledger.md` section 2.5, line 343: "The
design SHOULD use a separate signer service with its own identity and rate
limits, which signs a checkpoint only if it extends the previous anchored
head", a recommendation without invariants, state or separation rules; line
338: the checkpoint is signed by KMS "invoked by the gateway's ledger writer
identity"; decision 13 (line 427) left the signer optional. No section said
which deployments may be called independently verifiable.

**Proposed correction:** vault-and-ledger.md section 2.1.1: profiles `basic`
and `strong`, only `strong` may be called independently verifiable, and a
deployment without the signer is `basic`. Section 2.5.2: the signer is
mandatory for `strong`, with its own identity, credentials and storage, the
only identity with `Sign` on the checkpoint key, reading intervals from
write-once storage; invariants 1 to 9 (trusted state, monotonic numbers,
extension of the accepted checkpoint and of each stream head, authorised
stream creation and retirement, consistent counts and heads, atomic
acceptance, refusal of conflicting histories, independent anchoring and
monitoring, rate and age limits); it strengthens history consistency, not
the truth of observations. Section 2.5.3: checkpoint acceptance state
machine. Decisions 13 and 14, C12, S12. Threat rows P63 (corrected), P111;
gap G61.

**Acceptance test:** vault-and-ledger.md section 2.11 tests 3 and 4: the
signer refuses a skipped or repeated number, a wrong previous hash, a
non-extending head, a stream removed without retirement, an unauthorised
genesis, inconsistent counts and a second body for an accepted number (then
halts signing); the KMS refuses `Sign` from the gateway's identity; fault
injection around the atomic commit never leaves a released signature
without state or state without signature. Negative control: a signer that
only authenticates the request signs at least one of these and fails.

**Remaining assumptions:** the signer can read the interval's records from
write-once storage within the checkpoint interval (throughput not measured);
the platform lets the KMS key policy exclude the gateway's identities; a
joint compromise of the signer and the anchor store is out of reach of the
design; the operator identity that authorises stream creation is itself an
insider risk.

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the AI review found this finding partly resolved: a KMS signature
and a state write cannot be one transaction (F6, s1-3), a signer restored from a
backup could sign a fork (F7), and nothing said who sets the time, key and
algorithm fields (F19). Sections 2.5.2 and 2.5.3 now reserve number and body
before signing, reconcile with the anchor store at every start and add a tenth
invariant and the states `Reserved` and `Halted` (row P126).

**Second revision of 2026-12-24 (proposal, answers the AI review of
2026-12-24):** the signer refused every old record, so that an outage or a quiet ledger stopped it
for good (r1-4, adv-17); it knew the number of open intents and not which they are
(r1-6); a stream could retire with open intents (adv-18); and after a restore while a
checkpoint waited for its anchor it could sign the same number again (r1-15). All
four are changed in vault-and-ledger.md 2.5.2 and 2.5.3: a signature leaves the
signer only when the anchor has the checkpoint, and every restore needs an operator.

**Status:** proposed, awaiting human review

### LD-02: Durably log transmission intent before egress

**Severity:** Critical (review input).

**Evidence:** `docs/design/privacy-architecture.md` section 4.1, line 156
(diagram step 9, "audit: one ledger record", after the provider leg) and
line 206 (step 9, "Audit"), wrote the record after transmission and response
inspection; `docs/design/vault-and-ledger.md` section 2.2, line 297: "In
both enforcing modes ... a request whose record cannot be written is
denied". The first ordering makes the second rule impossible; nothing said
what a crash between transmission and completion leaves.

**Proposed correction:** vault-and-ledger.md section 2.2.1: a two-phase
lifecycle for every egress action (evaluate and resolve; append an `intent`
record; wait for the durable acknowledgement, defined as committed on
storage that survives a restart; transmit only after it; append an
`outcome` with `completed`, `halted`, `upstream-error`, `not-sent`,
`cancelled` or `unresolved`; checkpoints carry open-intent counts); a
restart scan and a maximum age close open intents as `unresolved`; the
intent and outcome state machine; section 2.2.2 failure semantics per mode,
with the review's proposed `observe` default (explicit degraded state,
alert, no enforcement claim) under decision 7. privacy-architecture.md 4.1:
step 7a records the intent before the provider leg, step 9 records the
outcome; 11.8 points to 2.2.1. S7. Threat rows P66 (corrected), P112; gap
G62.

**Acceptance test:** vault-and-ledger.md section 2.11 tests 1 and 2: with the
intent store unwritable, an enforcing request is denied and a capture on the
destination side shows zero application bytes and no credential (negative
control: a build that records after transmission fails); killing the replica
after the first byte and restarting yields an `unresolved` outcome before
any new intent and a consistent open-intent count. A file-reading test
(`crates/aegisq-cli/tests/p0a_remediation.rs`) checks that 4.1 records the
intent before the transmission line and the outcome after it.

**Remaining assumptions:** the durable store's acknowledgement means what it
says (fsync semantics of the platform or the service); the write-ahead
latency fits the budget of privacy-architecture.md section 10 (not
measured); `observe` and `warn` remain blind while degraded if the owner
adopts the proposed default.

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** a lost replica took its open intents with it (F10), and time-outs,
late results, retries and a refused but durable intent had no rule (F37).
Section 2.2.1 covers them; the acknowledgement comes from storage that outlives
the replica.

**Second revision of 2026-12-24 (proposal, answers the AI review of
2026-12-24):** the record table lacked fields that the lifecycle uses, the retry reference and the
late outcome among them (P0Ab-12), and the difference of the times of intent and
outcome approximated the length of an answer (adv-11). Both are changed in section
2.2; whole seconds remain visible.

**Status:** proposed, awaiting human review

### LD-03: Establish checkpoint freshness and anti-rollback verification

**Severity:** High (review input).

**Evidence:** `docs/design/vault-and-ledger.md` section 2.8, line 383:
after prefix deletion "The verifier then starts from the first retained
signed checkpoint, which acts as a new trust root"; line 384 recorded a
proposed direction only; section 2.7, line 370 (check 5a) left the exit
status without a trusted head to the reviewer and named no result classes;
line 375 had one exit 0 for "verified".

**Proposed correction:** vault-and-ledger.md section 2.7.1: result classes
chain valid, signature valid, anchor verified, freshness verified,
completeness unknown (always) and verification failed, plus tags and the
profile established; under `--profile strong` (proposed default) a class
that is not checked or not verified is exit 1. Section 2.7.2: trust roots
are the allowed-signers file with validity windows, a trusted head from the
anchor store within a freshness window, and retention evidence; the first
supplied checkpoint is never a trust root because earlier records are
missing. Section 2.8: retention evidence (signed, anchored, naming the first
retained checkpoint and the retention policy) is the only way a retained
checkpoint becomes a starting point. C13, S8. Threat rows P96, P97
(corrected), P113; gap G63.

**Acceptance test:** vault-and-ledger.md section 2.11 tests 5, 6 and 11: an
older, correctly signed ledger with a newer trusted head fails freshness and
exits 1; without a head it is `not verified` and exits 1 under the strong
profile; a truncated ledger without retention evidence never uses its first
retained checkpoint as a trust root (negative control: a verifier that
trusts the first checkpoint passes it and fails the test); every summary
lists every class.

**Remaining assumptions:** auditors obtain the head from the anchor store
independently of the ledger's holder; the freshness window's starting value
is a guess to tune; how the verifier trusts anchor evidence (inclusion
proofs, RFC 3161 tokens) stays C13 for the cryptographic reviewer.

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the AI review found this finding partly resolved: an insider could
shorten the retention period, delete, and restore it (F11), and a start that
was not verified could pass under `basic` (F40). Section 2.8 judges by the
longest period in force and carries a retention history; section 2.7.1 has a
result class for the start, which makes eight classes.

**Second revision of 2026-12-24 (proposal, answers the AI review of
2026-12-24):** the verifier said nothing about the records after the last checkpoint (r1-7). They
have a result class of their own, and under `strong` they must be younger than the
freshness window (2.7, 2.7.1).

**Status:** proposed, awaiting human review

### LD-04: Standardize canonical encoding

**Severity:** High (review input).

**Evidence:** `docs/design/vault-and-ledger.md` section 2.2, line 296: "A
record is serialised in a canonical form (deterministic JSON with sorted
keys, or a fixed binary layout)", with no integer, string, Unicode or
duplicate-key rules; section 2.4 (line 319) hashed `canonical(...)` without
defining it; no test vectors were specified.

**Proposed correction:** vault-and-ledger.md section 2.4.1: RFC 8785 for every
hashed or signed object, under schema restrictions: I-JSON input (duplicates
and lone surrogates rejected); no JSON numbers in hashed objects, every
integer a canonical decimal string (`0|[1-9][0-9]*`, at most 20 digits, at
most 2^64-1), because RFC 8785 numbers are IEEE 754 doubles and I-JSON only
promises exact integers up to 2^53-1; no `null`; lowercase hexadecimal for
binary values; one RFC 3339 timestamp form; ASCII property names; a closed
schema; bounds; the RFC 8785 section 5 verification order. Section 2.4.2:
the golden-vector format (directory, manifest, per-vector keys), coverage
(records of each phase, genesis, checkpoints, retention evidence, integer
edges `"9007199254740992"` and `"18446744073709551615"`, property order,
chains, signatures, nine negative classes) and consumers in Rust, Python and
JavaScript; vectors are produced by existing implementations, at least two
independent JCS implementations agreeing, never by a new construction. C11,
S8. Threat row P114; gap G64.

**Acceptance test:** vault-and-ledger.md section 2.11 test 7: the three
consumers reproduce every canonical form and hash and reject every negative
vector with its class; negative control: an encoder that sorts keys but
emits JSON numbers fails the integer vectors.

**Remaining assumptions:** maintained JCS libraries exist for the three
languages at implementation time (RFC 8785 Appendix G lists some; not
re-checked); the RFC 8785 errata are not read yet (standards table); the
domain-tag form of the hash input stays a C11 item.

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the errata of RFC 8785 were read by the AI reviewers (standards
table). The hash input is now exact, with six literal domain tags, and two
failure classes are added (F26).

**Second revision of 2026-12-24 (proposal, answers the AI review of
2026-12-24):** two correct programs could have made different bytes from the same records (P0Ab-12):
the order of lists, the first `seq`, the genesis objects, the counts, the epochs and
the input of `policy_hash` are defined, and `stream_set_hash` is removed because it
had no definition and protected nothing (2.2, 2.4, 2.5.1).

**Status:** proposed, awaiting human review

### LD-05: Correct ratchet erasure semantics

**Severity:** Medium (review input).

**Evidence:** `docs/design/vault-and-ledger.md` section 2.3, line 308: under
the ratchet `K_{e+1} = KDF(K_e, label)` "an old epoch cannot be shredded
while a newer one is kept", which is the wrong way round;
`docs/design/privacy-threat-model.md` row P82 (line 232) repeated it in its
residual column. The section offered the two options as equals.

**Proposed correction:** vault-and-ledger.md section 2.3: independent random
epoch keys (KMS-generated or KMS-held) are preferred, so any epoch can be
shredded alone and auditors receive exactly the epochs they review; the
ratchet text states that later keys derive from earlier ones and not the
reverse, so old epochs can be shredded oldest first while newer ones are
kept, no newer epoch can be shredded while an earlier key survives anywhere,
and an auditor given `K_e` can derive every later key; a recoverable root is
excluded under both. C10. Threat row P82 (corrected); gap G65.

**Acceptance test:** vault-and-ledger.md section 2.11 test 8: destroying the
key of epoch `e` leaves epochs `e-1` and `e+1` verifiable and `e`
unverifiable, and no key derives another; negative control: an
HKDF-from-root design recovers the destroyed key. The file-reading test
checks that the backwards sentence is gone and that independent keys are
preferred.

**Remaining assumptions:** the KDF of a ratchet, if ever chosen, is one-way
(G-CRYPTO); KMS key destruction rests on the vendor's controls (threat row
P69).

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** independent epoch keys can be shredded one at a time only when they
are keys of their own in the KMS; a wrapped epoch key can be restored from a
backup while the CMK exists (F9). Sections 2.3, 2.8 and 1.10.1 say so.

**Status:** proposed, awaiting human review

### LD-06: Separate offline and KMS-assisted verification

**Severity:** Medium (review input).

**Evidence:** `docs/design/vault-and-ledger.md` section 2.7, line 361: "A
new, offline subcommand ... It reads files only; no network", while check 6
(line 371) preferred to "ask the tenant's KMS to verify the MAC"; section
2.2, line 285: `content_tag` "Off by default" but configurable, and nothing
said that a KMS MAC operation receives the candidate message.

**Proposed correction:** vault-and-ledger.md section 2.7.3: offline
`ledger verify` (files only: chains, encoding, signatures, saved anchor
evidence, freshness, retention evidence) reports `tag verification: not
performed`; a separate authorized online subcommand verifies selected tags
through the customer's KMS `VerifyMac` with the caller's credentials,
contacts only that endpoint, takes no key files and is G-SEC (S11); the KMS
receiving the candidate input is named as a new data-processing boundary.
Sections 2.2 and 2.2.3: `content_tag` is disabled in the first profile, as
absence from record schema version 1, with the conditions a later profile
needs. Section 2.3 limits KMS-held MACs to low-sensitivity inputs.
Decisions 6 and 12. Threat rows P62, P67 (corrected), P115; gap G66.

**Acceptance test:** vault-and-ledger.md section 2.11 test 9: `ledger verify`
runs with no network namespace, reports tag verification as not performed
and reads no key file; the online subcommand reaches only the configured
KMS endpoint through a proxy that refuses every other host; a version 1
record carrying `content_tag` is rejected.

**Remaining assumptions:** what KMS request logging records for MAC
operations is unverified (standards table); Google Cloud KMS and Azure Key
Vault MAC support is to confirm; the owner may still choose the raw-key
exception (decision 12).

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** a tag over a short list of values reveals the value through its
frequency, without a key (F34); section 2.3 says so. For AWS the reviewers read
a logging example (standards table).

**Second revision of 2026-12-24 (proposal, answers the AI review of
2026-12-24):** object keys that a caller chose reached the permanent record through `field_path`
(P0Ab-14). A path holds names of the typed model only, and every other member is
`*` (2.2).

**Status:** proposed, awaiting human review

### LD-07: Define long-term signature migration

**Severity:** Medium (review input).

**Evidence:** `docs/design/vault-and-ledger.md` section 2.5, line 339:
"ECDSA P-256 is (to confirm per vendor)" offered by KMS, and line 341:
post-quantum checkpoint signatures "deferred"; the checkpoint body (lines 329
to 332) had no algorithm identifier, key version or timestamp evidence, and
no migration path was described; decision 8 (line 422).

**Proposed correction:** vault-and-ledger.md section 2.5.1: `sig_alg`,
`signing_key_id`, `signing_key_version`, `hash_alg` and
`timestamp_evidence_ref` inside the signed checkpoint body. Section 2.5.4:
a closed algorithm list per profile; allowed signers with `valid-after` and
`valid-before`; RFC 3161 timestamp evidence over each checkpoint in the
strong profile; hash agility through the schema version; later,
post-quantum archival checkpoints by an independent witness that list the
classical checkpoint hashes and keep the classical signatures, with a
verifier policy date after which classical-only evidence needs earlier
timestamp evidence. AWS KMS now lists `ML_DSA_SHAKE_256` for `Sign`
(standards table); an SSHSIG profile for ML-DSA was not found. Decision 8,
C12. Threat row P116; gap G67.

**Acceptance test:** vault-and-ledger.md section 2.11 test 10: a checkpoint
whose `sig_alg` is outside the verifier's policy, or whose key version is
outside its validity window, fails check 3; relabelling `sig_alg` on a valid
checkpoint fails because the field is signed.

**Remaining assumptions:** a TSA the customer trusts is available for the
strong profile; the archival witness and its post-quantum format are future
G-CRYPTO items; vendors other than AWS are to confirm.

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** a verifier that compares the validity window with the checkpoint's
own time accepts a backdated checkpoint; the window is now compared with
evidence time (F19). A time-stamp outlives an algorithm only if it is renewed
before the break (RFC 4998; F23), so renewal has a trigger and an owner role.

**Status:** proposed, awaiting human review

## VK

Design changed: [vault-and-ledger.md](../design/vault-and-ledger.md) part 1:
sections 1.3.1, 1.3.2, 1.6.1, 1.8.1, 1.8.2, 1.10.1, 1.10.2 and 1.13 (new);
1.1, 1.2 (V8), 1.3, 1.4, 1.5, 1.6, 1.7, 1.8, 1.9, 1.10, 1.11 and 1.12
(revised); the owner decisions 1 to 5 and 9 to 11 (proposed defaults from
review section 7) and 15 (new); the gate items C1 to C4, C7 to C9, C14
(new), S10, S13 and S14 (new). [privacy-threat-model.md](../design/privacy-threat-model.md):
rows P117 to P123 (new), P12, P68, P69, P70, P72, P83, P85 and P92
(corrected), gaps G68 to G74. [PLAN_2.0.md](../PLAN_2.0.md) "Decisions for
the owner": the fifteen recommendations of review section 7 as proposed
defaults, not decided. The evidence below cites the text on `dev/2.x` at
commit `bda88b7` (before this revision); line numbers are of that text.

### VK standards and specifications

Checked on 2026-12-13 against the RFC Editor (rfc-editor.org, plain-text
RFCs), the NIST publication PDF and its CSRC page, the AWS KMS Developer
Guide and API Reference, and the AWS Secrets Manager API Reference.
"Verified" means the section number and title, and the statement the design
relies on, were read in the primary source on that date. The design computes
nothing and adds no construction; every item stays G-CRYPTO.

| Source | Version or date | Sections | What the design relies on | Verification |
|---|---|---|---|---|
| NIST SP 800-38D, Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC | November 2007 | 5.2.1.1 Input Data; 8 Uniqueness Requirement on IVs and Keys; 8.1 Key Establishment; 8.2 IV Constructions; 8.2.1 Deterministic Construction; 8.2.2 RBG-based Construction; 8.3 Constraints on the Number of Invocations | len(P) at most 2^39-256 bits (5.2.1.1); probability of one key used with the same IV on two distinct inputs at most 2^-32 (8); keys fresh with high probability (8.1); exactly one IV construction per key for IVs of 96 bits or more (8.2); random field at least 96 bits (8.2.2); with the RBG-based construction, at most 2^32 invocations per key across all instances (8.3) | verified 2026-12-13 (nvlpubs.nist.gov, nistspecialpublication800-38d.pdf; sections 5.2.1.1 and 8 to 8.3 read in full) |
| NIST SP 800-38D revision status | CSRC planning note of 2024-03-06 | none | NIST decided to revise the publication. The AI reviewers read two calls for comments before a first draft (2025-01-06 and 2026-06-01) and found no draft text; short tags are to be removed; no changed invocation limit is published | unverified (planning note read on csrc.nist.gov 2026-12-13; the later calls as read by the AI reviewers) |
| RFC 5083, Cryptographic Message Syntax (CMS) Authenticated-Enveloped-Data Content Type (Standards Track; updates RFC 3852) | November 2007 | 2 Authenticated-Enveloped-Data Content Type; 2.1 AuthEnvelopedData Type; 2.2 Authentication and Encryption Process; 3 Security Considerations | AuthEnvelopedData with `recipientInfos`, `authEncryptedContentInfo`, `authAttrs`, `mac` (2.1); the tag covers the DER-encoded authenticated attributes as AAD and the content, under a randomly generated content-authenticated-encryption key (2.2); counter-mode misuse if counter blocks repeat under one key, fresh keys per content, and the message-digest attribute SHOULD NOT be included because a plaintext hash allows content tracking (3) | verified 2026-12-13 (rfc-editor.org/rfc/rfc5083.txt; sections 2 to 3 read in full) |
| RFC 5084, Using AES-CCM and AES-GCM Authenticated Encryption in the CMS (Standards Track) | November 2007 | 2 Automated Key Management; 3.2 AES-GCM; 4 Security Considerations | AES-GCM can be used safely with AuthEnvelopedData as long as a fresh content-authenticated-encryption key is used each time (2); `id-aes256-GCM` with `GCMParameters`, a 12-octet nonce RECOMMENDED and unique within the scope of a key (3.2) | verified 2026-12-13 (rfc-editor.org/rfc/rfc5084.txt; sections 2, 3.2 and 4 read) |
| RFC 5084, `aes-ICVlen` | November 2007 | 3.2 AES-GCM | `aes-ICVlen` has values 12 to 16 with DEFAULT 12 and must match the size of the `mac` field, so 16 has to be encoded (1.3.1 rule 7) | verified 2026-12-24 (rfc-editor.org/rfc/rfc5084.txt; section 3.2 read) |
| RFC 9709, Encryption Key Derivation in the CMS Using HKDF with SHA-256 (Standards Track) | January 2025 | 1 Introduction; 3 | An authenticated object can be presented again as EnvelopedData; `id-alg-cek-hkdf-sha256` derives the content key from the algorithm identifier as a mitigation (1.8) | verified 2026-12-24 (rfc-editor.org/rfc/rfc9709.txt; the attack and the mitigation read) |
| RFC 9629, Using Key Encapsulation Mechanism (KEM) Algorithms in the Cryptographic Message Syntax (CMS) (Standards Track; updates RFC 5652) | August 2024 | 2 KEM Processing Overview; 3 KEM Recipient Information; 5 Key Derivation; 7 Security Considerations | KEMRecipientInfo in `OtherRecipientInfo` with `id-ori-kem` (3); the KEK derived with `CMSORIforKEMOtherInfo` as info (5); KEM algorithms do not provide data origin authentication, and a fresh KEM shared secret per recipient (7) | verified 2026-12-13 (rfc-editor.org/rfc/rfc9629.txt; sections 2, 3, 5 and 7 read in full) |
| RFC 9936, Use of ML-KEM in the Cryptographic Message Syntax (CMS) (Standards Track) | March 2026 | 2 Use of the ML-KEM Algorithm in the CMS; 2.1 RecipientInfo Conventions; 2.2 Underlying Components; 2.2.1 Use of the HKDF-Based Key Derivation Function; 4 Security Considerations | ML-KEM MAY be used with AuthEnvelopedData through KEMRecipientInfo (2); implementations MUST support HKDF with SHA-256, and for ML-KEM-768 and ML-KEM-1024 AES-Wrap-256 (2.1); the KEK, CEK and content-authenticated-encryption key are ephemeral and MUST be wiped after use (4) | verified 2026-12-13 (rfc-editor.org/rfc/rfc9936.txt; sections 2 to 4 read in full) |
| RFC 9180, Hybrid Public Key Encryption (Informational, IRTF) | February 2022 | 5.1.1 Encryption to a Public Key; 5.1.3 Authentication Using an Asymmetric Key; 5.2 Encryption and Decryption; 7.1 Key Encapsulation Mechanisms (KEMs); 9.1 Security Properties; 9.1.1 Key-Compromise Impersonation; 9.1.3 Post-Quantum Security; 9.7.2 Downgrade Prevention; 9.7.3 Replay Protection; 9.7.4 Forward Secrecy | Auth mode authenticates only the sender's key pair and other identities belong in `info` (5.1.3); sequence-number nonces and an error on overflow (5.2); the registered KEMs are DHKEMs (7.1); no replay or downgrade prevention (9.1, 9.7.2, 9.7.3); key-compromise impersonation in Auth mode and a signature over `(enc, ct)` as a mitigation (9.1.1); no forward secrecy with respect to recipient compromise (9.7.4) | verified 2026-12-13 (rfc-editor.org/rfc/rfc9180.txt; the listed sections read) |
| AWS KMS Developer Guide, Encryption context | Read 2026-12-13 | `encryptionContext`, "Logging encryption context" | The encryption context is bound to the ciphertext as AAD, is not secret and not encrypted, appears in plaintext in AWS CloudTrail logs, and should not contain sensitive information | verified 2026-12-13 (docs.aws.amazon.com/kms/latest/developerguide/encrypt_context.html) |
| AWS KMS API Reference, `GenerateDataKey` | Read 2026-12-13 | `EncryptionContext`, `Plaintext`, `CiphertextBlob` | Returns a unique symmetric data key as a plaintext copy and a copy encrypted under the KMS key; decryption needs the same encryption context | verified 2026-12-13 (docs.aws.amazon.com/kms/latest/APIReference/API_GenerateDataKey.html) |
| AWS KMS API Reference, `ScheduleKeyDeletion` and `KeyMetadata` | Read 2026-12-13 | `PendingWindowInDays`, `KeyState` | Waiting period 7 to 30 days; key states include `Enabled`, `Disabled`, `PendingDeletion` and `PendingReplicaDeletion`; a multi-Region primary with replicas is not deleted until its last replica is; `DisableKey` prevents use without deleting | verified 2026-12-13 (docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html and API_KeyMetadata.html) |
| AWS KMS Developer Guide, Delete an AWS KMS key, and Deleting KMS keys with imported key material | Read 2026-12-24 | `ScheduleKeyDeletion`, `DeleteImportedKeyMaterial` | A CloudTrail entry is written when the deletion is scheduled and when the key is actually deleted; the actual wait can be up to 24 hours longer than scheduled; a scheduled deletion can be cancelled until it ends; deleting only imported material can be reversed by importing it again (1.10.1, 1.10.2) | verified 2026-12-24 (docs.aws.amazon.com/kms/latest/developerguide) |
| Azure Key Vault, About keys | Read 2026-12-24 | `oct-HSM`, `wrapKey` | Standard vaults hold RSA and EC keys only; symmetric keys need the Premium tier or Managed HSM (1.7) | verified 2026-12-24 (learn.microsoft.com/azure/key-vault/keys/about-keys) |
| How Google Cloud KMS and Azure Key Vault report a completed key destruction, whether a destroyed Google Cloud version can return by a new import, and what both log of additional authenticated data | none | none | `destruction confirmed by KMS` (VK-03) and the context rule for other vendors (VK-02) | unverified |
| AWS Secrets Manager API Reference, `GetSecretValue` | Read 2026-12-13 | `VersionId`, `VersionStage` | Without a version id or stage the `AWSCURRENT` version is returned; versions carry staging labels (VK-02 authority for option B) | verified 2026-12-13 (docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html) |
| IETF LAMPS composite ML-KEM for CMS | drafts, December 2026 | none | E3 waits for a published definition and a reviewed implementation. draft-ietf-lamps-pq-composite-kem-24 and draft-ietf-lamps-cms-composite-kem-04 are with the RFC Editor and not published | unverified (status as read by the AI reviewers) |
| AWS Encryption SDK for Rust | none | none | Named only as a candidate envelope implementation for C1 | unverified (status and version not checked) |
| Platform instance identity for confidential VMs (cloud instance identity documents, workload identity tokens) | none | none | VK-07 provisioned workload identity | unverified |

### VK-01: Finalize nonce and DEK lifecycle

**Severity:** Critical (review input).

**Evidence:** `docs/design/vault-and-ledger.md` section 1.3, line 60: each
secret encrypted "under a per-tenant data encryption key (DEK)" with the
"nonce strategy (random 96-bit nonces with a bounded number of encryptions
per DEK, or a counter)" left open; section 1.9, line 172: the tenant DEK
lives "90 days or N encryptions"; no section recorded the SP 800-38D limits
or the behaviour under restart, retry and concurrency across replicas.

**Proposed correction:** vault-and-ledger.md section 1.3.1: a data key per
immutable unit (credential version, envelope object or split part,
recoverable block), generated by the KMS or the reviewed envelope
implementation, never derived from a long-lived key; one AES-GCM encryption
per key; a retry gets a new key; no nonce state shared across replicas or
restarts; the SP 800-38D limits recorded in a table (sections 5.2.1.1, 8,
8.1, 8.2.2, 8.3) and the 2024 revision notice. Section 1.3 and 1.9 rewritten
to match; section 1.8 puts each split part under its own key. C1. Threat
rows P12, P83 (corrected), P117; gap G68.

**Acceptance test:** vault-and-ledger.md section 1.13 tests 1 and 3: a
ciphertext moved between versions, tenants or objects fails to decrypt;
under restarts, retries and concurrent writers no data key encrypts twice,
counted by an instrumented KMS and envelope library. Negative control: a
build with a shared per-tenant key and random IVs is flagged by the counter.

**Remaining assumptions:** a reviewed envelope implementation exists for the
chosen KMS (the AWS Encryption SDK for Rust is unverified); one KMS call per
write is affordable at the expected rate (not measured); a chunked format
(C5), if ever approved, sets its own invocation budget; the SP 800-38D
revision does not tighten the recorded limits below one invocation per key.

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the tag length is fixed at 16 octets and encoded explicitly, since
the CMS default is 12 (F17), and the claim about IVs now refers to the budget
and the construction of the implementation (F24). Recoverable ledger blocks have
one data key each (F22).

**Status:** proposed, awaiting human review

### VK-02: Use authoritative credential version state

**Severity:** High (review input).

**Evidence:** `docs/design/vault-and-ledger.md` section 1.2, line 44 (V8):
the current-version record "held outside the store (in the KMS encryption
context or the secret manager)", treating the encryption context as a
version authority; section 1.7, line 107: "Every wrap carries a context
(tenant, purpose, object id)" with no rule on what the context may contain;
threat row P92 repeated the encryption-context option.

**Proposed correction:** vault-and-ledger.md section 1.3.2: the encryption
context binds a ciphertext and is not a version store; the authority is the
secret manager's version (AWS Secrets Manager `VersionId` and `AWSCURRENT`)
for option B, or a separately protected rollback-resistant version record
with conditional writes for option C; a superseded version is refused even
though it decrypts; an unreadable record denies. The context holds opaque
identifiers only (opaque tenant key, purpose label, random reference id,
version), because AWS logs it in plaintext in CloudTrail; never personal
data, principal names, secrets or prompt-derived values. V8, 1.4 and 1.7
revised. C1, C2, S10. Threat rows P92 (corrected), P118; gap G69.

**Acceptance test:** vault-and-ledger.md section 1.13 tests 2 and 4: a
restored earlier store record that decrypts is refused before use, and an
unreadable version record denies; a capture of every KMS request contains no
canary, principal name, e-mail address or prompt-derived value. Negative
controls: a vault trusting the store's version field or the context uses the
restored credential; a context carrying a destination display name with a
canary fails.

**Remaining assumptions:** the version record's store resists rollback by
the vault host (its integrity rests on access control or a separate
signer, G-CRYPTO C1); what Google Cloud KMS and Azure log of additional
authenticated data is unverified; the secret managers other than AWS
expose an equivalent current-version marker (to confirm).

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the AI review found this finding partly resolved: a restore of the
store together with the version record passed every check, and a signature was
offered as an alternative to access control although an old signed record still
verifies (F8, s1-4); revoked versions were recorded nowhere (F1). Section 1.3.2
adds the revoked set and a freshness value outside the restored store (row
P127).

**Second revision of 2026-12-24 (proposal, answers the AI review of
2026-12-24):** the review did not accept the correction of finding F8. The reconciliation after a
joint restore revoked only the versions that the old record did not list, so a
version that was current or previous at the time of the backup and revoked later
became usable again (P0Ab-2); and the order of writing the counter and the record was
open, so that a restore after a crash in between passed (P0Ab-13). Section 1.3.2 now
makes every version unusable until ledger and provider confirm it, before two
operators, raises the counter first and denies on any difference. The checkpoint is
no longer offered as the source of freshness.

**Status:** proposed, awaiting human review

### VK-03: Define independently destroyable keys for erasure

**Severity:** Critical (review input).

**Evidence:** `docs/design/vault-and-ledger.md` section 1.10, lines 185 to
193: granularity "Per tenant by default", "What is shredded" naming wrapped
DEKs and the CMK, and the "Every recipient" rule, but no statement, per
granularity, of which key is destroyed, which wrapped copies survive in
backups while the CMK lives, and which recipients can still recover; line
191: a shred event is evidence of a request, with no lifecycle states that
separate disabled, pending, confirmed and incomplete erasure.

**Proposed correction:** vault-and-ledger.md section 1.10.1: an erasure
hierarchy table per granularity (tenant, class-and-period bucket, object,
credential version; subject not offered) giving the independently
destroyable key, the surviving wrapped copies (backups, snapshots, caches,
KMS multi-Region replicas, HSM backups) and the recipients that can still
recover, and the claim allowed; deleting a wrapped data key under a live CMK
is deletion, not erasure; a recovery-path inventory per key. Section 1.10.2:
the five states `active`, `disabled (reversible)`, `pending deletion`,
`destruction confirmed by KMS` and `erasure incomplete`, with the AWS key
states they map to, and the erasure lifecycle state machine; "erased" only
after confirmed destruction with an empty inventory. Tenant-level erasure
initially (decision 5). C7, S14. Threat rows P68, P69 (corrected), P119; gap
G70.

**Acceptance test:** vault-and-ledger.md section 1.13 test 5: for each
granularity, a deployment with a backup, a snapshot, a KMS replica and an E1
recipient reports `erasure incomplete` with each remaining path until it is
destroyed or expires, and never reports `disabled (reversible)` or `pending
deletion` as erased. Negative control: a reporter that inspects only the
live store reports erased too early.

**Remaining assumptions:** how each KMS vendor reports completed
destruction is unverified; destruction rests on vendor controls (P69); the
operator keeps an accurate inventory of backups outside AegisQ; plaintext
already at a provider is out of reach.

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the AI review found this finding partly resolved: MAC keys,
recoverable blocks, a secret manager's keys and imported key material were
missing from the hierarchy (F9, F28), and a refused, cancelled or unknown
deletion had no state (F28). Sections 1.10.1 and 1.10.2 add them. The five
lifecycle states are unchanged; two failure states are new.

**Second revision of 2026-12-24 (proposal, answers the AI review of
2026-12-24):** a restored snapshot brought back a document that had been deleted (P0Ab-9). A deletion
journal outside the store is replayed before a restored store serves anything
(pseudonymization-dlp.md 10.3, vault-and-ledger.md 1.10; row P138).

**Status:** proposed, awaiting human review

### VK-04: Authenticate object manifests and recipient policy

**Severity:** High (review input).

**Evidence:** `docs/design/vault-and-ledger.md` section 1.8, line 136: split
objects with "an integrity-protected manifest" whose format is only
"G-CRYPTO"; line 152: the manifest's integrity binding listed without a
design; line 115: content authentication through AuthEnvelopedData, with no
statement that it does not authenticate the publisher, the version or the
recipient configuration, and no rule for who may change `recipientInfos`.

**Proposed correction:** vault-and-ledger.md section 1.8.1: an authenticated
manifest (manifest id and version, object id and version, part digests over
each part's authenticated portion, profile, recipient policy, publisher)
signed by a publisher identity through the customer's KMS in an established
format; the checks a consumer makes before opening an object, including the
current manifest version from a rollback-resistant record and recipients
inside the policy; recipient-policy changes authorised by a separate
administrator; rewrapping by a separate service only to the current policy,
each a ledger event; no plaintext digest (RFC 5083 section 3). Object
`authAttrs` name the object, version, part and manifest. RFC 5083, RFC 9629
section 7 (no origin authentication from a KEM) and RFC 9936 cited with
verified sections. Decision 15, C14, S14. Threat rows P83 (corrected), P120;
gap G71.

**Acceptance test:** vault-and-ledger.md section 1.13 test 6: an object with
a valid envelope is refused when its manifest is missing or signed outside
the allowed publishers, rolled back, when a part is from another version or
missing, or when a recipient is outside the policy; an authorized rewrap is
accepted and leaves every part digest unchanged. Negative control: a
consumer that checks only the AuthEnvelopedData authentication opens the
substituted object.

**Remaining assumptions:** the digest input (the DER encoding of the
authenticated fields) and the signature format are C14 decisions; the
publisher signing identity is not compromised; a recipient removed by
rewrap keeps any key it already obtained.

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the AI review found this finding partly resolved: the publisher
signed the recipient policy that was meant to bind the publisher (F21), a
rewrap had no states and no rule for the time between two policies (F13), and a
consumer outside the deployment could not notice a rollback (F25). Section
1.8.1 covers them. Key commitment is undecided and needs a reviewed choice (F20;
row P130).

**Status:** proposed, awaiting human review

### VK-05: Adopt a simpler default envelope profile

**Severity:** High (review input).

**Evidence:** `docs/design/vault-and-ledger.md` section 1.8, line 147:
"Recommendation for review: E4 for data that stays in one KMS domain, E3
when a published composite KEM for CMS is stable ..., E1 until then"; lines
142 and 143 offered E1 and E2 without a status; section 1.12, line 254:
"envelope encryption E4 and E1 (or E3 if a reviewed composite exists)" in
W2.

**Proposed correction:** vault-and-ledger.md section 1.8.2: a profile table
with a status column: E4 (KMS-wrapped data key) the default for the first
vault release; E1 an experimental export profile behind a setting and
labelled in the manifest; E2 deferred, as recovery redundancy and not hybrid
hedging; E3 only after interoperability tests and independent review of a
published composite. The "E1 until then" recommendation withdrawn; 1.1, the
1.8 structure, 1.9 and 1.12 aligned. Decision 4, C3, C4. Threat rows P68
(corrected), P121; gap G72.

**Acceptance test:** vault-and-ledger.md section 1.13 test 7: the default
configuration produces only E4 objects; E1 needs the experimental setting
and labels the manifest; an E2 or E3 configuration is refused.

**Remaining assumptions:** objects that must leave the KMS domain wait for
E1's review or for E3; the LAMPS composite definition and its library
support are unverified.

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** E1 allowed a KMS recipient beside the ML-KEM recipient, which is E2
(F12); an E1 object now has one recipient, and an object with two is refused. E4
requires a symmetric AES-256 wrapping key (F18). The downgrade of RFC 9709 is
covered (F27; row P131).

**Status:** proposed, awaiting human review

### VK-06: Define cache invalidation and revocation semantics

**Severity:** High (review input).

**Evidence:** `docs/design/vault-and-ledger.md` section 1.5, line 78: an
unwrapped credential cached "per destination", dropped "on rotation or kill
switch", so the cache identity omitted tenant, credential version and
principal scope; section 1.6, line 91: the kill switch "revokes routing ...
in one operation", with no statement of in-flight behaviour or of how
quickly replicas stop using a revoked credential.

**Proposed correction:** vault-and-ledger.md section 1.6.1: cache identity
(tenant, destination, credential reference, version, principal scope); six
invalidation triggers (rotation, emergency revocation, kill switch, relevant
policy change, failed version check, expiry); the check at injection;
in-flight requests finish and record the version used, except under the
kill switch, which terminates streams; a propagation bound `T_inv` after
which a replica stops using its cache; the design does not promise
immediate global revocation; a credential cache state machine. Sections 1.5,
1.6 and 1.7 aligned. Decision 3, S13. Threat rows P70 (corrected), P122; gap
G73.

**Acceptance test:** vault-and-ledger.md section 1.13 test 8: after each
trigger, no injection uses the old entry once the replica confirmed the
generation; a replica cut off from the invalidation channel stops using its
cache within `T_inv`; tenant B never receives tenant A's entry; an in-flight
request finishes and records the old version. Negative control: a cache
keyed by destination alone serves the cross-tenant entry.

**Remaining assumptions:** `T_inv` (proposed 30 seconds) and the cache
lifetime are to measure and for the owner to set; provider-side revocation
exists for each provider (to confirm per provider, section 1.6).

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the AI review found this finding partly resolved: a fetch that
crossed an invalidation put a revoked version back into the cache, and `stale`
returned to `valid` without a comparison (F1, s1-15); two documents had
different rules for requests in flight (F38, s1-9). Section 1.6.1 now tags each
entry with the generation read before the fetch, and
privacy-architecture.md section 11.6 holds the one rule for requests in
flight.

**Status:** proposed, awaiting human review

### VK-07: Independently authorize attested workloads

**Severity:** High (review input).

**Evidence:** `docs/design/vault-and-ledger.md` section 1.11, line 222: "a
launch-configuration or owner field that carries the tenant and job
identity ... so that an instance of the approved image launched in an
attacker's own account does not pass", treating a launcher-set field as
proof of ownership; line 237: HPKE Auth mode or a vault signature required,
but nothing on replay, downgrade, key-compromise impersonation or the
classical-only KEM list of RFC 9180.

**Proposed correction:** vault-and-ledger.md section 1.11: launch fields are
a consistency check only; release needs a job approval record signed by the
customer's independently authenticated control plane (tenant, job, image
reference values, key ids, launch-configuration digest, account and
platform identity, validity, single-use job nonce), a request over a channel
authenticated as the provisioned workload, and the record's digest and
nonce in the report data; single use. The RFC 9180 limits recorded with
sections (5.1.1, 5.1.3, 7.1, 9.1.1, 9.1.3, 9.7.2 to 9.7.4). The section stays
design-only until P2. Decision 10, C8, C9. Threat rows P72, P85
(corrected), P123; gap G74.

**Acceptance test:** vault-and-ledger.md section 1.13 test 9 (P2 only):
evidence of the approved image launched in another account with the
victim's identifiers in its launch fields is refused, and a replayed release
is refused. Negative control: a vault that checks only the measurement and
the launch fields releases the key.

**Remaining assumptions:** platform instance identity semantics for
confidential VMs are unverified per vendor; the customer control plane
becomes a trust anchor; a reviewed HPKE suite (including any post-quantum
KEM) does not exist yet in this design.

**Revision of 2026-12-24 (proposal, answers the AI review of
2026-12-23):** the report data had two descriptions; there is now one formula with
the approval record's digest and the job nonce (F31). HPKE Auth mode is limited
to DHKEM suites, and other KEMs need a vault signature.

**Status:** proposed, awaiting human review
