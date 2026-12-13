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

Sections: TLS (P0A-R-tls) and PS (P0A-R-pseudonymization). The LD and VK
sections are added by their workstreams; P0A-R-packet completes the matrix.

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
particular, declassifies `restricted`; credentials are denied or removed and
never reversibly pseudonymized or tokenized; a DLP pass alone never lowers a
class. data-policy.md section 5.3: the parser refuses `pseudonymize` or
`tokenize` in `restricted`'s `declassifiable_by` and a transform flow naming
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
privacy-architecture.md section 4.3 still summarises the older four
conditions; pseudonymization-dlp.md is normative and the summary is left to
that document's owner (P0A-R-packet).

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

**Status:** proposed, awaiting human review
