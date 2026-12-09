# Privacy architecture: one spine for crypto posture and data in use

Status: design proposal (P0a). Not reviewed. No code exists for anything in
this document beyond the 1.0 inventory tool. Date: 2026-12-08. Revised
2026-12-09 to answer the confirmed architecture findings of the W1 AI-assisted
pre-review ([w1-ai-prereview.md](../review/w1-ai-prereview.md)). Each
revision names its finding (PR-arch-N) and is a proposal pending P0a; the
pre-review is not a human review and approves nothing.

This document describes how AegisQ could grow from a post-quantum migration
inventory tool into enforceable privacy infrastructure for AI traffic. It
covers the component map, the gateway request lifecycle, wire compatibility,
identity, credential brokering, egress enforcement, fail-closed semantics,
hybrid post-quantum TLS, availability budgets, integration interfaces, and
where the code should live. Sibling designs (classification, pseudonymization,
audit ledger, vault) go deeper on their own areas; this document fixes the
boundaries between them: [data-policy.md](data-policy.md) (classes, destinations, flows, modes,
inheritance, `policy test`), [pseudonymization-dlp.md](pseudonymization-dlp.md)
(transforms, rehydration, DLP, MCP and RAG guardrails),
[vault-and-ledger.md](vault-and-ledger.md) (custody and the audit ledger),
[aibom.md](aibom.md) (AI discovery) and
[privacy-threat-model.md](privacy-threat-model.md) (rows P1 onward). Where
this document and a sibling overlap, the sibling is normative for its area and
this document summarises it.

**Deployment model.** The gateway and vault are deployed and operated by the
customer, in the customer's own accounts and networks. AegisQ does not host a
gateway, ledger or AIBOM store for many organisations. A hosted or
multi-tenant service would hold live plaintext, ledgers and inventories for
many organisations; it conflicts with PLAN_1.0 "Never: a hosted Studio or any
service that stores organisations' weakness maps", and it would need its own
threat model. It is an explicit owner decision (section 15), not a default.
"Tenant" in the sibling designs means a business unit or customer of the
operating organisation inside one deployment.

## 1. Problem statement and limits

The owner's objective: let a business control how its data is stored,
transmitted, accessed and processed, including when it uses external AI
infrastructure.

Post-quantum encryption protects data in transit and at rest. It does not
stop an external AI provider from reading plaintext during inference, because
the provider must decrypt the prompt to run the model. Three things can reduce
that exposure:

1. **Do not send it.** Classify, deny, redact or pseudonymize before the data
   leaves the organisation (Wave 1 and 2).
2. **Send it only where it is allowed.** Pin destinations, regions and
   contractual attributes, and stop traffic that bypasses the control point
   (Wave 1).
3. **Send it only to hardware that can prove what runs on it.** Confidential
   inference with attestation-bound key release (Wave 3, research grade).

AegisQ can enforce policy only on traffic that passes through it, using
information it can see. It cannot verify a provider's retention, training or
region promises. It cannot make a probabilistic classifier exact. It cannot
make a gateway that sees plaintext less of a target. This document states
these limits next to each mechanism.

## 2. The one-spine component map

| Component | Role | Existing crate | Change |
|---|---|---|---|
| `aegisq-discovery` | Unified asset graph: CBOM (crypto) plus AIBOM (LLM SDKs, hard-coded AI endpoints, MCP server configs, vector DB clients, AI API key patterns) | Yes | Extend with new detectors. Static only; `scan` stays offline |
| `aegisq-policy` | One policy engine. Crypto posture (today) plus data-in-use posture (new), with org to project inheritance | Yes | Extend with the unified policy document (`kind = "aegisq-policy"`, `schema_version = 2`) and its evaluator ([data-policy.md](data-policy.md)) |
| `aegisq-gateway` | Enforcement plane. L4: egress, hybrid PQ TLS, workload identity, secret injection. L7: classification, DLP, pseudonymization, taint, MCP gating, fail-closed routing | No | New, outside the 1.0 tree (section 13) |
| `aegisq-vault` | Custody: credential brokering, CMK through KMS/HSM, PQ envelope encryption, attestation-bound key release | No | New, outside the 1.0 tree (section 13) |
| `aegisq-report` | Verifiable evidence: CBOM, AIBOM, SARIF, policy results, audit ledger export | Yes | Extend with new output types |

```
              build time / CI                         run time
  ┌────────────────────────────────────┐   ┌──────────────────────────────────┐
  │ aegisq-discovery (static, offline) │   │ aegisq-gateway (enforcement)     │
  │  CBOM + AIBOM asset graph          │   │  L4 egress, mTLS, hybrid PQ TLS  │
  │        │                           │   │  L7 classify, DLP, transform,    │
  │        ▼                           │   │     taint, MCP gating, routing   │
  │ aegisq-policy ◄──── one policy ────┼───┼─► same evaluator, gateway rules  │
  │  crypto rules + data-in-use rules  │   │        │              ▲          │
  │  `policy check`, `policy test`     │   │        ▼              │          │
  │        │                           │   │  aegisq-vault: provider creds,   │
  │        ▼                           │   │  CMK/KMS, envelopes, key release │
  │ aegisq-report: CBOM/AIBOM/SARIF    │   │        │                         │
  └────────┬───────────────────────────┘   └────────┼─────────────────────────┘
           └──────────────► evidence ◄──────────────┘
         (reports, SHA-256-pinned policy bundles, audit ledger export)
```

### 2.1 Extending the existing crates within the 1.x contract

[STABILITY.md](../STABILITY.md) pins the CLI flags, exit codes, report
schemas, fp1 fingerprints, configuration files and four invariants. The
extensions below are additive only.

| Extension | Contract effect | Rule |
|---|---|---|
| AIBOM detectors in `scan` | New findings and detectors | Minor change. Existing fp1 fingerprints for the simulated bank do not change. New findings get new fingerprints |
| AIBOM output | New CycloneDX components and `aegisq:*` properties, or a new native schema file `aegisq-aibom.v1.schema.json` | Minor change if optional. The CycloneDX ML component types to use are a reference to confirm |
| API key detection | New finding kind | MUST record provider, pattern ID and location only, never the value or a hash of it (same rule as private keys, threat T1). Every AI rule uses fixed evidence strings, never source excerpts ([aibom.md](aibom.md) section 3.2). Inline `aegisq:ignore` never applies. A waiver by path with a mandatory `until`, from a protected policy file, is the default for test fixtures; whether credential findings are waivable at all is an owner decision ([aibom.md](aibom.md) section 11) |
| Data-in-use policy | New document kind: `kind = "aegisq-policy"`, `schema_version = 2` ([data-policy.md](data-policy.md) sections 10 and 12). It can also carry crypto posture (`[crypto]`) and AIBOM approvals (`[discovery.ai]`) | v1 rule files and `aegisq.toml` keep loading with the same meaning in every 1.x release; their "unknown keys are errors" rule stays. AIBOM adds optional match keys and an `[ai]` table to the v1 rule grammar ([aibom.md](aibom.md) section 6); old files are unaffected and an older binary refuses a new file (exit 2), which fails closed. The gateway loads only resolved effective v2 policies |
| `aegisq policy test` | New subcommand | Minor change. Exit codes reuse 0, 1, 2. Replays recorded decision fixtures offline |
| Invariants | Unchanged | `scan` stays offline. `probe` stays allow-listed. No new path emits key material or secret values |

Nothing in the gateway or vault changes the `aegisq` CLI contract. The
gateway is a separate binary with its own versioning.

## 3. Core concepts

- **Principal**: who is asking. A tuple of workload identity (SPIFFE ID or
  OIDC workload subject), optional end-user subject, tenant, and session ID.
- **Data class**: `public`, `internal`, `confidential`, `restricted`. Ordered.
  A request's class is the maximum of its parts.
- **Provenance label**: a class asserted by a trusted source (a data
  catalogue, a labelled RAG index, a workload that is authorised to assert
  labels for its own data). Provenance is the primary input to enforcement.
- **Content detection**: DLP patterns and classifiers over the content. A
  second line. It can raise a class, never lower a provenance label.
- **Taint**: the highest class that has entered a session's context window.
  Coarse by design (section 4.4).
- **Destination**: a named, operator-declared endpoint: exact hosts, expected
  TLS server identity, region, model allow-list, and declared contractual
  attributes such as `zdr_declared` and `region_declared`. These are
  declarations, not verified facts.
- **Sink**: where output goes after the gateway: back to the caller, into a
  tool call, into a log. Each sink has a clearance (maximum class).
- **Enforcement mode**, per scope (org, project, route): `observe` -> `warn`
  -> `transform` -> `fail-closed`. `transform` is the owner's "redact/reroute"
  step; all designs in this round use these four identifiers
  ([data-policy.md](data-policy.md) section 7).

## 4. Gateway request lifecycle

### 4.1 LLM call

```
 client (SDK with BASE_URL -> gateway)
   │ 1 authenticate: mTLS (SPIFFE X.509-SVID) or OIDC bearer; user assertion
   ▼
 2 parse to known schema (per provider, per API version); unknown field -> deny (every mode)
   ▼
 3 classify + taint: provenance labels, session taint, content detection
   ▼
 4 policy decision: (principal, class, taint, destination, model, mode)
      -> allow | transform | reroute | warn | deny
   ▼
 5 transform: redact or pseudonymize (session table, local, ephemeral)
   ▼
 6 route: pick destination; pin host, region, TLS identity; check drift
   ▼
 7 credential injection: strip client auth; inject brokered provider credential
   ▼
   ═══ hybrid PQ TLS where negotiated ═══► provider
   ▼
 8 response inspection: parse (incl. SSE), DLP, guardrails, rehydration
   ▼
 9 audit: one ledger record, no prompt or response content
   ▼
 client
```

Step details:

1. **Authenticate.** The gateway accepts no anonymous AI traffic in any mode,
   `observe` included (threat rows P6, G3). A brokered provider credential
   MUST NEVER be injected into a request from an unauthenticated caller.
   Without this rule, an `observe`-mode gateway is an open relay that spends
   the organisation's provider keys for any network peer. Section 6 covers
   identity.
2. **Parse.** The body is parsed into a typed model of the provider API
   version the gateway supports. Section 5 states the rule.
3. **Classify and taint.** Inputs: provenance labels on the request (from a
   trusted asserting workload, or from labelled retrieval sources the gateway
   fetched itself), the session's current taint, and content detection
   results. The request class is the maximum. Session taint and the
   principal taint floor are read from the shared taint store, not from the
   replica's memory (section 4.4). Classifier timeout or error
   counts as "unknown", which policy treats as the scope's configured
   default (fail-closed scopes treat unknown as `restricted`).
4. **Decide.** The evaluator is the same `aegisq-policy` engine used offline
   by `aegisq policy test`, so a decision can be replayed from a fixture.
   The decision names the policy bundle version and rule IDs.
5. **Transform.** Redaction is irreversible and the default transform. A
   transform or reroute failure denies the request in both enforcing modes
   ([data-policy.md](data-policy.md) section 7.1).
   Reversible pseudonymization (W1-late at the earliest, after review) uses
   tagged random surrogates from a session table
   held in gateway memory only, bound to (session, principal), and dropped at
   session end. It does not use format-preserving encryption. If FPE
   (FF1/FF3-1) is ever proposed, it is G-CRYPTO (proposal, not approved).
   Known pitfalls, which the pseudonymization design MUST address:
   consistent surrogates leak equality and frequency within a session;
   format-shaped surrogates can collide with real values or pass validation
   in other systems; models alter surrogates (case, spacing, partial copies);
   streamed output splits surrogates across SSE chunks.
6. **Route.** Destinations are exact hosts, never patterns. The gateway
   follows no redirects to a different host. It records the server
   certificate's SAN and issuer and flags a change against the pinned
   identity (drift). Model and region in the response (where the API returns
   them) are checked against the destination's allow-list.
7. **Inject credentials.** Section 7.
8. **Inspect the response.** Parse to schema, including SSE events. Run DLP
   on output and tool-call arguments the model proposes. Apply exfiltration
   guardrails: markdown image URLs, links with query parameters, and tool
   calls whose arguments carry tainted data to sinks not cleared for it.
   Rehydrate surrogates only under the confused-deputy rule in 4.3.
9. **Audit.** One decision record per request, as specified in
   [vault-and-ledger.md](vault-and-ledger.md) section 2.2, which is
   normative for its fields: principal IDs, decision, rule IDs, policy hash,
   destination ID, model, negotiated TLS group, detection counts by type,
   latency. The record holds no byte, character or token count and no other
   length of a prompt, a response, a tool argument or a detected value: a
   request that carries one value (a pasted key) would otherwise record that
   value's length (PR-arch-3; threat row P64). Whether coarse, owner-approved
   size buckets may be recorded for spend reconciliation is an open question
   for the owner and the P0a security reviewer (section 15, decision 12). In the
   W1 MVP the record has no keyed tags and no hash chain: fields are either
   plaintext (readers of the ledger are cleared for them) or omitted. Several
   fields reveal the data class even if the class itself is hidden (taint,
   rule IDs, outcome, detector names), so hiding the class is a per-field
   owner decision, not a single commitment (threat rows P61, G22). A plain
   hash of a low-entropy field (class, destination) is not hiding; keyed
   tags (HMAC under a ledger key) and the hash chain come in W1-late after
   review and are G-CRYPTO (proposal, not approved). The record never holds
   prompt or response content, surrogate tables, or secret values. A hash
   chain shows that records were not altered after anchoring. It does not
   show that the gateway logged truthfully or completely. It is evidence that
   supports an audit, not a proof of compliance.

### 4.2 MCP and tool calls

MCP uses JSON-RPC 2.0 over stdio or HTTP transports (transport details per
specification revision to confirm). The gateway acts as an MCP proxy for the
HTTP transport. For stdio servers it can only act if the host launches the
server through an AegisQ wrapper, which is deferred.

| MCP message | Gateway action |
|---|---|
| `initialize` | Authenticate the client principal. Record server identity and declared capabilities. Unknown server -> deny in enforcing modes |
| `tools/list` | Filter to tools allowed for this principal and project. At approval, pin a SHA-256 over a canonical serialisation of the whole tool definition: name, description, `inputSchema` and annotations (an unkeyed hash is fine here: this is integrity of public data, not hiding). On any change, remove the tool until it is re-approved. Refuse a tool name that two of a principal's servers both offer (shadowing). Threat rows P43, P44, G19 |
| `tools/call` (client to server) | Classify arguments (provenance of the session plus content). Validate arguments against the **pinned** schema, not the one the server currently declares. Check the tool's sink clearance against the session taint. Deny, redact or allow. Inject the tool's credential if brokered. Never forward the client's inbound credential, or a token issued for the gateway, upstream to an MCP server (no token passthrough; the MCP authorization guidance on this is a reference to confirm, threat row P45) |
| Tool result | Treat as untrusted input. DLP on the result. Raise session taint by the tool's declared output class. Mark the result as a possible indirect prompt injection source |
| `resources/read` | As tool result: raises taint by the resource's label |
| Server-initiated requests (for example sampling) | Deny by default, and denied in W1 whatever the configuration. When a later wave allows sampling per named server and route, the request is bound to the client session it arrives on and that session's taint, runs the full LLM lifecycle, and its completion is a sink of the requesting server: it is returned only if the server's clearance covers the session taint and the class of the completion, otherwise the request is denied. A "summarise the conversation" completion would otherwise carry restricted context back to a low-clearance server (PR-arch-7; threat row P95) |

A tool call the model proposes inside an LLM response is checked in step 8
of 4.1 before the caller sees it. The MCP `tools/call` that follows is
checked again when it passes through the gateway. Both checks use the same
session taint.

### 4.3 Rehydration and the confused deputy

Model output is attacker-influenced (indirect prompt injection through
retrieved documents and tool results). Output that contains surrogate strings
MUST rehydrate only if all of these hold:

- the surrogate was minted in the same session, for the same principal;
- the sink that will receive the rehydrated value is cleared for the
  original value's class. When the principal is an agent that runs tools
  outside the gateway, its response body is not a controlled sink:
  `rehydrate_to = principal` is allowed for agent principals only when their
  tool calls are routed through the gateway's MCP proxy (threat rows P33,
  G16);
- the surrogate is not inside a URL, link or image target, HTML attribute or
  query string, whatever the sink;
- the match is exact on the minted, tagged surrogate form. Format-shaped
  surrogates are not rehydrated in the MVP (threat rows P34, G17). Fuzzy
  matching (case, spacing, partial copies) is not done in the MVP. Misses
  are left as surrogates and counted in the audit record.

[pseudonymization-dlp.md](pseudonymization-dlp.md) section 3 is normative for
these rules, and its section 3.5 fixes the order of processing per stream:
parse markup and URLs on the surrogate form, apply exfiltration guardrails,
rehydrate only in cleared text spans that end at a URL-terminating boundary,
parse again after rehydration and undo it in any span that is no longer
plain text, run output DLP, release (PR-crypto-design-4; threat row P98).

For SSE, the gateway holds back only the longest suffix of the stream that
could be the start of a live surrogate (usually zero bytes with tagged
surrogates), so a surrogate split across chunks can be recognised. The bound
is the longest live surrogate; it holds by construction, so an overflow is an
internal error (deny in enforcing modes), not a policy event. The hold-back
adds latency per stream (section 10).

### 4.4 Taint granularity

Taint through an LLM is coarse. The gateway cannot tell which output tokens
depend on which input tokens. Taint is tracked per session (or per context
window where the client sends full history each call). Once restricted data
enters a session, all later output of that session is restricted. This
over-taints: harmless follow-up answers inherit the class. The trade-off is
deliberate: under-tainting leaks, over-tainting blocks.

Resetting taint is not a client right (threat rows P29, G14). Agent
principals MUST present a gateway-minted session. A new session for the same
principal starts at a principal-level taint floor for a configured period.
Stored session taint applies whatever history the client resends. Lowering
taint is a logged `declassify` operation that policy permits for listed
principals only ([data-policy.md](data-policy.md) section 8).

**Taint is durable, shared state (proposal answering PR-arch-1; threat row
P94).** Session taint and the principal taint floor must hold across
replicas, restarts, failover and load balancing, because a principal's next
request may reach any replica. Kept in one replica's memory, they would be
shed by the first request that lands elsewhere, and that request would be
classified at the scope's `default_class`. So:

- Taint and the floor live in a taint store shared by the gateway replicas
  of a deployment, outside replica memory. The store holds class and
  categories only, keyed by tenant and session or principal, with the floor's
  expiry and the time of the last change. It holds no content, no surrogate,
  no session table entry and no credential. How the session ID is
  represented in the store (as minted, or only in a derived form) is a G-SEC
  review item: a session ID authorises nothing on its own (threat row P91),
  and it is never logged in clear.
- Taint only rises between `declassify` operations, so replicas merge by
  taking the maximum. A request reads the session's taint and the
  principal's floor before step 3, and the raised taint is written, and the
  write confirmed, before the request is forwarded or its response
  released. A `declassify` is a logged write to the same store.
- In both enforcing modes, an unreadable taint store is a deny, and a
  gateway-minted session ID with no taint record (lost, expired early, or
  never written) is classified `restricted`. In `observe` and `warn` both
  cases are recorded as "would deny" (section 9).
- The session table of [pseudonymization-dlp.md](pseudonymization-dlp.md)
  section 2.2.4 stays per replica. Losing it fails safe (surrogates stay in
  output); losing taint would not, which is why only taint is shared.
- The taint store is a new dependency on the request path (section 10) and
  a new asset: it maps principals and sessions to the classes of data they
  handled. Its access control, retention and TLS posture are listed with
  the gateway's other outbound legs (section 11). [data-policy.md](data-policy.md)
  section 8 states the taint semantics; aligning its text with this storage
  rule is left to that document's owner.

## 5. Drop-in wire compatibility

Goal: point a client's `BASE_URL` at the gateway with no other code change.

| API | Endpoints in scope (MVP first) | Streaming |
|---|---|---|
| OpenAI | Chat Completions (MVP); Responses, Embeddings (later) | SSE |
| Anthropic | Messages (MVP) | SSE with typed events |
| Google Gemini | `generateContent`, `streamGenerateContent` (later) | SSE or chunked JSON (to confirm per version) |
| MCP | HTTP transport, JSON-RPC 2.0 (MVP: tools only) | Per transport |

**Parse-to-known-schema rule (normative).** The gateway MUST parse every
request and response body into a typed model of a specific API version it
supports. A request with a field the model does not know MUST be denied in
every mode, `observe` included, because unknown fields can carry data that
classification never saw and a request that cannot be parsed cannot even be
observed ([data-policy.md](data-policy.md) section 7.3; owner decision). The gateway MUST NOT forward raw bytes it has not
parsed. It re-serialises from the typed model. Consequences:

- Provider API changes break traffic until the gateway adds the field. This
  is the intended fail-closed behaviour. Operators need a fast update path
  and an explicit per-field allow-list, recorded in the audit log, for urgent cases.
- Multimodal parts (images, audio, files) are rejected in the MVP. Text DLP
  cannot inspect them.
- **Provider-executed features are policy-controlled and denied by default**
  (threat rows P4, G2). Known fields that ask the provider to run its own web
  search or fetch, code execution or file search tools, to store responses or
  server-side state, or that change the provider's retention, move data or
  fetch attacker-chosen URLs outside the gateway's view even though they
  parse. Each such field is listed per API version and allowed only by an
  explicit flow rule. Provider-side fetch tools are treated as `egress = open`
  tools ([pseudonymization-dlp.md](pseudonymization-dlp.md) section 8.2).
- File upload, batch and stateful (thread or stored-response) APIs are out of
  the W1 MVP and are denied.
- Provider-specific headers are allow-listed per API; others are dropped.
- These parsers handle untrusted input on a security boundary: G-SEC, with
  fuzz targets and threat-model rows before code.

## 6. Identity integration

| Caller | Mechanism | Notes |
|---|---|---|
| Service in Kubernetes or a mesh | mTLS with SPIFFE X.509-SVIDs | Trust domain and allowed IDs configured. The gateway validates the SVID chain against the trust bundle. mTLS terminates at the gateway |
| Service on a cloud platform | OIDC workload identity token (JWT) | Issuer, audience and expiry checked. Short lifetime required |
| Batch worker or agent runtime | Either of the above, per worker | Agent frameworks get their own workload identity, never a shared key |
| Human user behind an app | User assertion propagated by the app: the user's OIDC token, or an exchanged token (OAuth 2.0 Token Exchange, RFC 8693) | The gateway validates it and records the subject. It never forwards user tokens to providers |
| Developer laptop | Device-bound OIDC login through the gateway's own login flow | Section 8 explains the limits |

Policy evaluates the pair (workload, user). An agent acting for a user gets
at most the intersection of what the agent and the user may do.

**The user assertion is a property of the principal (proposal answering
PR-arch-6; threat row P9).** If the intersection applied only when a request
carried a user assertion, a compromised agent could drop the assertion and
act with the agent's full rights, including its broader tool credential.
So the principal registration says whether the principal acts for users,
and that setting, not the request, decides whether an assertion is needed:

- Every principal registered as an agent, or as acting for users, requires
  a valid user assertion by default. Registering an agent that acts for no
  user is an explicit, reviewed policy entry.
- A request from such a principal without a valid user assertion is denied
  in both enforcing modes, before credential selection and injection
  (section 4.1 steps 1 and 7), so no credential is chosen from the agent
  alone. In `observe` and `warn` it is recorded as "would deny", as any
  policy deny is. Whether a missing assertion should also stop credential
  injection in `observe` and `warn`, as a failed authentication does, is an
  open question for the P0a security reviewer.
- Tool and provider credentials for such a principal are selected by
  (tenant, destination, principal, user) where the tool supports per-user
  credentials, and never by the agent principal alone (section 7).

Token validation rules (G-SEC):

- An explicit signature-algorithm allow-list per issuer; `none` and any
  algorithm not on the list are rejected, and the key type must match the
  algorithm (no HS/RS confusion).
- Signing keys (JWKS) are fetched only from the configured issuer over
  pinned TLS, with a bounded cache and a bounded refresh rate for unknown
  `kid` values.
- `aud` MUST be the gateway; `exp` short, with bounded clock skew; a `jti`
  replay cache for user assertions.
- Prefer sender-constrained tokens: certificate-bound tokens (RFC 8705) or
  DPoP (RFC 9449). Bind a user assertion to the workload that presents it,
  for example through the RFC 8693 `act` (actor) claim, so one workload
  cannot replay another workload's user token.

Forwarded identity (threat rows P7, G4). If a load balancer or ingress
terminates TLS in front of the gateway, a client certificate checked there
reaches the gateway only as a header that a client could also set. The
gateway MUST either terminate mTLS itself, or accept forwarded identity only
from an authenticated hop (mTLS between that hop and the gateway) and strip
every inbound copy of the forwarded-identity headers. In the second case,
hybrid TLS on the client leg is negotiated at the load balancer, not at the
gateway, and audit records say so.

## 7. Credential brokering

Rule: workloads and agents never hold provider API keys.

- Clients authenticate to the gateway (section 6). The gateway removes any
  client-supplied `Authorization`, `x-api-key` or similar header.
- A request that carries something shaped like a provider key, in a header,
  the body or a URL query string (some APIs accept keys there; to confirm per
  API), is rejected in every mode, `observe` included, and reported
  (provider and pattern only, never the value), because it signals a key
  that exists outside the broker. In `observe` mode the request would
  otherwise carry the key upstream to the provider (PR-arch-5; threat rows
  P11, G6). The gateway never logs full URLs.
- The client's query string is never carried onto the upstream URL. The
  upstream URL is built from the destination record and the parsed request
  only (section 5).
- A brokered credential is injected only after authentication succeeded
  (section 4.1 step 1). The credential is chosen from the authenticated
  identity and the destination, never from request fields.
- The gateway obtains the provider credential from `aegisq-vault` or an
  external secret manager by reference, per destination. It holds the value
  in memory only, for a bounded time, and never writes it to logs, metrics,
  traces, crash dumps or the audit ledger.
- Where a provider supports it, prefer short-lived credentials from workload
  identity federation (for example cloud-hosted model endpoints using the
  cloud's IAM) over static API keys. Which providers support this is to be
  confirmed per provider.
- MCP tool credentials follow the same pattern: the gateway injects them per
  tool, so the agent never sees them. Tool credentials are selected by
  (tenant, destination, principal), and per-user delegated tokens (RFC 8693
  token exchange) are used where the tool supports them, so an agent acting
  for a user never gets a service credential broader than the user's rights
  (threat rows P9, G5). Inbound client credentials are never forwarded
  upstream.

Secrets in the gateway are a high-value target. Mitigations: run the gateway
as a separate, minimal workload; no shell, no debug endpoints in production
builds; memory not swappable where the platform allows; per-destination keys
with provider-side spend and scope limits; rotation; a provider kill switch
that revokes routing (and, where the provider allows, the key) in one
operation. Secret storage and unwrapping in the vault are G-CRYPTO and G-SEC.

## 8. Egress enforcement: deployment patterns

A proxy cannot prevent bypass by itself. A workload with direct network
access and a provider key can always call the provider directly. Enforcement
needs network controls outside AegisQ, plus no provider credentials on
workloads (section 7), plus detection of bypass.

| Pattern | Network control (outside AegisQ) | What AegisQ can guarantee | What it cannot |
|---|---|---|---|
| Sidecar per pod | Traffic redirect into the sidecar; Kubernetes NetworkPolicy default-deny egress | Policy on traffic that reaches the sidecar | Bypass by pods with `NET_ADMIN`, `hostNetwork`, or a modified redirect. Weak alone |
| Cluster egress gateway | Default-deny egress NetworkPolicy; allow only to the gateway service. FQDN-aware CNI policy or a mesh egress gateway where available (product features to confirm per CNI); cluster DNS policy | All AI traffic from the cluster passes the gateway, if the network policy holds | Policy misconfiguration; workloads outside the cluster; traffic to non-AI hosts that relay to AI providers |
| VPC / network egress | Cloud egress firewall or NAT: only the gateway's egress addresses may reach provider hosts; DNS resolver policy; provider-side IP allow-lists where the provider offers them (to confirm per provider) | Same as above at network scope, including non-Kubernetes hosts | Generic relays and proxies on the internet; any allowed egress host that forwards data |
| Developer laptop | MDM-managed proxy and `BASE_URL`; endpoint agent; corporate DNS | Policy on traffic that is configured to use the gateway | Personal devices, browser chat, tethering, copy-paste. Detection only |
| Cloud-hosted model services reached with cloud IAM | Deny model-invocation permissions to every identity except the gateway's, with organisation-level deny policies (feature names to confirm per cloud); private endpoints for the model service reachable only from the gateway's network | That only the gateway's identity can invoke the model service, if the IAM deny holds | Workloads need no API key here, so "no provider credentials on workloads" does not stop them; FQDN egress rules may not separate model APIs from other services on shared cloud API domains. Detected by AIBOM (cloud model SDKs) and by cloud audit logs (threat rows P2, G1) |

Detection of bypass (all patterns):

- AIBOM scans in CI: hard-coded provider endpoints, AI SDK usage without the
  gateway base URL, MCP server configs, and AI API key patterns in code and
  config (location only, never value).
- An egress canary: a check run from inside a workload that attempts a direct
  connection to a provider host and expects it to fail. This is new network
  behaviour and G-SEC; it belongs to the gateway project, not to
  `aegisq probe`, whose allow-list semantics stay unchanged.
- Provider-side usage reports, where the organisation can obtain them,
  reconciled against gateway audit counts.

AegisQ documentation MUST state for each deployment which pattern is in use
and MUST NOT describe AegisQ alone as preventing bypass.

## 9. Fail-closed semantics

| Mode | On policy deny | On internal error |
|---|---|---|
| `observe` | Allow, record "would deny" | Allow, record. Not an enforcing mode |
| `warn` | Allow, add a warning header and record | Allow, record |
| `transform` | Transform or send to an approved alternative destination; deny if neither is possible, or if the transform or reroute fails | Deny |
| `fail-closed` | Deny | Deny |

In every mode, `observe` included, each of these is a deny: authentication
failure; parse failure or unknown field; a key-shaped value in a header, the
body or the query string (section 7; PR-arch-5); an active kill switch, or
kill-switch state that cannot be read for a destination last known as killed.

In the two enforcing modes, each of these is also a deny: classifier error or
timeout (treated as the scope default class); a transform or reroute failure;
policy bundle missing, invalid, or older than its maximum staleness; vault or
secret manager unavailable; destination identity drift; audit spool full;
an unreadable taint store, or a gateway-minted session with no taint record,
which is classified `restricted` (section 4.4; PR-arch-1); a principal that
requires a user assertion presenting none (section 6; PR-arch-6); any
internal error, including a rehydration hold-back that exceeds its bound
(a bug, since the bound holds by construction).

Streaming responses cannot be recalled. If inspection fails mid-stream, the
gateway ends the stream with a protocol-appropriate error event and records
that a partial response was delivered. Scopes that cannot accept partial
delivery MUST use non-streaming mode or full buffering.

Classifiers and DLP are probabilistic. Fail-closed decisions rest primarily
on provenance labels and taint. Content detection is a second line: it can
add a deny, never remove one, and is never the only basis for allowing
`restricted` data out.

## 10. Availability and latency budgets

A fail-closed gateway on the AI path is a single point of failure for AI
features. Targets below are design goals to measure, not measured results.

| Item | Target (to measure) |
|---|---|
| Added latency, non-streaming, text, regex DLP only | p50 under 10 ms, p99 under 50 ms |
| Added latency with an ML classifier | Bounded by a per-scope timeout (for example 100 ms); timeout -> unknown class |
| Time to first token, streaming | Added hold-back no more than the longest suffix that could start a live surrogate (bounded by the longest live surrogate), plus the DLP window of [pseudonymization-dlp.md](pseudonymization-dlp.md) section 7 |
| Gateway availability | Run at least N+1 replicas per zone; the only shared mutable state on the request path is the taint store (section 4.4); the session table is per replica |
| Taint store | Shared by the replicas, itself replicated; read before classification and written before release. Unavailable -> deny in enforcing modes (section 9). Latency to measure with the other budgets |
| Session table | In memory, per replica; session affinity required for rehydration. Replica loss drops surrogates, so rehydration fails closed (surrogates stay in output) |
| Policy bundle | Effective policy pinned by SHA-256 (signatures later, G-CRYPTO), cached locally, maximum staleness configured per scope |
| Audit | Local durable spool, async shipping; spool full -> deny in enforcing modes |
| Vault / secret manager | Cached credentials with a short bounded lifetime so a brief outage does not stop traffic |

## 11. Hybrid post-quantum TLS on both legs

The gateway uses rustls with the aws-lc-rs provider, as `aegisq-probe`
already does, and offers only key exchange groups that rustls ships (today
`X25519MLKEM768` first, then classical groups). AegisQ never builds a group
by hand (PLAN_1.0 "Never"). The group list and preference order are a
G-CRYPTO (proposal, not approved) choice.

| Leg | Who controls both ends | Behaviour |
|---|---|---|
| Client -> gateway | The organisation | Hybrid can be required. Policy can reject classical-only clients per scope |
| Gateway -> provider | The provider controls the server | Hybrid only if the provider supports it. Policy per destination: `prefer` or `require` (deny if not negotiated). Negotiated group recorded in audit |
| Gateway -> its own dependencies: KMS, secret manager, ledger storage, taint store, MCP servers, kill-switch and policy channels | The organisation or the service's operator | Each outbound leg is listed with its TLS posture (`prefer` or `require` hybrid, minimum version) in policy, and the negotiated group is recorded. These legs carry credentials and audit data and need the same protection as the provider leg (threat rows P58, G21) |

Rules for `require` (G-CRYPTO, proposal, not approved):

- The check is made on the group actually negotiated in the completed
  handshake, including after a HelloRetryRequest, never on what was offered.
- A resumed session inherits the key-exchange strength of the original full
  handshake. The group recorded for a resumption is the original one, and a
  `require` policy rejects resumption of a session whose original handshake
  was classical.
- The rustls version and its default group order are pinned in the G-CRYPTO
  item; the claim that rustls offers `X25519MLKEM768` first depends on the
  version.
- Downgrade protection rests on the classical TLS 1.3 transcript signature.
  That is enough against today's active attackers; hybrid key exchange is
  aimed at recorded traffic decrypted later.

What it protects: the confidentiality of the key exchange on each leg
against later decryption of recorded traffic by a future quantum computer.

What it does not protect:

- Authentication. Certificates and signatures stay classical.
- Plaintext at the gateway. The gateway terminates TLS and sees everything.
- Plaintext at the provider during inference, and whatever the provider
  stores or logs.
- Data in other paths that do not pass the gateway.

## 12. Integration with IntelligenceOS, ComputeMesh and CodeProof

These are the owner's other products. This section defines interfaces only
and assumes nothing about their internals.

| Product | Direction | Interface |
|---|---|---|
| IntelligenceOS | AegisQ -> IntelligenceOS | CycloneDX CBOM and AIBOM JSON files; native report JSON (`schema_version` 1); `policy check` JSON; audit ledger export as JSON Lines with a published schema and no content fields. Delivered as files or pushed to an endpoint the operator configures |
| IntelligenceOS | IntelligenceOS -> AegisQ | Optional: data-class labels for assets, as a label file pinned by SHA-256 in the policy (signatures later, G-CRYPTO). Labels from it can only raise a class. Format to be agreed |
| ComputeMesh | AegisQ -> ComputeMesh | ComputeMesh endpoints appear as gateway destinations with declared attributes. In Wave 3, a destination may present attestation evidence in a documented format for key release (G-CRYPTO) |
| CodeProof | AegisQ -> CodeProof | SARIF 2.1.0 from AIBOM scans and from `aegisq policy test`, with stable rule IDs and fingerprints |

## 13. Repository and track

PLAN_1.0 ("After 1.0") excludes Gateway and Vault from the 1.0 tree and
requires a design document, independent human cryptographic approval and a
separate repository or track before any code.

| Factor | (a) New crates in this workspace after 1.0 | (b) Separate repository |
|---|---|---|
| 1.x stability and review packet | Large new surface in the reviewed tree; wording and review scope grow | 1.x tree stays small and reviewable |
| Risk class | Mixes an offline scanner with a network enforcement plane holding secrets | Separate threat model, gates, CI, release keys |
| Code sharing | Direct path dependencies on `aegisq-core` and `aegisq-policy` | Pinned git dependency on tagged releases; library APIs are not stable (`publish = false`), so changes must be coordinated |
| CI reliability (P0) | Longer, heavier pipelines on the frozen tree | Independent pipelines |
| Release cadence | Gateway fixes are tied to CLI releases | Gateway can patch on its own schedule |

**Recommendation (owner decision):** a split.

- Keep in this workspace, as 1.x minor additions: AIBOM detectors in
  `aegisq-discovery`, the gateway policy document type and evaluator in
  `aegisq-policy`, `aegisq policy test`, and AIBOM output in
  `aegisq-report`. These are offline and fit the existing gates.
- Put `aegisq-gateway` and `aegisq-vault` in a separate repository, with its
  own threat model, review gates, CI and release process. It depends on
  tagged releases of `aegisq-core` and `aegisq-policy`. The shared policy
  evaluator then has one implementation, used offline by the CLI and online
  by the gateway, which keeps `policy test` replays faithful.
- Treat the evaluator as G-SEC once it runs on the gateway's request path.

## 14. Waves, MVPs and deferrals

| Wave | MVP | Explicitly deferred |
|---|---|---|
| W1 enforceable AI boundary (P0) | Gateway for OpenAI Chat Completions and Anthropic Messages, text only, streaming and non-streaming; MCP HTTP transport, tools only, with pinned tool definitions; mTLS/SPIFFE and OIDC; credential brokering by reference from an external secret manager or workload identity federation; provenance labels plus regex DLP; redaction, drop-field and deny; per-scope modes; egress pattern docs and canary; decision records without content and without keyed tags; `policy lint`, `resolve` and `test`; AIBOM detectors | Gemini; Responses API; file, batch and stateful APIs; provider-executed tools; multimodal; stdio MCP; ML classifiers; fuzzy rehydration; keyed tags and hash chain until review |
| W1 late or W2 (after review) | Reversible pseudonymization with tagged random surrogates, session table and SSE hold-back; keyed tags, hash chain and KMS-signed checkpoints in the audit ledger (`experimental-ledger`) | FPE of any kind; format-shaped surrogate rehydration |
| W2 deep data control (P1) | Vault: CMK via KMS, PQ envelope encryption (CMS AuthEnvelopedData with a KEMRecipientInfo recipient for ML-KEM, RFC 9629 and RFC 9936), rotation, crypto-shredding with per-tenant keys; policy inheritance; Gemini; DLP on tool outputs | HSM; data residency enforcement beyond declared attributes |
| W3 hardware-rooted privacy in use (P2/P3) | Research and design only: attestation-bound key release for TDX, SEV-SNP, and confidential GPUs | Any code before human cryptographic review; MPC and homomorphic encryption remain research |

P0b (independent implementation and crypto audit) is the gate before any
production customer data passes the gateway.

## 15. Decisions for the owner

1. Approve the repository split in section 13 (workspace for offline
   extensions; separate repository for gateway and vault).
2. Confirm the W1 MVP scope and that reversible pseudonymization waits for
   review (W1 late or W2), with redaction and deny first.
3. Confirm that unknown API fields are rejected in enforcing modes, accepting
   breakage when providers change APIs.
4. Choose the default mode for new scopes (`observe` recommended for
   rollout, `fail-closed` for scopes labelled `restricted`).
5. Choose the supported egress patterns for W1 and accept that developer
   laptops get detection, not prevention.
6. Approve that destinations carry only declared ZDR and region attributes,
   with pinning and drift detection, and are never called "verified ZDR".
7. Agree the interface formats for IntelligenceOS, ComputeMesh and CodeProof
   with those products' owners.
8. Confirm the deployment model: customer-deployed only. Any hosted or
   multi-tenant operation by AegisQ is a separate decision with its own
   threat model.
9. Confirm that authentication is required in every mode, `observe`
   included, and that unknown fields and key-shaped values (PR-arch-5) are
   denied in every mode.
10. Confirm that `rehydrate_to = principal` is allowed for agent principals
    only when their tool calls pass through the gateway.
11. Confirm the list of provider-executed features (provider-side tools,
    stored state, retention-changing fields) that are denied by default.
12. Decide whether decision records may carry coarse size buckets for spend
    reconciliation, or no size information at all (the default; PR-arch-3).
13. Choose the taint store (section 4.4) for W1 and its availability target,
    accepting that it is on the request path in enforcing modes (PR-arch-1).

## 16. Review gates

G-CRYPTO (proposal, not approved) items:

- Hybrid TLS group list and preference order on both legs, and the
  `require` policy for provider legs.
- Audit ledger: keyed tags (HMAC under a ledger key, or salted tags), hash
  chaining with domain separation, anchoring, checkpoint signing, and ledger
  key custody ([vault-and-ledger.md](vault-and-ledger.md) C10 to C13).
- Signing and verification of policy bundles (deferred; SHA-256 pinning
  until then).
- The `require` hybrid rule on negotiated and resumed sessions (section 11).
- Crypto-shredding: per-subject or per-tenant keys for any recoverable field.
- Vault: PQ envelope encryption per CMS KEMRecipientInfo, key wrapping, CMK
  integration and rotation.
- Any format-preserving encryption, if ever proposed.
- Attestation-bound key release: binding to enclave measurement and an
  ephemeral key in the quote's report data; vendor PKI and TCB version
  handling; GPU attestation chains.
- Generation of random surrogates (the randomness source and collision
  handling).

G-SEC items:

- Provider API parsers (OpenAI, Anthropic, Gemini), including SSE.
- MCP JSON-RPC parser and proxy.
- Identity validation: SVID chain checks, OIDC token validation (algorithm
  allow-list, JWKS from the configured issuer, audience, expiry, replay
  cache), sender-constrained tokens, token exchange, forwarded identity.
- Credential brokering: header stripping, key-shape rejection, in-memory
  secret handling.
- Policy evaluator on the request path, and the gateway policy file parser.
- Rehydration matcher and session table.
- Destination pinning, redirect handling and drift detection.
- Provider-executed feature allow-lists per API version.
- MCP tool-definition pinning, shadowing refusal and no token passthrough.
- Kill-switch control channel and state persistence.
- Taint store: read before classification, write before release, merge by
  maximum, deny when unreadable, the representation of session IDs in it.
- Principal registration of user-assertion requirements and the deny
  before credential selection.
- Egress canary network behaviour.
- AIBOM detectors that recognise API key patterns (value never recorded).
- Audit spool and export.
