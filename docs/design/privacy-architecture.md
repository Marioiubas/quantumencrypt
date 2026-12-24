# Privacy architecture: one spine for crypto posture and data in use

Status: design proposal (P0a). Not reviewed. No code exists for anything in
this document beyond the 1.0 inventory tool. Date: 2026-12-08. Revised
2026-12-09 to answer the confirmed architecture findings of the W1 AI-assisted
pre-review ([w1-ai-prereview.md](../review/w1-ai-prereview.md)). Each
revision names its finding (PR-arch-N) and is a proposal pending P0a; the
pre-review is not a human review and approves nothing. Revised 2026-12-24 to
answer the AI review of 2026-12-23 (findings F2 to F5, F14, F32, F38, F41, F44,
F45, s1-2, s1-5, s1-9 to s1-12), which is not a human review either: durable
shared enforcement state (4.4, 4.5), request limits (5.1), credentials denied
in every mode (7), the age of kill-switch state (9), one TLS constructor for
every client library and for the server side (11.2, 11.5), certificate and CRL
expiry on pooled connections (11.6) and failed connections (11.8). Every change
is a proposal awaiting human review; nothing here is approved. Revised again on
2026-12-24 to answer the second AI review, of 2026-12-24 (findings P0Ab-5, 6, 10,
14 and 15, with the numbers of its reports, P0A-r1 and P0A-adv), which is not a
human review either: a classifier that fails or runs out of time denies (4.1, 9,
10), no latency in the record (4.1), the `initialize` answer of an MCP server is
pinned and inspected (4.2), principals without a floor record after a restore
(4.4), the outcome for an unknown response field (5), what makes a user assertion
single use (6), and the generation of a policy bundle (10).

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
 7a audit intent: durable ledger record of the authorized transmission;
      no durable acknowledgement -> deny in enforcing modes, nothing sent
   ▼
   ═══ hybrid PQ TLS where negotiated ═══► provider
   ▼
 8 response inspection: parse (incl. SSE), DLP, guardrails, rehydration
   ▼
 9 audit outcome: completed, halted, upstream error, not sent, cancelled
      or unresolved; no prompt or response content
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
   version the gateway supports. Section 5 states the rule. The limits of
   section 5.1 apply while the body is read, in every mode.
3. **Classify and taint.** Inputs: provenance labels on the request (from a
   trusted asserting workload, or from labelled retrieval sources the gateway
   fetched itself), the session's current taint, and content detection
   results. The request class is the maximum. Session taint and the
   principal taint floor are read from the shared taint store, not from the
   replica's memory (section 4.4). **A classifier that fails or does not
   answer in time denies the request in both enforcing modes (P0Ab-10).** The
   same holds for a detector that did not run to its end over a part. Nobody
   knows then what is in the part, and the scope's default class would be a
   guess that a client can bring about, with a part that takes long to
   classify. In `observe` and `warn` it is recorded as "would deny", and the
   part counts as `restricted` for the session's taint. The earlier text treated
   it as the default class here and denied it in section 9; the stricter one
   stands.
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
7. **Inject credentials.** Section 7. The credential is placed in the
   outgoing request in memory; nothing is written to the connection yet.

   7a. **Record the intent (LD-02).** Before the first application byte is
   written to the destination, the gateway appends an `intent` record of the
   authorized transmission and waits for the ledger store's durable
   acknowledgement ([vault-and-ledger.md](vault-and-ledger.md) section
   2.2.1). In both enforcing modes, a request whose intent cannot be made
   durable is denied and nothing is transmitted; `observe` and `warn` follow
   section 2.2.2 of that document. In the TLS connection state machine
   (section 11.8) this step sits between `Verified` and the first write. The
   same rule applies to every egress action of 4.2 (tool calls to MCP
   servers, reroutes). Before this revision the only record was written at
   step 9, after transmission, which contradicted the rule that an enforcing
   request is denied when its record cannot be written (review finding
   LD-02).
8. **Inspect the response.** Parse to schema, including SSE events. Run DLP
   on output and tool-call arguments the model proposes. Apply exfiltration
   guardrails: markdown image URLs, links with query parameters, and tool
   calls whose arguments carry tainted data to sinks not cleared for it.
   Rehydrate surrogates only under the confused-deputy rule in 4.3.
9. **Audit the outcome.** An `outcome` record closes the intent of step 7a
   with the result (`completed`, `halted`, `upstream-error`, `not-sent`,
   `cancelled`, or `unresolved` when a crash or timeout leaves it unknown
   whether the destination received data) and the response-side decisions.
   A denied request, which sends nothing, has one `event` record instead.
   Together these are the decision records of
   [vault-and-ledger.md](vault-and-ledger.md) section 2.2, which is
   normative for their fields: principal IDs, decision, rule IDs, policy hash,
   destination ID, model, negotiated TLS group, detection counts by type. The
   record holds no latency, and its times are cut to whole seconds (adv-11): the
   time between intent and outcome grows with the length of the answer.
   Latency is measured in metrics that are added up over many requests and
   carry no request id. A path in the record holds names of the typed model
   only; a key that a caller chose is written as `*` (P0Ab-14). The record holds no byte, character or token count and no other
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
| `initialize` | Authenticate the client principal. Record server identity and declared capabilities. Unknown server -> deny in enforcing modes. The free text of the answer (`instructions`, the server's name, title and version) reaches the model or its host just as a tool description does (adv-23). It is therefore pinned at approval in the same way as a tool definition, and a change is drift: the text is removed and the server is not used until it is approved again, in every mode. Like tool results it runs through the detectors. A field the model does not know is dropped and counted |
| `tools/list` | Filter to tools allowed for this principal and project. At approval, pin a SHA-256 over the stated serialisation ([pseudonymization-dlp.md](pseudonymization-dlp.md) section 8.2, where the choice is open) of the whole tool definition: name, description, `inputSchema` and annotations (an unkeyed hash is fine here: this is integrity of public data, not hiding). On any change, remove the tool until it is re-approved. Refuse a tool name that two of a principal's servers both offer (shadowing). Threat rows P43, P44, G19 |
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
retrieved documents and tool results). This section summarises
[pseudonymization-dlp.md](pseudonymization-dlp.md) sections 3.1, 3.5, 3.6 and
7, which are normative (summary brought in line with the P0a remediation of
PS-02 to PS-04 by workstream P0A-R-packet). Output that contains surrogate
strings MUST rehydrate only if all of these hold:

- **same namespace, same bindings:** the surrogate was minted in this
  (tenant, project, session) namespace, the mapping is `active`, and the
  request's workload identity, effective user, sink and operation equal the
  mapping's binding set (PS-02);
- **cleared sink:** the sink that will receive the rehydrated value is
  cleared for the original value's class and categories. When the principal
  is an agent that runs tools outside the gateway, its response body is not a
  controlled sink: `rehydrate_to = principal` is allowed for agent principals
  only when their tool calls are routed through the gateway's MCP proxy
  (threat rows P33, G16);
- **not inside a URL:** the surrogate is not inside a URL, link or image
  target, HTML attribute or query string, whatever the sink;
- **exact match:** the match is exact on the minted, tagged surrogate form.
  Format-shaped surrogates are not rehydrated in the MVP (threat rows P34,
  G17). Fuzzy matching (case, spacing, partial copies) is not done in the
  MVP. Misses are left as surrogates and counted in the audit record;
- **authorized now:** restoring is an authorization decision of its own under
  the current policy bundle, identity, kill-switch state and taint, never the
  minting decision reused; a change of the namespace's authorization epoch
  (policy change, kill switch, revocation or expiry, session end, erasure)
  suspends every mapping before more held text is released, and a replica
  that cannot confirm the epoch within the maximum authorization age restores
  nothing (PS-02).

Restoration follows the seven-step typed pipeline of pseudonymization-dlp.md
section 3.5 (PS-03; PR-crypto-design-4; threat row P98): parse into a typed
tree with the renderer's grammar; inspect links, markup and proposed tool
calls; reauthorize each replacement; restore with context-safe encoding into
the node, never by splicing; reparse and compare, reverting any structural
change; final sink authorization and output DLP; release only approved
output. The first release restores only into structured plain-text sinks.

For SSE, the gateway uses the bounded stateful parser and the release
invariant of pseudonymization-dlp.md sections 3.6 and 7.4 (PS-04): a byte
leaves only outside held constructs, past every detector's maximum match
length, final in the typed parse and authorized under the current epoch; any
exceeded limit halts the stream. `buffer-full` is the default for
`confidential` and `restricted` sessions and for every response that may be
rehydrated until the adversarial tests pass. The hold-back adds latency per
stream (section 10).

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
  released.
- **What "confirmed" means (F3).** The write is durable on every copy of the
  store that could be promoted after a failure, and reads are linearizable: a
  read that starts after the confirmation sees the write, whichever copy
  answers. An acknowledgement by a primary alone, with asynchronous
  replication, is not a confirmation. A read from a replica that may lag is
  not used for a decision.
- **After an unclean failover or a restore (F3)**, meaning any event after
  which the store cannot show that it holds every confirmed write, the store
  gets a new incarnation number, set by the operator's procedure or by the
  store's own consensus. A session or floor whose last write carries an older
  incarnation is `restricted` until the session ends and the floor period has
  passed. The gateway never guesses that nothing was lost.
- **A record that is missing after such an event says nothing (P0Ab-5).** A
  principal whose first floor record was written after the backup has no record
  at all after the restore, and would start at `default_class`. So for one whole
  floor period, counted from the start of the new incarnation, every principal
  without a floor record **written in this incarnation** has the floor
  `restricted`, new principals included. A record written in this incarnation in
  that time does not lower it: until the period has passed, the floor is the
  maximum of the record and `restricted`. Afterwards everything that the floor
  could have remembered has expired, and an absent record means "no floor" again.
  The price is stated: after an unclean failover or a restore, principals can
  reach destinations for `restricted` data only, for a floor period (24 hours
  proposed), unless a listed person lowers a floor with the operation below.
- **The incarnation number and its start time are kept outside the store that is
  restored**, like the freshness value of
  [vault-and-ledger.md](vault-and-ledger.md) section 1.3.2. A number inside the
  store would come back with it, and the restore would not be seen. The gateway
  compares the two at start and at each confirmation; a difference, or a value
  that can not be read, counts as an unclean failover that has not been handled:
  deny in enforcing modes.
- **`declassify` is a compare-and-set (F5).** Every taint record has a version
  that rises with each write. A declassification names the version the person
  reviewed and takes effect only if that is still the current version and no
  request of the session is in flight. Otherwise it is refused, and the person
  reviews again. So taint that arrives during the review is never removed
  with it. The operation changes the session it names and nothing else: the
  principal's floor stays, and lowering the floor is a second, separate
  operation, `declassify-floor`, with its own review
  ([data-policy.md](data-policy.md) section 8.1).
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
  section 8 states the taint semantics and refers to this storage rule.

### 4.5 Shared enforcement state (F2, F4)

Taint is not the only state whose loss or age would loosen a decision. The
velocity counters of [data-policy.md](data-policy.md) section 9.1, the replay
cache for user assertions (section 6) and the kill-switch state must also hold
across replicas. Counted per replica, a limit of 200 would be 200 times the
number of replicas, and a stolen assertion could be used once at each. All of
them live in a shared store with the durability and read rules of section 4.4,
which may be the same service as the taint store but has its own keys and
access rights.

| State | Rule before the request is sent | Store unreadable or write not confirmed |
|---|---|---|
| Velocity counters | Atomic reserve: the counter is raised by the request's own amount before the first write, and the request is decided on the value returned. A request that is then not sent gives its reservation back; one whose fate is unknown does not | The limit counts as exceeded (data-policy.md 9.1), so its `on_exceed` applies in enforcing modes |
| `jti` replay cache | Insert-if-absent of the single-use value of section 6, kept until the end of its validity plus the allowed clock skew | Deny: the assertion counts as already used. This holds in every mode, because it is part of authentication |
| Kill-switch state | Read or confirmed within `T_kill` (proposed 10 seconds) and compared again directly before the first write | Deny in every mode once the confirmed state is older than `T_kill` (section 9) |
| Taint, floor | Section 4.4 | Section 4.4 |
| Highest accepted generation of the policy bundle (adv-24) | Compared when a bundle is loaded; a lower generation, or the same one with another hash, is refused (data-policy.md 6.1) | No new bundle is loaded; the maximum staleness of the current one runs |

A key in this store names a principal, a destination or a random token id. It
holds no content. A `jti` value is stored as received only if the issuer
documents it as random; otherwise its SHA-256 with the issuer is stored.
Restoring the store from a backup is an unclean failover as in section 4.4:
counters of the current windows count as exceeded, and assertions issued
before the restore are refused.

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
observed ([data-policy.md](data-policy.md) section 7.3; owner decision). A
**response** member that the model does not know is dropped, never forwarded, and
counted by its place in the model, in every mode and both for streams and whole
responses; an event, content block or choice of an unknown type is a parse
failure (P0Ab-6). Every field that the model does know, numbers, object keys,
log-probabilities, reasoning and error texts included, is inspected or dropped
([pseudonymization-dlp.md](pseudonymization-dlp.md) section 4.2). The gateway MUST NOT forward raw bytes it has not
parsed. It re-serialises from the typed model. Consequences:

- Provider API changes that need a new request field, or that send new types of
  events, break traffic until the gateway adds them; a new response member is
  missing for the client until then. This is the intended fail-closed behaviour. Operators need a fast update path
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

### 5.1 Limits on requests (F45, s1-5; threat row P125)

[pseudonymization-dlp.md](pseudonymization-dlp.md) section 7.4 bounds what the
provider sends. An authenticated client can exhaust a gateway just as well, so
requests have limits too. They are enforced while the bytes are read, before
the whole body is in memory, and in every mode, `observe` included: a request
that takes down a replica takes the enforcement for everyone with it. Starting
values, to measure:

| Limit | Starting value | On exceeding it |
|---|---|---|
| Header section, total; number of header fields | 32 KiB; 100 | Deny, close the connection |
| Body as received | 8 MiB | Deny; the rest is not read |
| `Content-Encoding` | None accepted in W1; later one listed encoding per API, never nested | Deny |
| Body after decoding; ratio while inflating | 8 MiB; 20:1 | Deny |
| JSON nesting depth; elements in one array or object; one string | 64; 10,000; 4 MiB | Deny |
| Messages, parts and tool definitions in one request | 2,000 | Deny |
| Time to receive the headers; the body; to parse | 10 s; 60 s; 2 s of CPU time | Deny, close the connection |
| Requests in flight; memory reserved | 16 and 128 MiB per principal; 512 MiB per replica for request bodies | Deny with a retry hint, before the body is read |

The worst-case memory of a request (its body limit and its decoded limit) is
reserved at admission and given back at the end. A deny here records the limit
by name and no size (threat row P64). An MCP message and an OIDC token have the
same treatment with smaller values (1 MiB and 16 KiB).

## 6. Identity integration

| Caller | Mechanism | Notes |
|---|---|---|
| Service in Kubernetes or a mesh | mTLS with SPIFFE X.509-SVIDs | Trust domain and allowed IDs configured. The gateway validates the SVID chain against the trust bundle. mTLS terminates at the gateway |
| Service on a cloud platform | OIDC workload identity token (JWT) | Issuer, audience and expiry checked. Short lifetime required |
| Batch worker or agent runtime | Either of the above, per worker | Agent frameworks get their own workload identity, never a shared key |
| Human user behind an app | User assertion propagated by the app: a token exchanged for this request (OAuth 2.0 Token Exchange, RFC 8693), or the user's OIDC token together with a DPoP proof for this request (RFC 9449). The user's OIDC token alone is not accepted (r1-10; rules below) | The gateway validates it and records the subject. It never forwards user tokens to providers |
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
  replay cache for user assertions, shared by all replicas (section 4.5).
- **What is single use (r1-10).** An ordinary OIDC token is made for a session.
  It is sent with many requests, and OpenID Connect does not require a `jti` in
  an ID Token. Taken as a single-use assertion it would work once, or, without
  the check, be replayable by whoever sees it. So a user assertion comes in one of
  two forms, and the value named here goes into the replay cache: (a) a token
  exchanged for one request, with the gateway as audience, a lifetime of at most
  a few minutes and a `jti`; the single-use value is that `jti` with the issuer;
  (b) a sender-constrained token (its `cnf` claim names a key) together with a
  DPoP proof of possession made for this request; the single-use value is the
  `jti` of the **proof** with the thumbprint of the key. The gateway checks the
  proof as RFC 9449 section 4.3 says, the method, the URI and the hash of the
  token (`ath`) included. An assertion in any other form, or without such a
  value, is refused. Every retry needs a new one.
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
  P11, G6). The gateway never logs full URLs. The same holds for every part
  that carries the `credentials` category from a source binding or a credential
  detector (s1-12): it is denied in every mode, and no transform turns the
  deny into an allow ([data-policy.md](data-policy.md) section 4.4).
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
body or the query string, or a part with the `credentials` category (section 7;
PR-arch-5, s1-12); a request beyond a limit of section 5.1; an active kill
switch; kill-switch state older than `T_kill` or unreadable (section 4.5; F2).
The last one replaces the earlier rule, which denied only destinations last
known as killed: a replica cut off before a switch was set does not know that
it was set, so only the age of its knowledge can stop it.

In the two enforcing modes, each of these is also a deny: classifier error or
timeout, or a detector that did not run to its end (section 4.1; P0Ab-10); a
flow whose lowering of the class is not honoured
([data-policy.md](data-policy.md) section 5.3, P0Ab-1); a transform or reroute failure;
policy bundle missing, invalid, of a lower generation than one already
accepted (adv-24), or older than its maximum staleness; vault or
secret manager unavailable; destination identity drift; audit spool full;
an unreadable taint store, or a gateway-minted session with no taint record,
which is classified `restricted` (section 4.4; PR-arch-1); an incarnation of the
taint store that does not agree with its value outside the store (P0Ab-5); a principal that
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
| Added latency with an ML classifier | Bounded by a per-scope timeout (for example 100 ms); timeout -> deny in enforcing modes (section 4.1). The timeout is therefore part of the availability of the scope |
| Time to first token, streaming | Added hold-back no more than the longest suffix that could start a live surrogate (bounded by the longest live surrogate), plus the DLP window of [pseudonymization-dlp.md](pseudonymization-dlp.md) section 7 |
| Gateway availability | Run at least N+1 replicas per zone; the shared mutable state on the request path is the taint store (section 4.4) and the shared enforcement state (section 4.5); the session table is per replica |
| Shared enforcement state | Counters, `jti` cache and kill-switch state (section 4.5), replicated like the taint store. Unavailable -> authentication by user assertion fails, limits count as exceeded, and after `T_kill` every request is denied |
| Taint store | Shared by the replicas, itself replicated; read before classification and written before release. Unavailable -> deny in enforcing modes (section 9). Latency to measure with the other budgets |
| Session table | In memory, per replica; session affinity required for rehydration. Replica loss drops surrogates, so rehydration fails closed (surrogates stay in output) |
| Policy bundle | Effective policy pinned by SHA-256 (signatures later, G-CRYPTO), with a generation that only rises (adv-24; [data-policy.md](data-policy.md) section 6.1), cached locally, maximum staleness configured per scope |
| Audit | Intent records acknowledged by a store that outlives the replica ([vault-and-ledger.md](vault-and-ledger.md) section 2.2.1; F10); shipping to other systems is asynchronous; store full or unreachable -> deny in enforcing modes. Its write latency is part of the budgets above |
| Vault / secret manager | Cached credentials with a short bounded lifetime so a brief outage does not stop traffic |

## 11. Hybrid post-quantum TLS on every leg

Revised 2026-12-13 (workstream P0A-R-tls) to answer findings TLS-01 to TLS-04
of the P0a design review input
([p0a-owner-design-review-2026-12-13.md](../review/p0a-owner-design-review-2026-12-13.md)
section 1). Every rule below is a proposal, awaiting human review; the
remediation matrix ([P0A_REMEDIATION_MATRIX.md](../review/P0A_REMEDIATION_MATRIX.md),
section "TLS") records the evidence, the acceptance test and the open
assumptions of each finding, and its standards table records which standard
sections and library versions were checked against primary sources on
2026-12-13. The group list, the strict profile and the resumption rules are
G-CRYPTO (proposal, not approved); the certificate verifier, the connection
state machine and the pool are G-SEC. This section is design text: no gateway
code exists, and nothing here changes `aegisq-probe`.

The gateway uses rustls with the aws-lc-rs provider and offers only key
exchange groups that rustls ships. AegisQ never builds a group, a combiner or
a key schedule by hand (PLAN_1.0 "Never"). Versions checked for this text:
rustls 0.23.48 and aws-lc-rs 1.19.0, the versions in this workspace's
`Cargo.lock`. The gateway repository pins its own versions, and the G-CRYPTO
item for W1-14 re-checks every library statement below against the pinned
version.

### 11.1 Legs

| Leg | Who controls both ends | Behaviour |
|---|---|---|
| Client -> gateway | The organisation | Hybrid can be required. Policy can reject classical-only clients per scope |
| Gateway -> provider | The provider controls the server | Hybrid only if the provider supports it. Policy per destination: a `strict-hybrid` or `prefer-hybrid` profile (11.3). Posture recorded per connection (11.9) |
| Gateway -> its own dependencies: KMS, secret manager, ledger storage, taint store, policy service, MCP servers, kill-switch channel, SIEM export | The organisation or the service's operator | Each outbound leg is a destination with its own profile and trust roots in policy, and a posture record per connection. These legs carry credentials, policy and audit data and need the same protection as the provider leg (threat rows P58, G21) |

### 11.2 Two TLS stacks: discovery and authenticated (TLS-01)

`aegisq probe` is a read-only discovery tool. Its verifier `RecordOnly`
(`crates/aegisq-probe/src/tls.rs`, from line 95) records the server's
certificate chain without validating it: `verify_server_cert` returns
`ServerCertVerified::assertion()` (line 108) and is installed through the
builder's `.dangerous().with_custom_certificate_verifier(..)` (from line 145;
line numbers of 2026-12-24). It still checks the handshake signature against the presented
certificate, and the probe writes no application data (it sends
`close_notify` after the handshake). That is correct for discovery and never
acceptable for the gateway, which sends credentials, prompts and artifacts.
The probe stays as it is.

Requirements for W1-10 (gateway core), each with a check the gateway's CI
runs:

1. **Separate crates.** The gateway repository MUST NOT depend on
   `aegisq-probe`, directly or transitively. `aegisq_probe::tls::handshake`
   is public and builds the record-only configuration internally, so
   visibility inside the probe crate is not a barrier; only the absence of the
   dependency is. Check: a `cargo-deny` `bans.deny` entry for `aegisq-probe`
   in the gateway repository, and a CI step that fails if
   `cargo tree -i aegisq-probe` finds it, with all features, all targets and
   all kinds of dependency (normal, build and dev) switched on. Without these
   options an optional or platform-specific dependency is not seen (F44).
2. **One constructor.** Exactly one module of the gateway (proposed name
   `tls::authenticated`) builds a rustls `ClientConfig`, and one other
   (`tls::inbound`) the `ServerConfig` (11.5). The first exposes a newtype
   (proposed `AuthenticatedClientConfig`) with private fields, built only from
   a `TrustRoots` value (a pinned web PKI root bundle or customer-configured
   roots) and a leg profile (11.3). No gateway API accepts a
   `ServerCertVerifier`, a `ClientConfig` or a closure that could carry one.
3. **No dangerous API.** rustls exposes `dangerous()` both on the config
   builder (the probe's path) and on `ClientConfig` itself, taking `&mut self`,
   so a type wrapper alone cannot stop a later edit from swapping the
   verifier. The gateway's `clippy.toml` lists both methods under
   `disallowed-methods` and, under `disallowed-types`, the types of
   `rustls::client::danger` and `rustls::server::danger` and
   `DangerousClientConfig` (F44: a call through a fully qualified path or a
   type alias passes the check on methods alone). The gateway crates are
   `#![forbid(unsafe_code)]`, and a source test fails on any occurrence of
   `dangerous(`, `DangerousClientConfig`, `ServerCertVerified`,
   `ClientCertVerified`, `ServerCertVerifier`, `ClientCertVerifier`,
   `danger_accept_invalid` (the prefix of the switches in common HTTP
   clients), `set_verify` or `SslVerifyMode::NONE` outside a test-only module
   that builds no gateway configuration. These checks find mistakes; they do
   not stop an author who wants to pass them. Item 7 tests the behaviour.
4. **What is verified.** rustls' WebPKI server verifier
   (`WebPkiServerVerifier`) with: path validation to the configured roots
   (RFC 5280 section 6); the DNS-ID of the destination's exact host
   (RFC 9525 sections 6.2 and 6.3), never a pattern from policy; validity at
   the current time; the provider's signature schemes. Revocation: CRLs where
   the customer supplies them, with unknown status treated as an error (the
   rustls default) and expired CRLs as errors on **every** profile (s1-10).
   The second is not the default: rustls 0.23.48 sets
   `ExpirationPolicy::Ignore` (`src/webpki/server_verifier.rs` line 44,
   `client_verifier.rs` line 50), so the constructor calls
   `enforce_revocation_expiration()` wherever CRLs are configured, on client
   and server configurations alike. With the default, an attacker who blocks
   the CRL download keeps a revoked certificate valid without limit.
   OCSP is not checked by this verifier as far as its documentation says;
   that is a residual (matrix, TLS-01 assumptions). An SPKI pin, where policy
   sets one, is checked in addition to path validation, never instead of it.
5. **Roots.** Per leg, either a web PKI root bundle pinned by version or
   customer roots for internal legs. There is no "accept any certificate"
   option, in any mode, `observe` included: sending a brokered credential to
   an unauthenticated server is never an observation.
6. **Authentication before content.** No credential, prompt, tool argument
   or artifact byte is written before the connection reaches `Verified` in
   the state machine of 11.8.
7. **Every client library (F44, s1-2; threat row P128).** The rules above bind
   only code that uses the constructor. SDKs for a KMS, a secret manager or a
   cloud store, HTTP and gRPC clients and database drivers bring their own TLS
   set-up. Each outbound leg of 11.1 therefore either receives the
   configuration of item 2 through the library's supported hook, or is on a
   reviewed exception list in the gateway repository: library, version, TLS
   stack, trust roots, how the group policy and the posture record are met,
   the reviewer, an end date. A leg that is on neither does not start. No
   second TLS stack is linked without an entry. For every leg and every
   library, a behavioural test runs against a server with a wrong name, an
   untrusted root and an expired certificate, and checks that no application
   byte arrives.

### 11.3 Strict TLS 1.3 profiles and group offering (TLS-02, TLS-03)

Two profiles, named per destination and per own leg:

| Parameter | `strict-hybrid` | `prefer-hybrid` |
|---|---|---|
| Protocol versions | TLS 1.3 only | TLS 1.3; TLS 1.2 only if the leg's policy sets a minimum of 1.2 |
| Groups in `supported_groups` and `key_share` | Approved hybrid groups only. Proposal: `X25519MLKEM768` (RFC 10024 section 7.1, codepoint 0x11EC); `SecP256r1MLKEM768` (section 7.2) only if the G-CRYPTO reviewer adds it. No classical group is offered | Approved hybrid groups first, then classical groups from an explicit list (X25519, P-256). Never the provider's default list unpinned |
| Accepted negotiated group | One of the offered hybrid groups | Any offered group; a classical result is recorded as `prefer-unmet` |
| Classical fallback | Never. A failed handshake is not retried with other groups | Not a retry: classical groups are in the same ClientHello |
| Resumption | Disabled (`Resumption::disabled()`) | Disabled in W1 (11.5) |
| Session tickets | None requested (`send_ticket_request` unset); tickets the server sends are not stored because resumption is disabled | Same |
| 0-RTT (early data) | Disabled (`enable_early_data = false`, which is the rustls default; the constructor sets it explicitly and a test asserts it) | Disabled |
| Certificate verification | 11.2 item 4, revocation errors fatal | 11.2 item 4 |

Offering only hybrid groups is what makes TLS-03 hold on the wire: a server
that supports no offered group fails the handshake (no HelloRetryRequest can
select a group the client never listed), so no classical session ever exists
to be inspected afterwards. The post-handshake check in 11.4 still runs, as
defence against a configuration error. Whether rustls with a hybrid-only
group list sends any classical key share is an unresolved assumption with its
own test (matrix, TLS-03): the ClientHello of a `strict-hybrid` leg is
captured and must list only approved groups in `supported_groups` and
`key_share`.

### 11.4 No application byte before authentication and group checks (TLS-03)

rustls buffers plaintext written while the handshake is still running and
sends it as soon as the handshake completes (documentation of
`CommonState::is_handshaking`, rustls 0.23.48). A gateway that wrote a
request early would therefore send it before its own group check ran. The
rule:

- The gateway's connection type exposes no writer until the state machine is
  in `Verified`. The HTTP client layer receives a stream only from
  `Verified`; credential injection (4.1 step 7) produces a request object that
  can only be serialised into a `Verified` connection.
- `Verified` requires, after the handshake completed: the verifier accepted
  the chain (11.2); `protocol_version()` is allowed by the profile;
  `handshake_kind()` is `Full` or `FullWithHelloRetryRequest` (any `Resumed`
  is an internal error while resumption is disabled); and
  `negotiated_key_exchange_group()` is in the profile's accepted list.
- Any failed check closes the connection with an alert or `close_notify` and
  writes nothing else.

The acceptance test runs against a classical-only server and against a
hybrid server with an invalid certificate, each recording every byte after
the handshake: it receives zero application-data bytes, and neither a prompt
canary nor a credential canary appears in its capture.

### 11.5 Resumption, tickets and 0-RTT (TLS-02)

This corrects the earlier text, which said a resumed session "inherits the
key-exchange strength of the original full handshake". That is not precise:
in `psk_ke` mode the server supplies no key share, so no fresh key exchange
happens; in `psk_dhe_ke` mode client and server run a fresh key exchange in a
named group (RFC 9846 section 4.3.9). The protection of a resumed connection
then depends on the original handshake, the ticket's protection by the server
and, for `psk_dhe_ke`, the fresh group. These are separate properties.

W1 decision (proposal): resumption, ticket storage and 0-RTT are disabled on
every gateway leg, `strict-hybrid` and `prefer-hybrid` alike. 0-RTT data can be
replayed (RFC 9846 sections 2.3 and 8), and a replayed provider call is a
second charge and a second disclosure.

**The server side needs its own settings (F14).** `Resumption::disabled()` is a
setting of the client. On the client -> gateway leg the gateway is the server,
and a rustls 0.23.48 `ServerConfig` starts with a session cache of 256 entries
and sends two TLS 1.3 tickets (`src/server/builder.rs` lines 113 and 123). A
resumed session takes the client certificate chain from the stored session
(`src/server/tls13.rs` line 375) and does not verify it again, so a client whose
certificate was revoked or whose trust root was removed would get in. The
inbound constructor therefore sets, and a test asserts: `session_storage` to
`NoServerSessionStorage`; `send_tls13_tickets` to 0; no ticketer
(`NeverProducesTickets`); `max_early_data_size` to 0; `send_half_rtt_data` to
false; TLS versions and groups from the leg's profile, in the server's own
order; and, where the leg uses mTLS, a WebPKI client verifier with the
configured roots, revocation errors fatal and expired CRLs as errors. Resumed
handshakes on an inbound connection are an internal error, as on the outbound
side.

Resumption may be proposed later only
after a separate lifecycle review (G-CRYPTO), and then only with:

- `psk_dhe_ke` only, and the fresh negotiated group checked against the
  current profile exactly as for a full handshake;
- the posture record keeping the original handshake's group, whether a fresh
  hybrid key agreement occurred, the ticket age and the current policy
  decision;
- ticket stores partitioned exactly as the pool (11.6). rustls documents that
  a `Resumption` store shared between configurations whose verifiers differ
  can let a session from a less strictly validated configuration resume under
  a stricter one; the gateway never shares a store across partitions;
- tickets dropped on every invalidation event of 11.6.

### 11.6 Connection pools: partitions and invalidation (TLS-02)

A pooled connection is reused only for requests with the same partition key:

- leg and destination ID, exact host, port and SNI name;
- trust-root set ID and leg profile ID;
- the SHA-256 of the policy bundle in force when the connection was verified;
- credential context: tenant, credential reference and version, and the
  principal scope where the credential is per principal;
- the client certificate identity, on legs that use mTLS.

Connections are never shared across partition keys, so a connection
authorised under one tenant's credential or one policy version never carries
another's request.

Invalidation events: a new policy bundle that changes the destination, its
leg or its profile; a kill-switch set; a credential rotation or revocation; a
change of the destination's pin or trust roots; a new CRL for the leg; the end
of the peer certificate's validity (s1-11). On each, every affected pool
entry becomes `Stale`. Each request also compares the connection's recorded
partition key with the replica's own current one before writing. That catches
an entry the replica forgot to mark. It does **not** catch a broadcast the
replica never received, because then its own key is old as well (F2). What
bounds that case is the age rule: a replica that has not confirmed the policy
bundle, the kill-switch state and the invalidation generation within their
maximum ages (section 4.5; [vault-and-ledger.md](vault-and-ledger.md) section
1.6.1) stops writing.

**In-flight requests (normative for every document; F38).** A kill-switch set
aborts them, and so does the emergency revocation of the credential they
carry. On any other event, a request already being written finishes only if
the connection still satisfies the new policy, and is aborted otherwise; a
credential rotation alone lets it finish. The design does not promise that
every replica stops at the same instant (review finding VK-06 makes the same
point for caches).

Connections also have a maximum age and idle time, set per leg. The maximum
age ends at the latest at the `notAfter` of the peer's leaf certificate and, on
legs with CRLs, at the next CRL refresh, after which the chain is verified in a
new handshake. The same limits apply to inbound mTLS connections, whose client
certificate would otherwise be checked once and trusted as long as the
connection stays open.

### 11.7 Downgrade and failure semantics

Downgrade protection on a TLS 1.3 connection rests on the handshake
transcript, authenticated by the server's classical signature in
CertificateVerify and by Finished (RFC 9846 sections 4.5.2 and 4.5.3), and on
the downgrade sentinel in the ServerHello random (RFC 9846 section 4.2.3). That is
enough against today's active attackers; hybrid key exchange is aimed at
recorded traffic decrypted later. That rustls 0.23.48 enforces the sentinel is
confirmed in its source for the client role: `src/client/tls12.rs` lines 62 to
66 reject the TLS 1.2 sentinel when TLS 1.3 is enabled. The G-CRYPTO item
repeats the check for the pinned version (matrix, TLS-03).

Failure semantics:

- A handshake failure, a certificate failure or a group or version outside
  the profile denies the request. The gateway never reconnects to the same
  destination with a weaker profile. A transport error before the handshake
  completed may be retried with the same profile, a bounded number of times.
- Certificate failures deny in every mode, `observe` included (11.2 item 5).
- A `strict-hybrid` group failure denies in every mode as well (proposal; the
  owner may decide otherwise for `observe`, section 15 decision 14). A
  `prefer-hybrid` classical outcome is recorded and is not a failure.
- The request's decision record names the failure class; the posture record
  (11.9) names the connection. Neither holds request content.

### 11.8 TLS connection state machine

The audit intent record that review finding LD-02 asks for, before egress, is
specified in [vault-and-ledger.md](vault-and-ledger.md) section 2.2.1
(section 4.1 step 7a); in this machine it sits
between `Verified` and the first write of a request, and a failure to write it
denies the request without writing to the connection.

```
 Idle ──acquire(partition key)──► PoolLookup
 PoolLookup ──usable Verified connection──► Verified
 PoolLookup ──none──► Connecting ──TCP up──► Handshaking
 Handshaking ──handshake complete──► Checking
 Checking ──all checks of 11.4 pass──► Verified
 Verified ──request (partition key still current)──► InUse
 InUse ──response complete and connection clean──► Pooled
 InUse ──any failure or doubt──► Failed(class) ──► Closed   (never Pooled)
 Pooled ──request with the same partition key, checks repeated──► Verified
 Pooled ──peer closes, idle or maximum age──► Closed
 Verified / InUse / Pooled ──invalidation event (11.6)──► Stale
 Stale ──in-flight request finished or aborted──► Closed
 Connecting / Handshaking / Checking ──any failure──► Failed(class) ──► Closed
```

**When a connection may go back to the pool (F32, s1-6; threat row P129).**
Only when the request was written completely, the response was read to its
framed end and parsed without error, no unread byte is left in any buffer, and
neither side asked to close. Everything else ends in `Failed` and then
`Closed`: a reset, a time-out, a TLS alert, an end of stream without
`close_notify`, a client that cancelled, a response halted by inspection, a
framing error, extra bytes after the response. Otherwise the rest of one
principal's response is read as the start of another's. W1 speaks HTTP/1.1
only on outbound legs, with no pipelining. HTTP/2 needs its own rules first:
the partition key per connection, the reset of one stream apart from the
failure of the connection, and flow-control limits per stream.

| State | Writer exposed | Leaves on | Failure classes | On failure |
|---|---|---|---|---|
| `Idle` | No | A request asks for a connection | none | none |
| `PoolLookup` | No | A usable entry, or none | `policy_changed`, `expired` (the entry fails the checks) | Entry moves to `Stale`; go on to `Connecting` |
| `Connecting` | No | TCP connected | `unreachable`, `timeout` | Bounded retry with the same profile, then deny |
| `Handshaking` | No | Handshake complete | `handshake_alert`, `no_common_group`, `cert_untrusted`, `cert_hostname`, `cert_expired`, `cert_revoked`, `revocation_unknown`, `timeout` | Close, deny, no retry with another profile |
| `Checking` | No | All checks pass | `version_not_allowed`, `group_not_approved`, `unexpected_resumption`, `pin_mismatch` | Close with an alert, deny |
| `Verified` | Yes, to the HTTP layer only | Request, invalidation, max age or idle | `policy_changed` (partition key differs) | Do not write; move to `Stale`; acquire a new connection |
| `InUse` | Yes | Response complete, failure, invalidation | `kill_switch`, `policy_changed`, `credential_revoked`: 11.6 in-flight rule. `reset`, `timeout`, `alert`, `truncated`, `cancelled`, `halted`, `framing`, `unread_bytes` | `Failed`; the outcome record names the class; no automatic retry once a byte was written |
| `Pooled` | No | Request, invalidation, maximum age or idle time, peer closes | `peer_closed`, `unexpected_bytes` | Close; never reused after a byte arrived while idle |
| `Stale` | No new writes | In-flight request done | none | Close |
| `Failed` | No | Always to `Closed` | The class that led here | Close; the entry never returns to the pool; the request is denied, or recorded as `upstream-error`, `halted` or `cancelled` |

Every transition into `Verified` emits the posture record of 11.9 once per
connection; every `Failed` emits a posture record with the failure class and
no chain beyond what the verifier saw.

### 11.9 Per-leg posture records (TLS-04)

One record per actual connection on every leg (client, provider, KMS, secret
manager, MCP servers, policy service, ledger storage, taint store, kill-switch
channel, SIEM export), referenced by ID from the decision records that used
it:

| Field | Content |
|---|---|
| `connection_id` | Random ID of this connection |
| `leg`, `destination_id`, `host`, `port`, `sni` | Which leg and which configured destination |
| `profile`, `profile_met` | `strict-hybrid` or `prefer-hybrid`; true, or the failure class |
| `protocol_version`, `cipher_suite` | As negotiated |
| `group`, `hybrid` | Negotiated group name; `hybrid`, `classical` or `none` (failed before negotiation) |
| `handshake_kind` | `full`, `full_with_hrr` (resumption is disabled in W1) |
| `leaf_spki_sha256`, `issuer` | Of the verified leaf; never a private key, never a credential |
| `trust_roots_id`, `verifier_outcome` | Which root set; `verified` or the certificate failure class |
| `tls_library` | rustls and aws-lc-rs versions |
| `policy_bundle_sha256`, `partition_id` | The policy the connection was verified under; an opaque partition ID (no credential reference in clear) |
| `time` | Handshake completion time |

The record holds no request or response content, no credential and no
credential hash.

### 11.10 What hybrid TLS protects, and what it does not (TLS-04)

What it protects: the confidentiality of the key exchange on each leg against
later decryption of recorded traffic by a future quantum computer, on legs
where a hybrid group was negotiated.

What it does not protect:

- Authentication. Certificates and signatures stay classical.
- Plaintext at the gateway. The gateway terminates TLS and sees everything.
- Plaintext at the provider during inference, and whatever the provider
  stores or logs.
- Plaintext wherever TLS terminates in front of the gateway (a load balancer)
  or at the provider's edge.
- Data in other paths that do not pass the gateway.

Hybrid transport is per leg, not end to end. User interfaces, reports,
marketing text and audit reports state the posture of each leg separately
and never describe a request as end-to-end protected or post-quantum secure
because one leg was hybrid.

### 11.11 Acceptance tests for W1-10 and W1-14

These are the tests the matrix attaches to TLS-01 to TLS-04; W1-10 and W1-14
build them.

1. Wrong hostname, untrusted root, expired certificate and (with a supplied
   CRL) revoked certificate are each rejected, in every mode, on every leg and
   through every client library in use. An expired CRL is an error on every
   profile. Negative controls: a verifier with rustls' default expiration
   policy accepts the expired CRL; an SDK client with its own TLS set-up is
   found by the leg inventory.
2. The gateway's source and dependency checks of 11.2 items 1 and 3 fail on a
   planted `aegisq-probe` dependency (also behind a feature, a target and as a
   build dependency), on a planted `dangerous()` call, and on the same call
   through a qualified path or an alias (negative controls).
3. A `strict-hybrid` leg against a classical-only server is denied and the
   server captures zero application-data bytes, no prompt canary and no
   credential canary.
4. The ClientHello of a `strict-hybrid` leg lists only approved groups.
5. With resumption disabled, a second connection to the same server performs
   a full handshake; a server that offers a ticket does not cause a resumed
   handshake; early data is never sent. On the inbound leg, a client that
   keeps tickets and session ids gets no ticket and no resumption, and a client
   whose certificate was revoked between two connections is refused at the
   second. Negative control: a `ServerConfig` with the rustls defaults issues
   tickets and accepts that client.
6. A policy change that tightens a destination's profile makes the next
   request on a pooled connection open a new connection, and a request under
   another tenant's credential never reuses a pooled connection. A connection
   after a reset, a time-out, a cancel, a halted stream, a missing
   `close_notify` or left-over bytes is never reused; a new CRL or the end of
   the leaf certificate retires it. Negative control: a pool that takes every
   connection back delivers the rest of a cancelled response to the next
   principal.
7. Every connection on every leg produces exactly one posture record, and a
   canary run shows no credential or content in it.
8. An interop matrix like PLAN_1.0 workstream 04-06 for each leg's profile.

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
3. Confirm that unknown API fields in requests are rejected in every mode
   (sections 5 and 9; decision 9 says the same) and unknown response members are
   dropped, accepting breakage when providers change APIs.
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
14. Confirm that a `strict-hybrid` TLS leg denies a non-hybrid result in
    every mode, `observe` included (section 11.7; the default proposed by
    P0A-R-tls), or allow `observe` scopes to record it instead.
15. Confirm the maximum ages and limits of sections 4.5 and 5.1 (`T_kill`
    10 seconds: a kill-switch outage longer than that stops all traffic, in
    every mode), and whether lifting a kill switch needs two people
    ([data-policy.md](data-policy.md) section 9.2; proposed: yes).
16. Confirm that after an unclean failover or a restore of the taint store every
    principal is `restricted` for one floor period (section 4.4, P0Ab-5).
17. Confirm the two accepted forms of a user assertion (section 6, r1-10).
    Applications that can only pass on a user's session token have to add a token
    exchange first.

## 16. Review gates

G-CRYPTO (proposal, not approved) items:

- Hybrid TLS group list and preference order on both legs, and the
  `require` policy for provider legs.
- Audit ledger: keyed tags (HMAC under a ledger key, or salted tags), hash
  chaining with domain separation, anchoring, checkpoint signing, and ledger
  key custody ([vault-and-ledger.md](vault-and-ledger.md) C10 to C13).
- Signing and verification of policy bundles (deferred; SHA-256 pinning
  until then).
- The `strict-hybrid` and `prefer-hybrid` profiles, the approved hybrid group
  list, and the W1 rule that resumption, tickets and 0-RTT are disabled
  (section 11.3 to 11.5); any later proposal to enable resumption.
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
- The gateway's authenticated TLS stack: the single config constructor, the
  ban on the probe crate and on rustls' dangerous API, the connection state
  machine, pool partitions and invalidation (section 11.2, 11.6, 11.8).
- Provider-executed feature allow-lists per API version.
- MCP tool-definition pinning, shadowing refusal and no token passthrough.
- Kill-switch control channel, state persistence and maximum confirmed age.
- Shared enforcement state (section 4.5): atomic counters, the `jti` cache, the
  behaviour after a failover or restore.
- Request limits (section 5.1), enforced while reading.
- The inbound TLS constructor and the exception list for client libraries that
  bring their own TLS set-up (section 11.2 item 7, 11.5).
- Taint store: read before classification, write before release, merge by
  maximum, deny when unreadable, the representation of session IDs in it, its
  incarnation outside the restored store and the floor period after a restore.
- The generation of the policy bundle and where its highest value is kept.
- Pinning and inspection of the free text of an MCP server's `initialize` answer.
- Principal registration of user-assertion requirements and the deny
  before credential selection.
- Egress canary network behaviour.
- AIBOM detectors that recognise API key patterns (value never recorded).
- Audit spool and export.
