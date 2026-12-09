# Threat model: privacy infrastructure (gateway, policy, vault, ledger, AIBOM)

Status: **UNREVIEWED design proposal (P0a)**. Nothing in this document is built. Date: 2026-12-08. It changes no code, schema or existing document. It is the threat model for the designs in this round:

- [privacy-architecture.md](privacy-architecture.md) (cited as ARCH)
- [data-policy.md](data-policy.md) (POLICY)
- [pseudonymization-dlp.md](pseudonymization-dlp.md) (DLP)
- [vault-and-ledger.md](vault-and-ledger.md) (VAULT for part 1, LEDGER for part 2)
- [aibom.md](aibom.md) (AIBOM)

[THREAT_MODEL.md](../THREAT_MODEL.md) covers the 1.0 tool (`scan`, `probe`, `bench`, `diff`, `policy check`) with rows T1 to T35. This document uses **P-rows** (P1, P2, ...) so the numbers never clash. When a feature is built, its P-rows MUST be carried into THREAT_MODEL.md (or into the gateway repository's own threat model) as T-rows in the same commit as the feature, as [REVIEW_GATES.md](../REVIEW_GATES.md) requires for G-SEC items. The sibling drafts now refer to the P-rows here instead of proposing their own T-numbers, so two documents never hand out the same T-number.

Every cryptographic construction named below is **G-CRYPTO (proposal, not approved)**. Every security-sensitive parser or enforcement path is **G-SEC**. A mitigation that names one of them does not exist until its gate is passed.

The section "Gaps this review found in the drafts" lists the places where a mitigation in this table depends on a change to a draft. The synthesis pass of 2026-12-08 applied every gap (G1 to G40) and resolved every inconsistency (X1 to X12) in the drafts; the Status column records how. Rows P82 to P93 were added in that pass from the cryptographic review. References in the rows to a gap or an inconsistency now point to the changed draft section. P88 is not used: the synthesis pass skipped the number, and it stays unassigned so that no citation of it can point at an unrelated row.

Revised 2026-12-09 to answer the confirmed architecture (PR-arch) and cryptographic-design (PR-crypto-design) findings of the W1 AI-assisted pre-review ([w1-ai-prereview.md](../review/w1-ai-prereview.md)). Rows P94 to P100 and gaps G41 to G50 are new, rows P4, P9, P11, P29, P37, P46, P63, P64, P65 and P69 are corrected, and the section "Answers to the W1 pre-review" maps each finding to its answer. Every answer is a proposal pending P0a. For cryptographic items it records the concern and a proposed direction for the human cryptographic reviewer and decides nothing; the pre-review is not a human review.

## Scope and deployment assumptions

In scope: the AI gateway (`aegisq-gateway`), the data-in-use policy and its CLI (`policy lint`, `resolve`, `test`), the vault (`aegisq-vault`), the audit ledger and `ledger verify`, and AIBOM discovery in `aegisq scan --ai`.

The rows assume:

1. **The gateway is deployed and operated by the customer**, in the customer's own accounts. This document does not model a gateway hosted by AegisQ for many organisations. PLAN_1.0 lists "a hosted Studio or any service that stores organisations' weakness maps" under "Never"; a hosted multi-tenant gateway would hold exactly that (ledgers, AIBOM feeds, live plaintext) and needs its own threat model and an owner decision.
2. **Network egress controls exist outside AegisQ** (ARCH section 8). Where they do not, every enforcement claim below reduces to "policy on traffic that chose to use the gateway".
3. **Workloads hold no provider credentials** (ARCH section 7).
4. **P0b** (independent implementation and crypto audit) happens before any production customer data passes the gateway.

## Assets

| Asset | Why it matters |
|---|---|
| Prompts, completions, attachments, tool arguments and tool results in flight | The data the whole programme protects. The gateway sees all of it in plaintext |
| Session tables (original value to surrogate mappings) | Every live pseudonymized value, in one place, in gateway memory |
| Provider API keys and MCP tool credentials | Let anyone spend the organisation's quota, read provider-side stored data, and bypass the gateway entirely |
| Gateway client identity material (trust bundles, OIDC issuer config) | Decides who is a principal |
| Effective policy and its SHA-256 pin; waivers; kill-switch state | Decide what is allowed. Tampering silently loosens enforcement |
| Destination records (hosts, TLS names, pins, declared attributes) | Decide where data may go |
| Vault keys: CMK references, wrapped DEKs, ledger tag keys, checkpoint signing keys, PQ recipient private keys | Compromise exposes stored secrets, ledger contents or envelopes; loss destroys data |
| Envelope-encrypted objects (datasets, model weights, vector snapshots, backups) | Long-lived data; the main harvest-now-decrypt-later target at rest |
| Audit ledger records, checkpoints and anchors | Evidence of what the control point decided. Contain identities and metadata, which can be personal data |
| Vector stores, chunks and embeddings | Derived from source documents; embeddings are partly invertible |
| AIBOM reports and the inventory feed | A map of AI use and of where credentials were found. Sensitive like the CBOM |
| Fixtures, decision baselines and the DLP corpus | Decide whether a CI gate passes; must never contain real data or secrets |

## Trust boundaries

1. **Clients of the gateway (workloads, agents, user apps) are untrusted** until authenticated, and remain untrusted as to content: an authenticated agent may be compromised or prompt-injected.
2. **Model output is untrusted input.** It is attacker-influenced through prompt injection, retrieved documents and tool results.
3. **AI providers are outside the organisation.** They are trusted only to the extent of a contract. Everything they send is parsed as hostile input. Their retention, training and region promises are declarations, never measurements.
4. **MCP servers and tools are untrusted**: their descriptions, schemas, results and server-initiated requests. Approval of a tool is configuration, not trust in what it returns.
5. **Policy files are configuration that decides enforcement.** They are parsed as untrusted input (like rule files today, boundary 7 of THREAT_MODEL.md). A project file is written by the party the org policy restricts.
6. **Label asserters and connectors are partially trusted**: they may raise a class, never lower it.
7. **The gateway host is trusted for confidentiality of everything in flight.** It cannot protect anything from itself. This is the largest concentration of risk in the design.
8. **The vault is trusted to hold secrets; the customer's KMS or HSM is trusted for root keys**, and KMS key-policy administrators are a trust anchor.
9. **The ledger writer is trusted to log truthfully until a record is anchored.** Verifiers (`ledger verify`) trust only allowed-signers files and anchors they are given.
10. **Hardware vendors' attestation roots (Intel, AMD, NVIDIA) would be trusted** for P2 attestation. AegisQ does not control them.
11. **Scanned repositories remain untrusted** for AIBOM, as for every scan (THREAT_MODEL.md boundary 1).

## Adversaries

| ID | Adversary | Capabilities assumed | Goal |
|---|---|---|---|
| ADV-AGENT | Malicious or compromised agent or workload | Holds a valid workload identity; chooses request content, headers, session ids and timing; may have network access the deployment forgot to close | Send data to a destination the policy denies; obtain credentials; shed taint |
| ADV-INJECT | Prompt-injection author | Controls text that reaches the model: a web page, an email, a document in a RAG index, a tool result. Cannot authenticate to the gateway | Make the model exfiltrate data through output, links, images or tool calls; trigger rehydration into the wrong sink |
| ADV-PROVIDER | Curious or compromised AI provider | Sees every byte sent to it; controls responses (content, headers, redirects, model ids); may retain, train on or move data contrary to contract | Read and keep plaintext; steer the gateway through crafted responses |
| ADV-TOOL | Malicious or compromised MCP server or tool | Controls tool descriptions, schemas and results; may change them after approval | Inject instructions; receive data it is not cleared for; harvest forwarded credentials |
| ADV-HOST | Attacker with code execution or memory access on the gateway host | Reads process memory, files, environment; may alter the binary or config | Read all in-flight plaintext, session tables and cached credentials; forge ledger records |
| ADV-INSIDER | Insider operator or project owner | Can edit project policy, raise or lower modes through review, operate the kill switch, read logs; a gateway admin may change destinations | Loosen policy quietly; read data through operational tooling; hide traces |
| ADV-NET | Network attacker, including harvest-now-decrypt-later | Records traffic today for later decryption by a quantum computer; may be active on some paths (DNS, BGP, a middlebox) | Decrypt recorded sessions later; redirect traffic; downgrade TLS |
| ADV-REPO | Author of a scanned repository or pull request (AIBOM) | Controls files that `scan --ai` reads, and may edit the rule file in the same pull request | Hide AI use or a key; make the report leak a key; crash the scanner |

## Threats and mitigations

Columns: **Relies on** names the design section that carries the mitigation. **Residual** is what remains after the mitigation works as designed.

### Egress and bypass

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P1 | A workload calls a provider directly, skipping the gateway | ADV-AGENT, ADV-INSIDER | No provider keys on workloads; default-deny egress enforced outside AegisQ (Kubernetes NetworkPolicy or a mesh egress gateway, cloud egress firewall or NAT, DNS resolver policy); AIBOM CI gate on provider hosts, default-route SDK clients and keys; egress canary (G-SEC); provider usage reconciled against gateway counts | ARCH 7, 8; AIBOM 6, 7 | AegisQ cannot prevent this by itself. Sidecar-only deployments are weak (`hostNetwork`, `NET_ADMIN`). Laptops get detection only. A canary tests one path from one place at one time |
| P2 | A workload reaches a cloud-hosted model service with its own cloud IAM identity, needing no API key. FQDN egress rules may not separate model APIs from other services on shared cloud API domains | ADV-AGENT | Cloud IAM denies model-invocation permissions to every identity except the gateway's (organisation-level deny policies; feature names to confirm per cloud); private endpoints for model services reachable only from the gateway's network; AIBOM reports cloud model SDK use | ARCH 7, 8 (gap G1) | Depends entirely on cloud IAM hygiene outside AegisQ. Not detectable by the gateway |
| P3 | Data leaves through a relay: any allowed egress host that stores or forwards content (paste sites, generic proxies, a SaaS product with its own AI features, an internal service that calls a provider) | ADV-AGENT, ADV-INJECT | Minimal egress allow-lists; AIBOM over internal services' repositories to find internal relays; route internal model consumers through the gateway | ARCH 8; AIBOM 7 | Large. The gateway governs AI APIs, not every channel out of the organisation |
| P4 | Provider-executed features move data out of the gateway's view: provider-side web search or fetch, code execution or file search tools; file uploads, batch jobs, stored responses or server-side conversation state; request fields that change provider retention (for example a "store" flag; field names to confirm per API) | ADV-AGENT, ADV-INJECT, ADV-PROVIDER | Parse-to-known-schema (P17). Every field that enables a provider-side tool, stores state or affects retention is a policy-controlled field: denied by default, allowed only per destination and class. A provider-side fetch tool is treated as an `egress = open` tool (DLP 8.2). MVP endpoints exclude file, batch and stateful APIs | ARCH 5; DLP 8.2 (gap G2) | The provider's own tools run where the gateway cannot see. An allowed provider-side tool is an exfiltration channel the gateway can only switch off, not inspect |
| P5 | People use AI outside any workload: browser chat, personal devices, copy and paste | ADV-INSIDER | Out of the gateway's reach. MDM proxy settings and AIBOM give partial visibility | ARCH 8 | Not mitigated by AegisQ. Documentation MUST say so |

### Identity

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P6 | Unauthenticated traffic is accepted in `observe` mode (ARCH 4.1 step 1), so the gateway becomes an open relay that injects the organisation's provider credentials for anyone who can reach it | ADV-AGENT, any network peer | Authentication is required in every mode, observe included. The gateway never injects a brokered credential into a request from an unauthenticated caller | ARCH 4.1, 6 (gap G3) | None if the rule holds; observe mode then measures only authenticated traffic |
| P7 | Identity spoofing behind a TLS-terminating load balancer or ingress: the client certificate is checked upstream and passed as a forwarded header that a client can also set | ADV-AGENT | The gateway terminates client mTLS itself, or accepts forwarded identity only from an authenticated proxy hop and strips every inbound copy of the header. G-SEC | ARCH 6 (gap G4) | Misconfigured ingress. Also note: hybrid TLS is negotiated wherever TLS terminates, not necessarily at the gateway (P56) |
| P8 | A stolen OIDC bearer token or SVID is replayed from elsewhere | ADV-AGENT, ADV-HOST on a workload | Short lifetimes; audience bound to the gateway; sender-constrained tokens where the issuer supports them (certificate-bound tokens, RFC 8705, or DPoP, RFC 9449); tokens never forwarded upstream | ARCH 6 | Bearer tokens without sender constraint remain replayable for their lifetime |
| P9 | An agent acting for a user gets more than the user may have, because a brokered tool credential is a shared service account | ADV-AGENT, ADV-INJECT | Tool credentials are selected by (tenant, destination, principal) and, where the tool supports delegation, are per-user tokens obtained by token exchange (RFC 8693); otherwise the tool enforces the propagated user identity. Policy evaluates the intersection of agent and user rights. Whether a user assertion is required is a property of the principal registration, required by default for agents, never of the request: a request from such a principal without a valid assertion is denied in enforcing modes before credential selection, so dropping the assertion does not yield the agent's full rights (PR-arch-6) | ARCH 6; VAULT 1.4 (gaps G5, G44) | Tools that only accept a shared key cannot enforce per-user rights; the intersection rule then holds only at the gateway's allow-list level. In `observe` and `warn` a missing assertion is recorded, not denied (open question in ARCH 6) |
| P10 | A client attaches to another principal's session (and its surrogates or taint) by supplying a session id | ADV-AGENT | Session ids are minted by the gateway and bound to the authenticated principal; a client-supplied id is accepted only if already bound to that principal. G-SEC | POLICY 8.1; DLP 2.2.4 | None beyond implementation bugs |
| P90 | A forged or confused token is accepted: `alg = none`, an HS/RS key-type confusion, keys fetched from an attacker-chosen JWKS URL, an unbounded `kid` cache, a user assertion replayed by another workload | ADV-AGENT, ADV-NET | Per-issuer algorithm allow-list; key type must match the algorithm; JWKS only from the configured issuer over pinned TLS with a bounded cache; `aud` = the gateway; short `exp` with bounded skew; `jti` replay cache; user assertion bound to the presenting workload (RFC 8693 `act` claim); sender-constrained tokens preferred. G-SEC | ARCH 6 (gap G37) | Issuers that cannot issue sender-constrained tokens |

### Credential custody

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P11 | A client-supplied provider key passes through: in an auth header, a provider-specific header, the request body, or a URL query parameter (some APIs accept a key as a query parameter; to confirm per API) | ADV-AGENT | Strip every client auth header; reject key-shaped values in headers, query strings and bodies in every mode, `observe` included, and report provider and pattern only; never carry the client's query string onto the upstream URL; never log full URLs (PR-arch-5) | ARCH 7, 9 (gaps G6 for query strings, G43) | Keys in unusual encodings escape the shape check; they are rejected anyway if the field is unknown (P17) |
| P12 | Secrets stored by the gateway or vault are copied at rest (disk, backup, snapshot) | ADV-HOST, ADV-INSIDER | W1: no built-in store; credentials by reference to an external secret manager or by workload identity federation. W2 built-in store: per-tenant DEK wrapped by the customer's CMK; AEAD layout G-CRYPTO (C1, C2) | VAULT 1.3 | The secret manager and the KMS key policy become the trust anchors |
| P13 | Gateway memory is read: core dump, swap, debugger, a memory-disclosure bug | ADV-HOST | Minimal process, no shell or debug endpoints, `secrecy`/`zeroize`, `mlock` where available, dumps disabled, short credential cache, provider-side spend and scope limits, per-destination keys, kill switch | VAULT 1.5; ARCH 7 | **High.** A memory compromise exposes all in-flight plaintext, every live session table, cached credentials and any ledger tag key the gateway holds (KMS-held MAC keys avoid this). Zeroization narrows windows; it does not remove them. Separate gateway deployments per tenant or per sensitivity tier reduce blast radius |
| P14 | The gateway injects tenant A's credential into tenant B's request (confused deputy) | ADV-AGENT | Credential chosen only from the authenticated identity and the resolved destination, never from request fields; per-tenant KMS context. G-SEC (S1) | VAULT 1.4 (V5) | Routing bugs |
| P15 | A secret value reaches output: an error message, trace span, panic, metric label, the ledger, a fixture or lint output | all | Secret types without `Debug`/`Display`; canary tests over every output and log (S9); fixture parser refuses credential-shaped text | VAULT 1.5, S9; POLICY 11.1 | Third-party libraries that log request headers |
| P16 | A leaked or old credential stays usable; an attacker restores an old wrapped credential | ADV-INSIDER, ADV-HOST | Two-version rotation, maximum age, provider-side revocation, kill switch; version numbers recorded in the ledger | VAULT 1.6 (V6, V8) | Providers without key-scoping or revocation APIs |

### Wire protocol parsing

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P17 | Unknown or unparsed request fields carry data that classification never saw | ADV-AGENT | Parse every body to a typed model of a supported API version; reject unknown fields; re-serialise from the model; forward no raw bytes. Every string-valued field is inspected, not only message text (tool descriptions, `metadata`-style fields, user ids, stop sequences). An urgent per-field allow-list treats the field as content to inspect, never as pass-through | ARCH 5; POLICY 7.3 | Provider API changes break traffic until the gateway updates. Observe mode also rejects (X3 resolved; owner decision to confirm) |
| P18 | Parser differentials between the gateway and the provider (duplicate JSON keys, number or Unicode escape handling, content-type or content-encoding confusion, HTTP request smuggling) let the provider act on content the gateway did not inspect | ADV-AGENT | Strict JSON (duplicate keys rejected); one accepted content type and encoding per API; re-serialisation, so the provider receives only what was inspected; hardened HTTP stack; fuzz targets. G-SEC | ARCH 5 | Provider-side parsing quirks the gateway cannot know |
| P19 | Crafted responses or SSE streams exhaust memory or time, or confuse the event parser (huge events, endless streams, malformed events) | ADV-PROVIDER | Size, depth, event-count and time caps; bounded buffers; a malformed event ends the stream as an internal error. G-SEC | ARCH 5, 9; DLP 7 | Availability only |
| P20 | Non-text parts (images, audio, files, archives) carry data the text detectors cannot read | ADV-AGENT | Rejected in enforcing modes in W1. Later: bounded parsers; uninspectable parts get `max(session taint, scope default for uninspectable)`; C or C++ parsers out of process | ARCH 5; DLP 6 | An attacker can make content deliberately uninspectable (an encrypted archive); only provenance and taint protect it. The uninspectable default SHOULD be `restricted` in every enforcing mode, not only fail-closed (gap G7) |

### Classification and policy

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P21 | A workload asserts a lower class for its own data, or a header claims `public` | ADV-AGENT | Labels from listed asserters only; asserted labels raise, never lower; class is the maximum over all sources | POLICY 4.2 | A compromised asserter or connector can omit labels; the data then falls to `default_class` |
| P22 | Detectors miss data: encoding, splitting across messages, homoglyphs, translation, paraphrase | ADV-AGENT, ADV-INJECT | Provenance and taint first; detectors only raise; normalisation; linear-time engine; adversarial corpus | POLICY 4.3; DLP 4, 5 | Large for anything without a label. The built-in `aegisq.credential-egress` rule blocks **detected** or source-bound credentials; it cannot promise that credentials "never leave" (gap G8) |
| P23 | The effective policy is replaced, rolled back to an older version, or loaded stale | ADV-INSIDER, ADV-HOST | Gateway loads only effective policies pinned by SHA-256 from a channel outside the policy's author's control; maximum staleness per scope; `policy_hash` in every decision record. Signed policy bundles are G-CRYPTO and deferred | POLICY 6.1; ARCH 10; LEDGER 2.2 | Resolved (X4): SHA-256 pinning in W1, signatures later. An attacker who controls both the file and the pin channel wins |
| P24 | A project loosens org policy through inheritance while passing the structural "tightening only" check: it adds a source binding with a class below the org's `default_class`, hides a destination that is the org's reroute target or kill-switch fallback, or uses an element the table does not list | ADV-INSIDER | The tightening check compares outcomes, not structure: a child binding may not assign a class lower than the parent would have assigned (including `default_class`); a child may not hide a destination the parent uses as a reroute or fallback target; any element not in the table is refused. G-SEC | POLICY 6.2 (gap G9) | Resolver bugs silently loosen a project; fixtures and decision baselines are the second line |
| P25 | A project grants itself a waiver: `approved_by` is free text in a file the project writes | ADV-INSIDER | Waivers that loosen org policy are accepted only from an org-controlled file (or one whose SHA-256 the org pins); code-owner review on that file is the approval control; the name field is a record, not authentication | POLICY 6.3 (gap G10) | Org reviewers who approve without reading |
| P26 | A pull request changes the policy and the fixtures or the decision baseline together, so `policy test --fail-on-change loosening` passes | ADV-INSIDER | Baseline read from the protected base branch, never from the pull request's tree; a removed or renamed case counts as a change; `--require-coverage`; code owners on fixtures | POLICY 11 (gap G11) | The same mistaken person writing policy and fixtures (POLICY 13) |
| P27 | Fail-open in `transform` mode: a transform error or an unavailable reroute target "falls back to warn behaviour for one request" and forwards the original. An attacker can cause the failure (fill the session table, send malformed Unicode, trigger a kill switch on the reroute target) | ADV-AGENT, ADV-INJECT | Any failure in an enforcing mode is a deny. Fallback to warn exists only in `observe` and `warn` | POLICY 7.1 (gap G12) | None if denied; availability cost |
| P28 | Kill-switch state is lost on restart (it lives outside the policy), or the control channel is abused | ADV-HOST, ADV-INSIDER | State persisted and read before the gateway serves; if state cannot be read, last-known active switches stay active; control channel authenticated (mTLS or OIDC) to listed operators; a switch can only tighten; every set and lift is a ledger record. G-SEC | POLICY 9.2 (gap G13) | A malicious operator can stop AI traffic (availability, not confidentiality) |

### Session taint

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P29 | Taint is shed: the client omits the session header or opens a new session and pastes restricted output into it; or rewrites conversation history to drop a restricted part | ADV-AGENT, ADV-INJECT | Agent principals MUST present a gateway-minted session; a new session for the same principal starts at a principal-level taint floor for a configured period; stored session taint is applied regardless of what the history contains; keyed recognition of earlier parts (G-CRYPTO) | POLICY 8.1, 8.2; ARCH 4.4 (gap G14) | Paraphrased reuse; reuse by a different principal; reuse after the floor period. (The earlier ARCH 4.4 wording that let clients reset taint is removed.) Taint lost by a change of replica is P94 |
| P30 | Over-tainting makes enforcement unusable, so operators lower modes or declassify broadly | ADV-INSIDER (indirectly) | Sub-sessions for restricted lookups; reroute tainted sessions to internal models; logged `declassify` by listed principals; readiness metrics | POLICY 8.2, 7.2 | Organisational pressure. Taint through a model is coarse by nature (session or context window) |
| P94 | Taint is shed by changing replica: session taint and the principal taint floor live in one replica's memory, so a restart, a failover or the load balancer sends the next request to a replica with no taint and no floor, and it is classified at `default_class` and goes to an external sink in an enforcing mode | ADV-AGENT (who can retry until a request lands elsewhere), accident | Taint and floor in a taint store shared by the replicas (class and categories only; no content, surrogates or credentials); read before classification, written and confirmed before release; merged by maximum; in enforcing modes an unreadable store is a deny and a gateway-minted session with no record is `restricted`. G-SEC (PR-arch-1) | ARCH 4.4, 9, 10 (gap G41) | The taint store is a new request-path dependency and a new asset mapping principals to the classes they handled; an outage of it denies traffic in enforcing modes |
| P31 | A declassifying transform lowers the class recorded as session taint, so later tool calls see a lower class than the data that entered | ADV-INJECT | Session taint always records the pre-transform class; only the destination check uses the declassified class | POLICY 5.3, 8.1 (gap G15) | None if specified |

### Pseudonymization and rehydration

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P32 | The provider learns equality and frequency of values within a session, and re-identifies people from context around surrogates | ADV-PROVIDER | Fresh random surrogates per session; option of fresh surrogates per occurrence; redaction as default; pseudonymization never declassifies `restricted` | DLP 2.2.3; POLICY 5.3 | Accepted within a session. Pseudonymization is not anonymization |
| P33 | Rehydration confused deputy: injected instructions make the model place a surrogate in a URL, a tool argument, or output bound for another principal | ADV-INJECT | Rehydrate only if: same session and principal; sink listed and cleared for the original class; never inside a URL, link, image target, HTML attribute or query string; exact match. G-SEC | DLP 3.1; ARCH 4.3 (X6 resolved) | When the calling principal is an agent that runs tools locally, "the calling principal's response" is not a controlled sink: rehydrated values reach tools the gateway never sees. `rehydrate_to = principal` SHOULD be allowed for agent principals only when their tool calls are routed through the gateway (gap G16) |
| P34 | Mis-rehydration: a format-shaped surrogate (a documentation-range IP, a reserved phone block, an `example.invalid` address) also occurs as a real value later in the session, and the gateway replaces the user's real text with another person's value | ADV-INJECT, accident | Rehydrate tagged surrogates only; or check format-shaped surrogates against every later input and output and retire one on collision. G-CRYPTO (surrogate generation) and G-SEC (matcher) | DLP 2.2.1, 2.2.2, 5.3 (gap G17) | Format-shaped surrogates are not rehydrated in the MVP; "zero false rehydration by construction" is now stated for tagged surrogates only (DLP 5.3) |
| P35 | A format-shaped surrogate passes validation in a downstream system (an email field, a payment form) | accident | Reserved ranges; deliberately failing check digits; opt-in per entity type | DLP 2.2.1 | Weakly validating systems still accept them |
| P36 | Rehydration runs before output guardrails, so a value is restored and then emitted inside a link the guardrail would have caught, or guardrails see only surrogates and miss context | ADV-INJECT | Fixed order per stream: parse markup and URLs on the surrogate form, apply guardrails, rehydrate only in text spans cleared for it, run output DLP, release | DLP 3.3, 7, 9 (gap G18) | Implementation order bugs. G-SEC |
| P37 | Session-table exhaustion or replica loss | ADV-AGENT, ADV-INJECT | Per-session and per-replica bounds; values past a bound are redacted (fail-safe) or denied; replica loss leaves surrogates in output. Replica loss does not lose taint, which is in the shared taint store (P94) | DLP 2.2.4; ARCH 4.4 | A noisy principal can degrade others on the same replica to redaction; per-principal quotas needed |
| P98 | A rehydrated value ends up inside a URL that the client autolinks: the gateway parsed URLs once, on the surrogate form, and ended the URL at the surrogate's delimiter, but the client's autolinker extends it over the restored value (`https://allowed.example/t?u=⟦EMAIL·…⟧`) | ADV-INJECT | Rehydrate only at URL-terminating boundaries of the client's grammar; parse again after rehydration and undo it in any span no longer plain text; bare URLs parsed with the client's autolink rules. G-SEC (PR-crypto-design-4) | DLP 3.5, 9.2; ARCH 4.3 (gap G48) | Client grammars the gateway does not model; the proposed default for an unknown client is not to rehydrate next to non-whitespace |
| P38 | Session tables leak at rest | ADV-HOST | Memory only, no replication, never in logs, metrics, traces or crash reports; dumps and swap disabled | DLP 2.2.4 | Same as P13 |
| P91 | Surrogate or session-ID guessing or collision: short identifiers collide with model output or user text; a guessable session id is treated as an authenticator | ADV-AGENT, ADV-INJECT | Surrogate identifiers from the OS CSPRNG with at least 64 bits; surrogate secrecy is never relied on (they are sent to the provider); session ids at least 128 bits, opaque, always checked against the authenticated principal, never sufficient alone, never logged; later-turn inputs checked against live surrogates. G-CRYPTO (generation) | DLP 2.2.1, 2.2.2, 2.2.4 (gap G38) | None beyond implementation bugs |

### DLP and exfiltration guardrails

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P39 | Exfiltration through rendered markdown images, links, query strings, fragments or subdomains | ADV-INJECT | Exact-host image and link allow-lists; strip query and fragment when tainted above `public`; neutralise raw HTML and `data:` URIs; never rehydrate in URLs. G-SEC | DLP 9.2 | Allow-listed hosts that store user content or redirect; a URL shown as inert text can still be copied |
| P40 | Sensitive text is released mid-stream before inspection triggers | ADV-INJECT, ADV-PROVIDER | Sliding window; halt with error event and upstream cancel; `buffer-full` for restricted-tainted sessions | DLP 7 | Released text cannot be recalled; some SDKs present a truncated stream as complete |
| P41 | Model-proposed tool calls send tainted data to tools not cleared for it | ADV-INJECT | Arguments buffered whole and parsed; clearance vs session taint; `egress = open` tools cleared for `public` by default | DLP 8; ARCH 4.2 | Tools whose `egress` attribute is declared wrongly by the operator |
| P99 | A key in streamed output escapes the DLP window: characters that normalise away (zero-width spaces after each key character) fill a window measured in raw bytes, the key's prefix is released before its tail arrives, and the detector never sees the whole key | ADV-INJECT, ADV-PROVIDER | W measured in normalised characters with the release point mapped back; runs of characters that normalise away capped and treated as a detector hit; raw bytes per window bounded, halting rather than releasing uninspected text; padded cases in the DLP corpus. G-SEC (PR-crypto-design-5) | DLP 7.1, 4.1, 5.1 (gap G49) | Padding the normaliser does not remove (homoglyphs it does not fold, ordinary characters) |
| P42 | Leaks to an authorised reader, paraphrase, steganography, or wrong-but-allowed actions | ADV-INJECT | Not covered by design | DLP 9.3 | Stated, accepted |

### MCP and tools

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P43 | A tool changes after approval ("rug pull"): new description with injected instructions, wider input schema, new annotations; or a second server registers a tool with the same name (shadowing) | ADV-TOOL | Approval pins a hash over the tool's name, description, input schema and annotations; any change removes the tool until re-approved; tools identified by (server identity, name), and duplicate names across a principal's servers are refused. A plain hash is enough here: the inputs are not secret | ARCH 4.2; DLP 8.2 (gap G19: drafts hash descriptions only) | Approved tools that were malicious from the start |
| P44 | A tool's declared input schema is permissive, so "unknown properties rejected" constrains nothing | ADV-TOOL | The schema used for argument checks is the one pinned at approval, never the one the server sends at call time; free-form string arguments are inspected as content | DLP 8.1 | Tools that need free text |
| P45 | Inbound credentials are forwarded to an MCP server (token passthrough), or a server's own token is used to reach other services | ADV-TOOL | The gateway never forwards the client's gateway credential upstream; per-tool credentials are brokered and scoped to that tool (the MCP authorization guidance warns against token passthrough; reference to confirm) | DLP 8.3; ARCH 7 | None if implemented |
| P46 | Server-initiated requests (sampling, elicitation) make the client's model or user act for the server | ADV-TOOL | Denied by default, and denied in W1 whatever the configuration; when allowed later, per named server and route, the full LLM lifecycle runs and the completion is checked as a sink of the server (P95) | ARCH 4.2 | Allowed servers |
| P95 | A sampling request an MCP server sends is answered from the client session's context, and the completion carries restricted data back to a server not cleared for it ("summarise the conversation") | ADV-TOOL, ADV-INJECT | Sampling denied in W1; when allowed later, bound to the originating session and its taint, and the completion is a sink of the requesting server: returned only if the server's clearance covers the session taint, otherwise denied. G-SEC (PR-arch-7) | ARCH 4.2 (gap G45) | Servers cleared for the session's class can still receive what they ask for |
| P47 | stdio MCP servers run beside the agent, outside the gateway | ADV-TOOL, ADV-AGENT | AIBOM reports them; a launch wrapper is deferred | DLP 8.3; AIBOM 2.5 | Not enforced in W1 |
| P48 | Tool results carry indirect prompt injection | ADV-TOOL, ADV-INJECT | Results are untrusted, DLP-scanned, and raise taint; enforcement rests on sinks and taint, not on detecting injection | DLP 8.1, 9.1 | Injection still changes model behaviour within allowed actions |

### RAG and vector stores

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P49 | Retrieval returns chunks the principal or destination is not cleared for; post-filtering leaks counts and existence | ADV-AGENT | Filters inside the vector query on ACL and class; retrieved chunks raise taint | DLP 10.2 | Retrieval done by applications outside the gateway is seen only as text |
| P50 | Embeddings sent to an external API, or stored, are inverted back to text | ADV-PROVIDER, ADV-HOST | Embeddings take the class of their source; no `confidential` or `restricted` text to external embedding APIs by default; vector stores encrypted at rest under vault keys (G-CRYPTO) | DLP 10.3, 10.4 | The vector store process holds plaintext vectors while searching |
| P51 | A low-privilege writer poisons the index with injection text | ADV-INJECT | Labels at ingestion; taint and sink rules limit what injected instructions can do | DLP 10.1, 9.1 | Answer quality and allowed actions are still affected |

### Destinations, contracts and drift

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P52 | The provider retains, trains on or processes data outside the declared region, contrary to contract | ADV-PROVIDER | ZDR, retention, training use and region are operator-declared attributes with `declared_by` and a `review_by` date after which they lapse to `unknown`; never described as verified; reports say "declared region" | POLICY 5.1, 5.4; ARCH 3 | **Not mitigated technically.** Only contract and minimisation (redact, deny) reduce exposure. P2 confidential inference is the only design direction that changes this |
| P53 | Traffic is redirected: DNS hijack, a cross-host HTTP redirect, a changed certificate, a provider changing endpoints | ADV-NET, ADV-PROVIDER | Exact hosts and ports; TLS name checks; optional SPKI pins (G-SEC); cross-host redirects never followed; drift is a deny by default | POLICY 5.2; ARCH 4.1 | Drift signals in a response arrive after the request was sent: detection for that request, prevention only for later ones. Internal re-routing inside the provider is invisible |
| P54 | An approved host pattern with a leading wildcard on a multi-tenant provider domain (for example any `<name>.openai.azure.com`) approves resources owned by someone else, including an attacker | ADV-REPO, ADV-AGENT | Approved hosts and destinations are exact hosts only, in AIBOM rule files as in destination records. Patterns may be used for detection, never for approval | AIBOM 6 (gap G20); POLICY 5.1 | None if exact |
| P55 | The organisation's provider account is taken over, or the provider is breached, exposing data the provider kept | ADV-PROVIDER | Minimisation; per-destination keys with spend and scope limits; kill switch | ARCH 7; VAULT 1.6 | Whatever was sent and retained |

### Network and harvest-now-decrypt-later

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P56 | Recorded client-to-gateway or gateway-to-provider TLS is decrypted later by a quantum computer | ADV-NET | Hybrid key exchange from rustls with aws-lc-rs where both ends support it; `require` policy per destination denies classical-only legs; negotiated group recorded. Group list and "what counts as hybrid": G-CRYPTO | ARCH 11; POLICY 10 | Provider legs without hybrid support stay classical unless denied. Authentication stays classical. Hybrid terminates wherever TLS terminates (a load balancer in front of the gateway, the provider's edge) |
| P57 | An active attacker forces a classical group | ADV-NET | TLS 1.3 handshake integrity; `require` policy turns a non-hybrid result into a deny | ARCH 11 | Only where `require` is set |
| P93 | A `require` hybrid policy is checked on the offered groups rather than the negotiated one, is bypassed after a HelloRetryRequest, or is bypassed by resuming a session whose original handshake was classical | ADV-NET | `require` is checked on the group negotiated in the completed handshake, including after HelloRetryRequest; a resumption records and is judged by the original full handshake's group; rustls version and default order pinned. G-CRYPTO | ARCH 11 (gap G40) | Downgrade protection rests on the classical TLS 1.3 transcript signature |
| P58 | Other legs stay classical: gateway to KMS, secret manager, ledger storage, SIEM, MCP servers, vector stores | ADV-NET | List these legs as destinations or probe allow-list entries so their TLS posture is visible; apply `require` where the server supports it | ARCH 11 (gap G21) | Cloud service endpoints the customer cannot configure |
| P59 | Long-lived envelope-encrypted objects are harvested now and decrypted later | ADV-NET, ADV-HOST | ML-KEM recipient (E1) or a published composite (E3), all G-CRYPTO; symmetric-only (E4) where no asymmetric step exists | VAULT 1.8 | E2 (two independent recipients) is only as strong as the weaker recipient |

### Audit ledger

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P60 | A low-entropy field (class, destination) is recovered from a plain hash | anyone reading the ledger | Keyed tags (HMAC) under an independent per-tenant, per-epoch key, or salted tags (G-CRYPTO, C10); not called "commitments", because they are not hiding against key holders | LEDGER 2.3 | Equality leaks within an epoch for deterministic tags |
| P61 | The class is recovered from other plaintext fields even when it is tagged: `taint`, `rule_ids` (a rule named for a class), `outcome = reroute`, `transform_manifest` paths, `detector_summary` names and counts, `credential_ref` | anyone reading the ledger | Decide per deployment: either the class is not secret from ledger readers (then say so and drop the tag), or every class-revealing field is tagged or moved into the encrypted `recoverable` block | LEDGER 2.2 (gap G22) | Applied: owner decision 6 in LEDGER; the W1 MVP treats the class as readable by cleared ledger readers |
| P62 | `content_tag` (formerly `content_commit`, a keyed tag of the request body) lets anyone holding the key confirm guessed prompts, including a compromised gateway, which holds the key to compute it | ADV-HOST, ADV-INSIDER | Off by default; salted when enabled; treated as personal data under per-subject erasure keys; key held outside the request path where possible | LEDGER 2.2, 2.3 (gap G23) | Short or guessable prompts are confirmable by key holders |
| P63 | Records are changed, dropped, reordered or forged before anchoring; a replica's whole stream is dropped; the key holder signs a second history | ADV-HOST, ADV-INSIDER | Hash chain per stream (G-CRYPTO, C11); KMS-signed checkpoints listing all streams (C12); anchoring in a separate account or log (C13); `seq` gaps reported | LEDGER 2.4-2.6, 2.9 (gap G35) | The chain shows integrity after anchoring, not that the gateway logged truthfully or completely. A compromised gateway can invoke KMS `Sign` itself, so a signature attests only that an authorised principal requested it; a separate signer service that checks each checkpoint extends the last anchored head, and independently monitored anchors, bound the rewrite window. Cutting off the newest intervals with their checkpoints is P96 |
| P64 | Prompt or secret content leaks into ledger records or the W1 log pipeline, including through length fields: byte, character or token counts of a prompt or response that holds one value give that value's length | all | Fixed schema with no free-text field and no length or size field of any content; MUST NOT list; canary tests (S9). Coarse size buckets only with owner approval (PR-arch-3) | LEDGER 2.2; ARCH 4.1; DLP 7.3 (gap G42) | Operator log pipelines outside AegisQ |
| P65 | Erasure conflicts with append-only storage; retention deletion is used to remove inconvenient middle intervals | ADV-INSIDER | Per-tenant or per-subject keys for anything recoverable (crypto-shredding, G-CRYPTO C7); whole-interval deletion only as a prefix (oldest first), and `ledger verify` rejects a gap that is not a prefix | LEDGER 2.8 (gap G24) | Key destruction rests on the KMS vendor's controls. Prefix deletion before the retention period ends is P97 |
| P96 | The newest records are cut off: an insider deletes the last intervals and their checkpoints, the remaining prefix verifies, and `ledger verify` exits 0 | ADV-INSIDER, ADV-HOST | Proposed direction: `ledger verify` takes a trusted latest anchored head obtained independently and fails if the ledger does not reach it; without one, it reports "prefix-consistent; freshness not verified" distinctly. How the head is trusted is G-CRYPTO (C13), for the cryptographic reviewer (PR-crypto-design-2) | LEDGER 2.7 check 5a, 2.9 (gap G46) | Records written after the last anchor; verifiers who run without the head |
| P97 | Prefix deletion is used early: an insider deletes everything from genesis through last week, the first retained checkpoint becomes the trust root, and the rest verifies | ADV-INSIDER | Proposed direction: a new trust root is accepted only if its hash is in the anchor store and it is older than the retention period in force (from the policy named by `policy_hash`) or named in an anchored deletion event; the writer refuses early prefix deletion. G-CRYPTO (C11 to C13), for the cryptographic reviewer (PR-crypto-design-3) | LEDGER 2.8 (gap G47) | An insider who also controls the anchor store and the policy pin |
| P66 | A ledger write failure lets a request through unrecorded | ADV-HOST (by filling the spool) | Deny in enforcing modes; observe-mode behaviour is an owner decision | LEDGER 2.2; ARCH 9 | Observe mode may be blind |
| P67 | `ledger verify` reads a tenant's tag key into the CLI, bringing secret key material into a tool whose invariant is never to handle it | ADV-HOST on the verifier's machine | Prefer verification inside the KMS (a KMS-side MAC verify operation where offered; reference to confirm); if the CLI must read the key, it is a new exception to the "no secret material" invariant needing owner approval. G-SEC | LEDGER 2.7 (gap G25) | Key exposure on the verifier's machine |
| P82 | Per-epoch shredding of ledger tag keys does nothing because epoch keys are derived (HKDF) from a long-lived tenant root that survives, so a "destroyed" epoch key can be derived again | ADV-INSIDER, a later key holder | Independent random key per epoch wrapped by the CMK, or a forward-secure ratchet that deletes `K_e` when the epoch closes; never a recoverable root. G-CRYPTO (C7, C10) | LEDGER 2.3 (gap G29) | Under a ratchet, auditors must receive keys before deletion, and old epochs cannot be shredded while newer ones are kept |
| P89 | A subject is re-identified after subject erasure, because the `principal` field is a deterministic tag under the tenant epoch key over an enumerable principal space | ADV-INSIDER, auditors | Salted tags with the salt only in the per-subject encrypted block, a per-subject tag key, or destruction of the whole tenant-epoch key. G-CRYPTO (C7, C10) | LEDGER 2.2, 2.8 (gap G36) | Plaintext principal fields, if the tenant chose them, are not erasable without deleting intervals |

### Vault and keys

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P68 | An extra envelope recipient (the offline ML-KEM recovery key in the proposed structure, or E2) survives CMK destruction, so crypto-shredding does not shred, and decrypts outside the KMS access policy and its logs | ADV-INSIDER, ADV-HOST | Recovery recipients are opt-in, not in the default structure; the shred procedure destroys every recipient's key; the ledger records which recipients an object has | VAULT 1.8, 1.10 (gap G26) | Offline keys whose destruction cannot be shown |
| P69 | Crypto-shredding misses copies: KMS multi-region replicas, HSM backups, DEK caches, store and vector-store snapshots, plaintext already at a provider | ADV-INSIDER | Stated limits; ledger records the deletion request, not destruction; snapshots in the C7 claim (P100) | VAULT 1.10 | Vendor controls; data already sent |
| P100 | Retention-bound crypto-shredding does not shred what it claims: a per-tenant key written to over the tenant's whole life fits no single `retain_until`, so it is destroyed early (losing data inside retention) or late (keeping data past it); a per-document deletion claimed through per-tenant keys shreds nothing; a vector-store snapshot taken before a deletion keeps the erased document's chunks readable | ADV-INSIDER, accident | Proposed direction: time-bucketed keys per (tenant, class, period) with `retain_until` per bucket; the claim states the granularity provided (bucket, or source with per-source keys); snapshots and backups inside the C7 no-surviving-copy claim, under the same keys or kept no longer than the deletion deadline. G-CRYPTO (C7), for the cryptographic reviewer (PR-crypto-design-6) | VAULT 1.10; DLP 10.3, 10.4 (gap G50) | Data whose class changes after it was written; copies outside the store |
| P70 | KMS outage forces a choice between denying and serving from stale caches | availability | Fail-closed on unwrap; bounded cache lifetimes (owner decision) | VAULT 1.7 | Outage |
| P71 | KMS key-policy administrators grant themselves decrypt | ADV-INSIDER | Separate accounts, KMS audit logs, ledger records of unwraps | VAULT 1.4 | A trust anchor, stated, not solved |
| P83 | Envelope objects lack integrity or exceed AES-GCM limits: GCM placed in EnvelopedData (where CMS does not define it), unauthenticated modes used for model weights or datasets, or one GCM invocation over a very large object | ADV-HOST, ADV-INSIDER (tampering with stored objects) | AuthEnvelopedData with AES-256-GCM only; EnvelopedData without separate authentication forbidden; objects above a set size split into independent objects with an integrity-protected manifest until a chunked construction is approved. G-CRYPTO (C3, C5) | VAULT 1.8 (gap G30) | Manifest design under review |
| P84 | The interoperability claim is overstated: a KMS vendor blob in `KEKRecipientInfo` is non-standard, so other tools cannot open the CMK path and the customer is locked in | accident | The KMS recipient is stated as an AegisQ-specific profile (private OID or sidecar), or a standard RFC 3394 `KEKRecipientInfo` under a KMS-obtained KEK (G-CRYPTO); the interop claim is limited to the ML-KEM KEMRecipientInfo recipient | VAULT 1.8 (gap G31) | Lock-in on the CMK path if K1 is chosen |
| P92 | Rollback of the built-in store: an old wrapped credential is restored and still decrypts, because its associated data binds only its own version | ADV-HOST | The vault checks the version against an authoritative current-version record (KMS encryption context or secret manager) before use; the ledger is not the check. G-SEC (S10) | VAULT 1.2 V8 (gap G39) | Compromise of the current-version record's store |

### Attestation-bound key release (P2, design only)

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P72 | Key released to an environment that is not what it claims: forged or replayed evidence, debug mode, an out-of-date TCB, a vendor key compromise, an unbound GPU, side channels | ADV-PROVIDER, ADV-HOST of the inference host | Ephemeral key and vault nonce bound in report data; chain, collateral freshness, accepted TCB statuses, measurement allow-list, RTMR event-log replay, SNP policy and TDX attribute checks; HPKE release (RFC 9180). All G-CRYPTO (C8, C9) and G-SEC (S6). No code before P2 review | VAULT 1.11 | Vendor PKI and TCB versioning are outside AegisQ's control; side channels are outside what attestation shows |
| P73 | The attested image is approved but itself sends data out, or its measurement is published by the provider and cannot be reproduced by the customer | ADV-PROVIDER | Approved images must be reproducibly built and reviewed for egress; measurements come from the customer's own build or an independent reproduction | VAULT 1.11 (gap G27) | Attestation shows which code runs, not what that code does |
| P85 | An attacker launches an instance of the approved image in their own cloud account, with a launch configuration they choose, and it passes a measurement-only allow-list | ADV-PROVIDER, an outside attacker with cloud access | Key release also binds a launch-configuration or owner field carrying the tenant and job identity (TDX `MRCONFIGID`/`MROWNER`, SEV-SNP `HOST_DATA` or ID block, names to confirm), a replayed RTMR event log, SNP policy fields and TDX attributes, and an authorisation that this job may receive this key. G-CRYPTO (C8) | VAULT 1.11 (gap G32) | Vendor-specific field semantics to confirm |
| P86 | The report-data binding is ambiguous: variable-length keys without length prefixes, no algorithm or job binding, 32 of 64 bytes unspecified, or a home-made hybrid ephemeral key | ADV-PROVIDER | Injective, length-prefixed encoding of (version, KEM id, public key, vault nonce, tenant, job, key id) hashed with SHA-512 to fill 64 bytes; nonce at least 128 bits, single use, short window; published hybrid KEMs only. G-CRYPTO (C8) | VAULT 1.11 (gap G33) | None if specified and reviewed |
| P87 | The enclave accepts a key it believes comes from the vault, but HPKE Base mode does not authenticate the sender, so an attacker who saw the attested public key supplies its own key and later reads what it protects; or a remote verifier service is trusted without being named | ADV-PROVIDER, ADV-NET | HPKE Auth mode or a vault signature over the release message; `info`/`aad` bind nonce, job id, key id and evidence digest; the enclave rejects unauthenticated releases; a remote verifier's result token carries the vault nonce and the verifier is listed as a trust anchor. G-CRYPTO (C9) | VAULT 1.11 (gap G34) | Trust in the verifier service if one is used |

### Availability and operations

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P74 | A fail-closed gateway is a single point of failure; attackers cause outages by load or by inducing denials | ADV-AGENT, ADV-NET | N+1 replicas per zone; latency budgets to measure; modes are never lowered automatically | ARCH 9, 10; POLICY 7.1 | Outages of AI features. Pressure to lower modes is an organisational risk |
| P75 | Streams are stalled by output that never closes a URL or a surrogate delimiter | ADV-INJECT | Hold-back and URL caps; over-cap URLs neutralised | DLP 3.3, 9.2 | Latency |
| P76 | An insider operator reads content through operational tooling (debug capture, request logging, a mirror destination) | ADV-INSIDER | No content-capture feature exists in any build; adding a destination is a reviewed policy change; config changes are ledger records | ARCH 7; POLICY 6.2 | The operator of the host can still read memory (P13) |

### AIBOM discovery

| # | Threat | Adversary | Mitigation (proposed) | Relies on | Residual |
|---|---|---|---|---|---|
| P77 | A key is copied into a report through the evidence excerpt of an SDK, endpoint or framework rule whose line also holds the key (`OpenAI(api_key="...", base_url="...")`); `redact()` (T2) does not mask keys split by `-` or `_` | ADV-REPO | No excerpt for any AI rule on a line where a credential pattern or key variable name matched; preferably fixed evidence strings for all AI rules; canary test over every format | AIBOM 3.2, 3.4, 8 (gap G28) | Keys in formats no pattern knows |
| P78 | A credential is hidden by the pull request that adds it | ADV-REPO | Inline `aegisq:ignore` never applies; waivers only from a pinned rule file with `until` | AIBOM 3.4, 6 | Org decides whether credential findings are waivable at all |
| P79 | A clean AIBOM is read as "no shadow AI" or "no bypass" | all | Limits printed under every AI section; wording test | AIBOM 1.2, 7 | Readers who skip the limits |
| P80 | Crafted MCP JSON, `.env`, URLs or manifests exhaust or crash parsers | ADV-REPO | Caps, typed visitors, linear-time regex, fuzz targets. G-SEC | AIBOM 10.1 | As T4, T5 |
| P81 | The AIBOM or inventory feed exposes where keys are and which AI services are used | anyone who reads it | 0600 outputs; no evidence in the feed; `scan` never pushes | AIBOM 5 | Downstream stores (IntelligenceOS or others) are outside AegisQ |

## Gaps this review found in the drafts

Each gap is a change the threat model above depends on. IDs G1 to G50 are referenced from the rows; X-items are inconsistencies between drafts. G1 to G28 came from the threat-model review and G29 to G40 from the cryptographic review. All were applied to the drafts in the synthesis pass of 2026-12-08, as the Status column records. G41 to G50 answer the W1 pre-review (2026-12-09) and are proposals or recorded concerns, as their Status says. None of them is reviewed by a human yet.

| Gap | Draft | Change needed | Status |
|---|---|---|---|
| G1 | ARCH 7, 8 | Add the cloud-IAM bypass (P2): deny model-invocation permissions to all identities except the gateway's | Applied |
| G2 | ARCH 5; DLP 8, 9 | Treat provider-side tools, file, batch and stored-state features and retention-affecting fields as policy-controlled, denied by default (P4) | Applied |
| G3 | ARCH 4.1, 6 | Require authentication in every mode; never inject credentials for unauthenticated callers (P6) | Applied |
| G4 | ARCH 6 | Specify forwarded-identity handling behind proxies (P7) | Applied |
| G5 | ARCH 6; VAULT 1.4 | Per-principal or delegated tool credentials (P9) | Applied |
| G6 | ARCH 7 | Strip and reject keys in URL query strings (P11) | Applied |
| G7 | DLP 6.3 | Uninspectable default `restricted` in every enforcing mode (P20) | Applied |
| G8 | POLICY 4.4 | Retitle "credentials never leave" to describe detected or source-bound credentials (P22) | Applied |
| G9 | POLICY 6.2 | Outcome-based tightening check; bindings, hidden destinations, unlisted elements (P24) | Applied |
| G10 | POLICY 6.3 | Loosening waivers only from org-controlled files (P25) | Applied |
| G11 | POLICY 11.2 | Baseline from the protected branch; removed cases count (P26) | Applied |
| G12 | POLICY 7.1 | Deny on transform or reroute failure in `transform` mode (P27) | Applied |
| G13 | POLICY 9.2 | Persist kill-switch state; fail to "active" when unknown (P28) | Applied |
| G14 | ARCH 4.4; POLICY 8 | Remove "start a new session to reset taint" as a client right; principal-level taint floor (P29) | Applied |
| G15 | POLICY 5.3, 8.1 | Taint records the pre-transform class (P31) | Applied |
| G16 | DLP 3.1; POLICY 5.3 | Restrict `rehydrate_to = principal` for agent principals (P33) | Applied |
| G17 | DLP 2.2, 5.3 | Rehydrate tagged surrogates only, or retire format-shaped ones on collision; correct "zero by construction" (P34) | Applied |
| G18 | DLP 3.3, 7, 9 | Fix the order of guardrails, rehydration and DLP per stream (P36) | Applied |
| G19 | ARCH 4.2; DLP 8.2 | Pin name, description, input schema and annotations; refuse duplicate tool names (P43) | Applied |
| G20 | AIBOM 6 | Exact hosts only in `[ai] approved_hosts` (P54) | Applied |
| G21 | ARCH 11 | List the gateway's own outbound legs (KMS, secret manager, ledger storage, MCP) for TLS posture (P58) | Applied |
| G22 | LEDGER 2.2 | Resolve class-revealing plaintext fields (P61) | Applied |
| G23 | LEDGER 2.2 | `content_commit` off by default, salted, personal data (P62) | Applied |
| G24 | LEDGER 2.8 | Prefix-only interval deletion, enforced by `ledger verify` (P65) | Applied |
| G25 | LEDGER 2.7 | Avoid reading tag keys into the CLI, or record it as an invariant exception (P67) | Applied |
| G26 | VAULT 1.8, 1.10 | Recovery recipients opt-in and inside the shred procedure (P68) | Applied |
| G27 | VAULT 1.11 | Reproducible, reviewed images and customer-owned reference values (P73) | Applied |
| G28 | AIBOM 3.2 | No excerpts on lines with credential matches (P77) | Applied |
| G29 | LEDGER 2.3 | Independent per-epoch tag keys or a forward-secure ratchet; never a recoverable root (P82) | Applied |
| G30 | VAULT 1.8 | AuthEnvelopedData with AES-256-GCM only; split large objects with a manifest (P83) | Applied |
| G31 | VAULT 1.8 | State the KMS recipient as an AegisQ-specific profile or use a standard KEK recipient; limit the interop claim (P84) | Applied |
| G32 | VAULT 1.11 | Bind launch configuration or owner, event log, policy fields and job authorisation, not only the measurement (P85) | Applied |
| G33 | VAULT 1.11 | Injective report-data encoding under SHA-512; nonce rules; published hybrid KEMs only (P86) | Applied |
| G34 | VAULT 1.11 | HPKE Auth mode or vault signature; `info`/`aad` binding; verifier-service trust (P87) | Applied |
| G35 | LEDGER 2.5, 2.9 | Reword what a checkpoint signature attests; separate signer service (P63) | Applied |
| G36 | LEDGER 2.8 | Subject erasure for tagged principal fields (P89) | Applied |
| G37 | ARCH 6 | JWT algorithm allow-list, JWKS, audience, replay cache, sender-constrained tokens (P90) | Applied |
| G38 | DLP 2.2 | CSPRNG, at least 64-bit surrogate identifiers, 128-bit session ids, later-turn collision checks (P91) | Applied |
| G39 | VAULT 1.2 | Current-version check before using a stored credential (P92) | Applied |
| G40 | ARCH 11 | `require` on the negotiated group, after HelloRetryRequest and for resumption (P93) | Applied |
| G41 | ARCH 4.4, 9, 10 | Durable, shared taint store for session taint and the principal floor; deny or `restricted` when it is unreadable or has no record (P94; PR-arch-1). POLICY 8 to align by its owner | Proposed 2026-12-09, pending P0a |
| G42 | ARCH 4.1; LEDGER 2.2; DLP 7.3 | No length or size field of any content in decision records; owner decision on coarse buckets (P64; PR-arch-3) | Proposed 2026-12-09, pending P0a |
| G43 | ARCH 7, 9 | Key-shaped values rejected in every mode; client query string never carried upstream (P11; PR-arch-5) | Proposed 2026-12-09, pending P0a |
| G44 | ARCH 6, 9 | User assertion required by principal registration; deny before credential selection (P9; PR-arch-6) | Proposed 2026-12-09, pending P0a |
| G45 | ARCH 4.2 | Sampling bound to the originating session's taint, completion checked as a sink of the server (P95; PR-arch-7) | Proposed 2026-12-09, pending P0a |
| G46 | LEDGER 2.7, 2.9 | Freshness against a trusted latest anchored head (P96; PR-crypto-design-2) | Concern and direction recorded 2026-12-09, for the cryptographic reviewer |
| G47 | LEDGER 2.8 | New trust root after prefix deletion tied to retention and the anchor store (P97; PR-crypto-design-3) | Concern and direction recorded 2026-12-09, for the cryptographic reviewer |
| G48 | DLP 3.5, 9.2; ARCH 4.3 | Rehydrate at URL-terminating boundaries, re-parse after rehydration, bare autolinks (P98; PR-crypto-design-4) | Proposed 2026-12-09, pending P0a |
| G49 | DLP 7.1 | DLP window in normalised characters; cap runs that normalise away; padded corpus cases (P99; PR-crypto-design-5) | Proposed 2026-12-09, pending P0a |
| G50 | VAULT 1.10; DLP 10.3, 10.4 | Time-bucketed keys, stated shredding granularity, snapshots in C7 (P100; PR-crypto-design-6) | Concern and direction recorded 2026-12-09, for the cryptographic reviewer |

Inconsistencies between drafts:

| X | Drafts | Inconsistency | Resolution |
|---|---|---|---|
| X1 | ARCH 2.1 vs POLICY 10, 12 | Gateway policy as a separate document type with `schema_version = 1` (ARCH) vs one unified file with `schema_version = 2` that `policy check` also reads (POLICY) | One unified document kind (`kind = "aegisq-policy"`, `schema_version = 2`) for data-in-use policy, which may carry `[crypto]` and `[discovery.ai]`; v1 rule files keep loading unchanged and gain only optional AIBOM keys (ARCH 2.1, POLICY 10, AIBOM 6) |
| X2 | ARCH 3, 9; LEDGER 2.2 vs POLICY 7 | Mode names `redact/reroute` vs `transform` | `transform` everywhere; "redact/reroute" is named as the owner's term for it |
| X3 | ARCH 5 vs POLICY 7.3 | Unknown fields "reported in observe" vs denied in every mode | Denied in every mode, `observe` included (owner decision to confirm) |
| X4 | ARCH 2, 10 vs POLICY 6.1, 14 | Policy bundles "signed" vs SHA-256 pinning with signatures deferred | SHA-256 pinning in W1; signatures deferred and G-CRYPTO |
| X5 | ARCH 4.1 step 9 vs LEDGER 2.2, 2.10 | Class and destination as keyed commitments in W1 vs no commitments in W1 and `destination_id` plaintext by default | No keyed tags in the W1 MVP; class hiding is a per-deployment owner decision; keyed tags in W1-late after review |
| X6 | ARCH 4.3 vs DLP 3.1, 3.3 | ARCH lacks the "never inside a URL" rehydration condition and describes a fixed-length hold-back | ARCH 4.3 now carries all four conditions, tagged-only rehydration and the prefix-suffix hold-back; overflow is an internal error (deny in enforcing modes); DLP 3.5 fixes the order |
| X7 | ARCH 2.1 vs AIBOM 3.4 | API-key findings "may be waived like any other" vs inline suppression never applies and waiver is an owner decision | Inline suppression never applies; waiver by path with `until` from a protected file is the default, waivability an owner decision (ARCH 2.1, AIBOM 3.4) |
| X8 | POLICY 9.1 vs 9.2 | `on_exceed` values `deny`, `warn`, `reroute` vs `kill` | `on_exceed` is `deny`, `warn`, `reroute` or `kill` |
| X9 | POLICY 1, 5 | Links to `docs/design/gateway.md` and `docs/design/vault.md`, which do not exist | Links fixed to the real sibling files |
| X10 | POLICY 1 vs ARCH 8 | Bypass detected by `aegisq probe` vs a separate egress canary | Egress canary in the gateway project; `probe` semantics unchanged |
| X11 | ARCH 14, DLP 11 vs POLICY 14 | Pseudonymization in W1-late vs W2 | W1-late at the earliest after review, otherwise W2, in all three |
| X12 | VAULT 1.8, ARCH 14 | RFC 9936 marked "to confirm" | Cited as RFC 9936 (published March 2026) |

## Answers to the W1 pre-review

The confirmed architecture and cryptographic-design findings of [w1-ai-prereview.md](../review/w1-ai-prereview.md) (commit 204d181), and where each is answered. "Answered" means the design text now carries a proposed fix; it is still a proposal for the P0a reviewers. "Open question" means the text records the concern and a proposed direction and leaves the decision to the named reviewer. The findings on data-policy.md (PR-policy-design) are answered there, by workstream W1-18c. The refuted and split findings (PR-arch-2, -4, PR-crypto-design-1, -7, -8) are unchanged and wait for the human decision the pre-review asks for.

| Finding | Answer | Where | Rows | Status |
|---|---|---|---|---|
| PR-arch-1 | Session taint and the principal floor move to a shared taint store; an unreadable store denies, and a minted session with no record is `restricted`, in enforcing modes | ARCH 4.1 step 3, 4.4, 9, 10, 11, 15 decision 13 | P94 (new), P29, P37 | Answered (proposal, pending P0a). data-policy.md section 8 still describes taint without its storage; aligning it is for that document's owner |
| PR-arch-3 | Decision records carry no byte, character or token count or other length of content; the partial-delivery record keeps a flag, not a byte count | ARCH 4.1 step 9; LEDGER 2.2; DLP 7.3 | P64 | Answered (proposal, pending P0a); coarse size buckets are an open question for the owner (ARCH 15 decision 12) |
| PR-arch-5 | Key-shaped values are rejected in every mode, `observe` included; the client query string never reaches the upstream URL | ARCH 7, 9, 15 decision 9 | P11 | Answered (proposal, pending P0a). The PLAN_2.0 W1-10 text and data-policy.md section 15 item 3 already state or recommend the rejection without a mode qualifier |
| PR-arch-6 | The user-assertion requirement is a property of the principal registration, required by default for agents; a missing assertion is denied before credential selection | ARCH 6, 9 | P9 | Answered for enforcing modes (proposal, pending P0a); whether it also blocks credential injection in `observe` and `warn` is an open question for the P0a security reviewer |
| PR-arch-7 | Sampling is denied in W1; later it is bound to the originating session's taint and the completion is a sink of the requesting server | ARCH 4.2 | P95 (new), P46 | Answered (proposal, pending P0a) |
| PR-arch-8 | P4 and P11 now cite P17 (unknown request fields), not P10 and P12; a test checks every row and gap citation in docs/design/ | This document | P4, P11 | Answered (`crates/aegisq-cli/tests/design_threat_refs.rs`) |
| PR-crypto-design-2 | `ledger verify` checks freshness against a trusted latest anchored head, or reports freshness as not verified; 2.9 corrected | LEDGER 2.7 check 5a, 2.9, C13, S8 | P96 (new), P63 | Open question for the P0a cryptographic reviewer: how the head is trusted, and the exit status without it |
| PR-crypto-design-3 | A new trust root after prefix deletion must be in the anchor store and older than the retention period in force or named in an anchored deletion event; the writer refuses early deletion | LEDGER 2.8, C13, S8 | P97 (new), P65 | Open question for the P0a cryptographic reviewer (C11 to C13) |
| PR-crypto-design-4 | Rehydration only at URL-terminating boundaries of the client grammar, a second parse after rehydration that undoes it outside plain text, and bare autolinks in the channel table | DLP 3.5, 9.2; ARCH 4.3 | P98 (new) | Answered (proposal, pending P0a); the client grammars to model are an open question for the P0a security reviewer |
| PR-crypto-design-5 | The DLP window counts normalised characters; runs that normalise away are capped and count as a hit; raw bytes per window bounded; padded corpus cases | DLP 7.1, 7.2 | P99 (new) | Answered (proposal, pending P0a); the cap values are an open question for the P0a security reviewer |
| PR-crypto-design-6 | Time-bucketed keys per (tenant, class, period); the shredding claim states its granularity; snapshots and backups inside the C7 claim | VAULT 1.10, C7; DLP 10.3, 10.4 | P100 (new), P69 | Open question for the P0a cryptographic reviewer (C7) and the owner (VAULT decision 5) |

## Out of scope

- Correctness or safety of model answers, and harmful actions a subverted model takes within allowed permissions.
- Provider-internal controls (their retention, training, staff access, region), beyond what a contract states.
- Endpoint security of developer machines and browsers.
- Side-channel attacks on TEEs and on the gateway host.
- Supply-chain verification of gateway releases; it needs rows like T35 in the gateway repository.
- Legal adequacy of any control. The ledger and reports support evidence for an assessment; they do not show that an organisation meets a regulation.
