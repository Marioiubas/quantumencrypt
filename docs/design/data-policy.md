# Design: data-in-use policy (an extension of aegisq-policy)

Status: **UNREVIEWED design proposal (P0a)**. No enforcement of it is built: there is no gateway. The file format, the lint, the resolver, the decision engine and `policy test` exist in the command-line tool behind the experimental feature, unreviewed; the "As built" notes say where the tool and this text differ. It is written for the owner and for the independent human reviewers of the P0a threat-model and architecture review. Everything it proposes stays outside the 1.0 stability contract ([STABILITY.md](../STABILITY.md)) until a later release adopts it explicitly. Items marked **G-CRYPTO (proposal, not approved)** or **G-SEC** need the human review that [REVIEW_GATES.md](../REVIEW_GATES.md) describes before any code.

Revised 2026-12-24 to answer the AI review of 2026-12-23 (findings F2, F4, F5, F41, F43, s1-1, s1-12), which is not a human review: credentials are denied in every mode (4.4, 7.1), drift of the TLS identity is never relaxed (5.2), no transform declassifies `restricted` until the owner decides decision 6 (5.3), `declassify` acts on the taint version that was reviewed (8.1, 8.2), counters are shared and reserved before sending (9.1), kill-switch state has a maximum age (9.2), and since the findings U10-F1 to F16 on the engine, a project is held to its org by the engine itself (6.2) and a reroute target is judged at every class (5.3). Each change is a proposal awaiting human review.

Revised again on 2026-12-24 to answer the second AI review, of 2026-12-24 (findings P0Ab-1 to P0Ab-15, with the numbers of its two reports, P0A-r1 and P0A-adv). It is not a human review either, and this revision is not approved. Changed: when a transform lowers the class, and that a request is denied when the condition is not met (4.3, 5.3 step 6, P0Ab-1); how several flows that require the same transform are merged (5.3 step 6, P0Ab-7); a label that no map names is `restricted` and is reported (4.2, P0Ab-11); dates are UTC calendar days (6.3); an unknown provider thread is `restricted`, and lowering the floor is an operation of its own (8.1, 8.2); what a limit counts, over which window and in which units (9.1); the generation of a policy bundle (6.1). In every conflict between two texts the stricter one was kept.

Related designs in the same round: the component map and gateway ([privacy-architecture.md](privacy-architecture.md)), custody and the audit ledger ([vault-and-ledger.md](vault-and-ledger.md)), transforms and DLP ([pseudonymization-dlp.md](pseudonymization-dlp.md)), AIBOM discovery ([aibom.md](aibom.md)) and the threat model ([privacy-threat-model.md](privacy-threat-model.md), rows P1 to P139 and gaps G1 to G94). This document defines only the *policy*: the data model, the decision function and the files that carry them. Enforcement belongs to the gateway; evidence belongs to aegisq-report.

## 1. Purpose and non-goals

AegisQ today evaluates an organisation's crypto-migration rules against scan reports ([POLICY.md](../POLICY.md)). The owner's new objective is to let a business control how its data is stored, transmitted, accessed and processed, including when it uses external AI providers. Post-quantum encryption in transit does not stop a conventional provider from reading plaintext during inference. So the business needs a way to say, as data: *which* data may go *where*, *in what form*, under *which* enforcement mode.

This document extends aegisq-policy with that model, so one engine decides both crypto posture and data-in-use posture.

Goals:

- One policy file format, org -> project inheritance, the same waiver discipline as `policy check`.
- A pure decision function: given a policy and a set of request facts, it returns a decision and the rule ids behind it. No I/O, no clock except a given `as_of`, no network.
- Offline testability: `aegisq policy test` replays fixtures in CI, as `aegisq diff` compares reports.
- Earliest buildable pieces ship in the `aegisq` CLI as additive 1.x features, with no gateway.

Non-goals:

- The policy engine does not see the network. It cannot prevent bypass. Bypass is prevented, partly, by network controls outside AegisQ and detected by AIBOM scans and by the gateway project's egress canary, which is separate from `aegisq probe` (whose 1.x allow-list semantics do not change); see [privacy-architecture.md](privacy-architecture.md) section 8 and section 13 below.
- The policy engine does not verify provider promises. Zero data retention (ZDR), retention periods, training use and processing region are contractual facts the operator declares. AegisQ never calls a destination "verified ZDR".
- No policy file contains a secret value. Credentials are referenced by name; custody is the vault's job.
- No expression language, includes, URLs that are fetched, or code in policy files, as today.

## 2. Principles

1. **Data only, typed, unknown keys rejected.** Same as rule files today (T26 in [THREAT_MODEL.md](../THREAT_MODEL.md)).
2. **Default deny for data in motion.** A flow that no rule allows is denied. A destination that is not declared is unknown, and unknown is denied.
3. **Provenance first, content second.** A fail-closed decision rests primarily on where the data came from (labels, source bindings, taint). Content detectors (DLP, classifiers) can only *raise* a class or add a category; they never lower one, and a fail-closed outcome is never justified by a detector alone being silent. Detectors are probabilistic; provenance is a recorded fact (lead note 4).
4. **Declared, not verified.** Destination attributes that the gateway cannot measure are labelled `declared` with who declared them and until when.
5. **Children only tighten.** A project can restrict what its org allows, never widen it, except through an expiring, named, logged waiver.
6. **Every decision is explainable and reproducible.** A decision names its rule ids and the facts it used, and the same policy and facts give the same decision on any machine.
7. **No plaintext in decisions.** Decision records carry classes, categories, rule ids, destination ids and counts, never prompt or tool content.

## 3. The decision model

```
decision = evaluate(effective_policy, facts, as_of)
```

`facts` is everything the gateway (or a test fixture) supplies:

| Fact | Example | Trusted because |
|---|---|---|
| `principal` | `spiffe://corp/ns/support/sa/triage-agent`, or an OIDC subject | The gateway authenticated it (mTLS/SPIFFE, OIDC workload identity) |
| `scope` | `org=corp`, `project=support`, `env=prod` | Derived from the principal's registration, never from a client header |
| `operation` | `llm.chat`, `llm.embed`, `mcp.tool_call`, `tool.result`, `rag.retrieve` | The gateway parsed the request to a known schema |
| `destination` | `openai-eu-gpt` (a declared destination id) | Matched from exact host, port, path and TLS identity |
| `source_labels` | `{class = "confidential", categories = ["pii"]}` per input part | Connector metadata, data-store labels, or an authenticated upstream allowed to assert labels |
| `session_taint` | high-water class and category set of the session | The gateway's session table (section 8) |
| `detections` | `[{detector = "email", count = 3}, {detector = "aws-access-key-id", count = 1}]` | Content detectors; counts and names only, never values |
| `counters` | requests, bytes, distinct entities in the window | The gateway's counters (section 9) |
| `kill_switch` | active switches | The operator's control channel (section 9) |
| `drift` | `redirect`, `san-changed`, `region-header-mismatch`, `model-id-mismatch` | Gateway observation of the destination response |

The output:

| Field | Meaning |
|---|---|
| `outcome` | `allow`, `allow-with-transform`, `reroute`, `warn`, `deny` |
| `would_be` | The outcome before the enforcement mode was applied (so observe mode still records "would deny") |
| `effective_class` | The class used for the destination check, after a declassifying transform whose lowering is honoured (5.3, step 6). Session taint never uses this value (section 5.3) |
| `transform` | `none`, or every transform applied, each kind once, in application order and joined with `+` (for example `drop-field+redact`), with their parameters. For a reroute, the transforms of the target's decision (5.3). *Changed in answer to the pre-review (PR-policy-design-2, -3):* this was a single transform |
| `reroute_to` | A destination id, when rerouted |
| `rules` | Every rule id that matched, the deciding one first |
| `not_lowered`, `unmapped_labels` | Parts and categories on which no transform acted (P0Ab-1), and the parts whose label no map names (P0Ab-11). Indexes and names from the policy only; the text of a label is never written |
| `waivers` | Waiver ids applied |
| `mode` | The mode in force for this scope: `observe`, `warn`, `transform` or `fail-closed` (section 7). `transform` is the owner's "redact/reroute" step; every design in this round uses these four identifiers |

Because the function is pure, the CLI can run it without a gateway. That is what makes linting, inheritance resolution and `policy test` buildable first.

## 4. Data classes

### 4.1 The four classes

The classes are fixed and ordered: `public < internal < confidential < restricted`. They are not configurable, so every org and every tool that reads a decision means the same thing. An org gives each class a description and may add *categories*: orthogonal tags such as `pii`, `phi`, `pci`, `credentials`, `source-code`, `customer-content`, `legal-privilege`. Categories let a rule say "confidential PII may go to destination X only pseudonymized" without inventing new classes.

`credentials` is a built-in category with a built-in invariant (section 4.4).

### 4.2 How data gets a class

Each input part (a message, an attachment, a tool result, a retrieved chunk) gets a class from every applicable source below. Its class is the **maximum** of all of them. Only an explicit declassifying transform (section 5.3) lowers the class *for a given destination check*, and the original class is kept for rehydration and audit.

| Order | Source | Example | Notes |
|---|---|---|---|
| 1 | Authoritative label | A document label from a labelling system, a DB column tag, a bucket tag, read by a connector | Connector-specific; the policy names which label values map to which class. A label that the map does not name gives `restricted` (below) |
| 2 | Source binding in policy | `[[source]] match = { mcp_server = "crm", tool = "get_customer" }`, `class = "restricted"`; path globs, DB schema/table/column, bucket, vector-DB collection | The main mechanism in W1 |
| 3 | Principal or scope default | Project `support` defaults to `confidential` | Applies when nothing more specific exists |
| 4 | Session taint | The session already holds restricted data | Section 8 |
| 5 | Asserted label | An authenticated upstream sets a label header | Accepted only from principals the policy lists in `label_asserters`; such a label can raise, never lower |
| 6 | Content detectors | An e-mail address, an IBAN, a key pattern | Second line only: raises class, adds categories |
| - | Nothing applies | | `default_class`, which the org MUST set; this design recommends `confidential` |

A part that gets no category from a source binding carries the built-in category `uncategorised` (section 5.3, step 5), whatever a detector or credential detector adds to it: since W1-19e a detection adds its categories beside the part's own and never takes `uncategorised` away.

**A label that the map does not name is `restricted` (normative; P0Ab-11, threat row P133).** A label that is present says that somebody classified the data. If the policy does not know the label, the class is unknown, and unknown is never treated as harmless. So a part whose authoritative label has no entry in `[labels] map` has the class `restricted`. The comparison is exact, code point for code point: no trimming, no case folding, no normalisation. An empty string is a label, and without a map every label is unmapped. The same holds for a label asserted by a listed asserter; from any other principal an asserted label is ignored, as below. The label gives no category. The decision reports `aegisq.unmapped-label` and the index of the part, never the text of the label, which is input. The range of classes at which the request is decided (5.3, step 5) still starts at the class that the part has without the label, so an unknown label can not lift a deny. Before this change such a label counted as no label, and the part fell to `default_class` without a word. A connector that can not read a label at all reports an error, and the request is denied; it does not report "no label".

A request from an ordinary client can never lower its own class. A header like `x-aegisq-class: public` from a workload is ignored unless the workload is a listed label asserter, and even then it cannot lower a class established by rows 1 to 4.

### 4.3 Detectors as a second line

Detectors run on content after provenance. Their results are names and counts. A detector hit can:

- raise the effective class to the class the policy assigns to that detector;
- add a category;
- trigger a transform (for example, redact matches) in modes that allow transforms.

A detector pass never lowers a class, neither by a hit nor by the absence of one: a part in which no detector fires, or in which every match was redacted, keeps the class its provenance gives it (P0a review finding PS-01). The only way down for a destination check is the rule of section 5.3, step 6. That rule does not ask what a detector found. It asks whether a transform acts on every category that the part has, by dropping the fields or through a detector that the org has declared to find all of that category (P0Ab-1). A detector miss never allows anything a provenance class would deny, and, since W1-19e, a detector hit never allows anything a miss would deny: what a detection adds is covered in a view of its own, and the request is decided at its class before and after the detector's raise (section 5.3, step 5, "Coverage per data part"). Lint warns when a flow rule's only condition is a detector (`match.detected` without a class or source condition) and the rule is an allow, because such a rule makes a detector miss an allow.

### 4.4 Built-in invariant: detected or source-bound credentials are denied

As `aegisq.private-key` is built in for `policy check`, a built-in rule `aegisq.credential-egress` denies any outbound part that carries the `credentials` category (from a source binding or a credential detector) to any destination, in every mode, `observe` included (s1-12; owner decision 3 keeps the choice open, and this is the rule in force until it is taken). A leaked credential cannot be recalled, so observing the leak is not a useful middle way. No transform takes the deny away, and removing the detected credential from the request does not either (adv-20). No waiver can name it, and no rule can use an `aegisq.*` id. Detection records only the provider or pattern name and the location (message index, field path), never the value, consistent with T1. The decision engine of the command-line tool already decides so.

Residual risk: the invariant fires only on credentials that a detector recognises or that come from a bound source. A key that is encoded, split across parts or fields, or in a format no detector knows, passes unseen ([pseudonymization-dlp.md](pseudonymization-dlp.md) sections 4.1 and 4.3; threat rows P22 and G8). The primary control is credential brokering: workloads hold no provider keys ([privacy-architecture.md](privacy-architecture.md) section 7).

## 5. Destinations and destination policies

### 5.1 Destinations are typed records

A destination is not a hostname. It is a record that the org declares once and that every flow rule refers to by id.

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Stable id, `[a-z0-9-]{1,64}` |
| `kind` | yes | `llm`, `embedding`, `mcp-server`, `tool-http`, `vector-db`, `internal-model` |
| `provider` | yes | Free text for people (`openai`, `anthropic`, `google`, `azure-openai`, `self-hosted`) |
| `api` | yes | Wire schema the gateway parses: `openai-chat`, `openai-responses`, `anthropic-messages`, `gemini-generate`, `mcp`. The gateway refuses requests whose fields it does not know (lead note 8) |
| `deployments` | yes for `llm`/`embedding` | Exact model or deployment ids allowed. A response naming another model is drift |
| `endpoints` | yes | Exact `host:port` and optional path prefixes. No wildcards |
| `tls.server_names` | yes | Expected certificate names (checked as for any TLS client) |
| `tls.spki_pins` | no | Optional SPKI SHA-256 pins with an expiry. **G-SEC** (pinning breaks on provider key rotation; it is a policy choice, not a new construction) |
| `region` | yes | Operator-declared processing region, for example `eu-west` |
| `jurisdictions` | yes | Operator-declared legal jurisdictions, for example `["eu"]` |
| `retention` | yes | Declared: `zdr-contracted`, `days:N`, or `unknown` |
| `training_use` | yes | Declared: `excluded-by-contract`, `opt-out-configured`, `unknown` |
| `tee` | no | `none` (default) or `required`. `required` is P2; until attestation is designed and approved, a destination with `tee = "required"` is unreachable (fail closed) |
| `credential_ref` | no | Name of the credential the gateway injects, never a value (custody design) |
| `declared_by`, `declared_on`, `review_by` | yes | Who declared the contractual attributes, when, and the date after which the declaration lapses |
| `evidence` | no | An https link to the contract or DPA. Shown to people, never fetched |

A declaration counts from `declared_on` to `review_by`, both days included (normative; changed after the review of 2026-12-24, U10b V9-2 and V9-3). Outside that time `retention` and `training_use` are read as `unknown`, so rules that require `zdr-contracted` stop allowing that destination. The same holds for `jurisdictions`, which are declared by the same person in the same way: then no `require.jurisdictions` is met. Until this change a declaration dated in the future counted at once (with a warning of the lint), and the jurisdictions never lapsed. An org destination waiver keeps a declaration that has lapsed; it never stands for one that nobody has made yet. Lapsing is visible in lint and in `policy test` output for an `as_of` past the date.

### 5.2 Drift

The gateway reports drift facts; the policy decides what they mean. Drift signals the gateway can observe:

- an HTTP redirect away from a declared endpoint (the gateway never follows it);
- a certificate whose names differ from `tls.server_names`, or a pin mismatch;
- a response header that names a region or model differing from the declaration (where a provider sends one; provider-specific and best effort);
- a response that names a model id outside `deployments`.

Default: any drift is `deny` for that request and raises a `destination-drift` event. A policy can relax this to `warn` per destination only in observe or warn mode, and only for the last two signals (a region or model header, a model id). A redirect and a mismatch of the certificate name or pin are never relaxed (F41): they mean that the peer is not the declared destination, and the TLS layer refuses such a peer in every mode before the policy is asked ([privacy-architecture.md](privacy-architecture.md) sections 11.2 and 11.7). Drift detection supports evidence that traffic went to the declared endpoint. It does not show where the provider processed or stored data.

### 5.3 Destination policies (flows)

A flow rule is a cell of the matrix **class x destination x transform x mode**:

```toml
[[flow]]
id = "conf-pii-to-eu-llm-pseudonymized"
match = { class = ["confidential"], categories = ["pii"], destination = ["openai-eu-gpt"], operation = ["llm.chat"] }
require = { retention = ["zdr-contracted"], jurisdictions = ["eu"] }
transform = { kind = "pseudonymize", categories = ["pii"], rehydrate_to = ["principal"] }
outcome = "allow-with-transform"
```

This flow sets no `declassifies_to`: the data leaves as `confidential`, and the org says in words that the destination may have it after this transform.

Evaluation:

1. Collect every flow rule whose `match` holds for the facts.
2. A rule's `require` checks destination attributes (declared, in force, not lapsed: 5.1). A rule whose `require` fails is a deny for that request.
3. Combine by restrictiveness: `deny > reroute > allow-with-transform > warn > allow`. The most restrictive matching outcome wins. Rule order does not matter. This avoids "first match" surprises and makes inheritance monotone (section 6).
4. No matching rule: `deny` (rule id `aegisq.default-deny`).
5. **Every category must be covered (normative; changed in answer to the pre-review, PR-policy-design-1).** A permissive outcome (`allow`, `warn`, `allow-with-transform`) stands only if each category of the request is covered by a matching flow with that outcome: the flow's `match.categories` names the category or is absent, and for `allow-with-transform` the flow's `transform.categories` names it or is absent. If any category is not covered, the request falls to the default deny (`aegisq.default-deny`, step 4), which is final in every mode. Before this change the category match was any-of: a flow for `pii` also let the request's `pci` or `customer-content` through, under a transform that touched only the PII.

   **Content with no category (normative; changed in answer to the owner, W1-19a).** A data part that gets no category (no binding, detector or credential detector gives it one) carries the built-in category `uncategorised`, as does a request without parts. It is covered only by a flow whose `match.categories` names it (and, for a transform, whose `transform.categories` names it or is absent). A flow without `match.categories` still matches such content but does not cover it (W1-19c, below). `uncategorised` cannot be declared in `categories.names`, given by a source binding or added by a detector; flows, limits and waiver grants may name it, and a waiver grant that lists categories must list it to reach such content. The session taint adds the categories it recorded. Before this change, content with no category was not checked for coverage, so a confidential request with one PII detection and other, uncategorised confidential content was decided by the PII flow alone.

   **Only a named `uncategorised` covers uncategorised content (normative; the owner's strict reading of 2026-12-09, W1-19c).** From W1-19a until this change, a flow that left `match.categories` out covered `uncategorised` as it covers every category. Now it does not: such a flow matches uncategorised content (matching is unchanged) but only a flow that names `uncategorised` in `match.categories` covers it, so content that nothing classified reaches a permissive decision only where the policy says so in words. A policy whose broad flows (`match = { destination = [...] }`) carried unclassified content before needs a flow that names `uncategorised` beside them, as the example org does (`uncategorised-to-internal-model`, `public-internal-uncategorised-anywhere-declared`). `policy lint` warns about every allowing flow without `match.categories` when no flow of the policy (or of its org, when linted with `--parent`) names `uncategorised` in `match.categories` (`uncategorised-not-covered`); a transform, limit or waiver grant that names it does not silence the warning, because it does not cover. Waiver grants follow the same reading since W1-19d (6.3): a grant without `categories` reaches every category except `uncategorised`. Until W1-19e a residual risk was recorded here: coverage was by the request's category set, so a policy that denies uncategorised content but allows a category that a detector adds could be loosened by content that makes the detector fire (an e-mail address added to otherwise unclassified text gave the part `pii`, and the part no longer carried `uncategorised`). Coverage per data part (below) closes it.

   **Every source and every detection must be covered (normative; changed in answer to the owner, W1-19a).** For a permissive outcome, each source binding id of the request must be covered by a matching permissive flow whose `match.source` names it or is absent, and each detection (a detector that fired) by one whose `match.detected` names it or is absent. Matching stays any-of; coverage is all-of, as for categories. Anything not covered falls to the default deny of step 4. Before this change a flow for one source let a request that mixed it with an unmatched source through.

   **Coverage per data part (normative; the owner's choice of 2026-12-13, W1-19e).** Coverage is decided for each data part separately, and a request is allowed (with or without a transform), warned or rerouted only if every part is covered; a detector adding a category to one part must never make a request pass that would be denied without the detection.

   - A part's *provenance view* holds what its provenance gives it: the categories of its source bindings (`uncategorised` when they give none) with the session taint's categories, which colour every part, and the ids of the bindings that match it. A part that no source binding matches has the built-in source `(unbound)` instead, which is not a valid id, so no flow can name it and only a flow that leaves `match.source` out covers it: it counts as an unmatched source. A request without parts is one such part.
   - Each detection that fired on a part adds a *detection view*: the provenance view's sets, the categories the detector adds (`credentials` for a credential detector) and the detector's name. A detection never takes `uncategorised` away.
   - A view is covered when each of its categories, sources and detections is covered as above by a matching flow whose match also holds for the view's own sets, or when a matching `reroute` flow matches the view, which takes all of it to its target to be decided again there.
   - Flows still match the request by the unions of its parts' sets, and the most restrictive matching flow decides (step 3); a `deny` stands as before. A `reroute` now needs every part covered, as a permissive outcome does, and so does a reroute or transform that `transform` mode puts in place of a replaceable deny (7.1). An uncovered request falls to the default deny, which is final.
   - A detector can raise the class (4.3), and flows need not be monotone in the class (a policy may allow `confidential` data where it has no rule for `internal` data). The request is therefore decided at every class from its *provenance class* (bindings, labels, `default_class`, asserted labels and session taint, without detector raises) up to its class, and the most restrictive decision stands (since 2026-12-24 the range starts lower; see the next bullet); among equals, the one at the higher class, with the transforms every equal decision requires, and two reroutes to different targets deny (`aegisq.reroute-failed`). Before the code review of 2026-12-14 (AQ-02) the higher class's decision replaced the lower one whole, so a detection that raised the class could drop a transform the lower class required. `would_be` is the most restrictive over those classes too, and the decision reports the request's class. Where no detector raised the class this is the one decision at the request's class.
   - *Where the range starts (changed 2026-12-24, U10-F16; replaces "provenance class" in the bullet above).* The lowest class decided is that of the request's lowest part, from source bindings, the label map and `default_class` only. An asserted label and the session taint raise the class and add views; they never take a class out of the range, and they never stand in for a category of the part itself. So a label or a taint cannot lift a deny either. The strict consequence is intended: an asserted `restricted` label on `internal` data is denied where `confidential` data would be, even if the policy reroutes `restricted` data.

   So a flow that matches only through another part, or only through a detection, covers nothing of a part's own provenance, and a detection only adds what has to be covered and can only raise the class: adding a detection to any part never turns a deny into an allow (a property test over generated policies and requests checks it). A permissive flow keyed by `match.detected` now covers only what detections add. The W1-19a rule that every detection be covered holds inside each detection view, where a flow that covers the part's provenance also matches and covers the detector's name, so what remains to cover is the categories the detection adds. The e-mail example of the residual risk above is denied: otherwise unclassified confidential text with an e-mail address carries `pii` beside `uncategorised`, and the PII redaction flow covers only the first. The example org adds the binding `directory-people` (staff records, `pii` only) for the redaction cases its fixtures keep. Before this change coverage was by the request's sets: a flow that covered a category through one part covered it in every part, a part with no source binding added no source, a reroute needed no coverage, and a detection could replace `uncategorised` by what it added or make a flow keyed by a higher class apply. Every decision this change alters becomes more restrictive.
6. **Every required transform is applied (normative; changed in answer to the pre-review, PR-policy-design-2).** When the outcome is `allow-with-transform`, the transforms of every matching transform flow are all applied, each kind once, in a fixed order that does not depend on file order: `drop-field`, then `redact` (fields are removed before what remains is redacted). The decision's `transform` names them all (`drop-field+redact`). A pair of kinds that cannot be applied together denies the request; the two kinds of the first version always combine. Before this change the first matching transform flow in file order was the only one applied.

   **Merging flows that require the same kind (normative; P0Ab-7).** For one part and one kind, over every flow that requires it, under both policies (6.2), at every class judged, and over the origin and the target of a reroute:

   - `transform.categories` is the **union** of the lists. A flow without the list means the whole part, and so does the union with it.
   - `rehydrate_to` is the **intersection** of the lists. A flow without the list means `["principal"]`. An empty intersection means that nothing is restored; it is no deny.
   - The order is `drop-field`, `redact`, then `pseudonymize` or `tokenize`, each on what the one before left. `pseudonymize` and `tokenize` for the same category of one part can not be combined, and the request is denied.

   **When the class is lowered (normative; P0Ab-1, threat row P132).** Let `C` be the class at which the request is judged and `T` the lowest `declassifies_to` below `C` among the applied flows (corrected after the review of 2026-12-24, V9-5: this text said the highest. Then one more matching flow with a higher `declassifies_to`, which a detection can bring, would ask for less and lift a deny; deviation D-15 of [FORMAL_POLICY_SPEC.md](../FORMAL_POLICY_SPEC.md)). Without such a flow nothing is lowered, and the class stays `C`. With one, the lowering is honoured only if all of the following hold:

   1. `C` is not `restricted`.
   2. The class's `declassifiable_by` lists the kind of every applied flow that lowers.
   3. For every part whose own class is above `T`, for every view of the part (step 5, "Coverage per data part") and for every category of that view, some applied flow matches the view, has the category in its `transform.categories` (or no such list), and either drops the field, or redacts or pseudonymizes it with a **detector declared for the category**.

   A detector is declared for a category in the org file only: `[categories] detected_by = { contact-email = ["email"] }` is the org's statement that content of this category consists of nothing but values that the listed detectors find. `adds = ["pii"]` at a detector is no such statement: an e-mail address is personal data, but personal data is more than e-mail addresses. `uncategorised` and `credentials` can not be declared. A class that comes from a label, or from a detector or a taint that names no category, counts as `uncategorised` here. So content that nobody categorised is lowered only by dropping it.

   The condition does not ask whether a detector fired. A hit proves nothing about the rest of the part, and a rule "no hit, not lowered" would let one added e-mail address turn a deny into an allow. That each declared detector ran to its end over the whole part is the gateway's duty; where one did not, the transform has failed and the request is denied (`aegisq.transform-failed`).

   **Honoured:** the effective class is the highest class that any applied flow leaves. **Not honoured, for whatever reason:** the class stays `C` and the decision at that class is `deny`, with `aegisq.class-not-lowered`. The deny is final in `transform` mode; `observe` and `warn` record it. Keeping the class alone would not be enough: the flow permits the data *as* the lower class, and where the higher class has no `require` the unchanged names would still leave. An org that accepts `confidential` data at a destination after a redaction, whatever the redaction missed, writes the flow without `declassifies_to`. The decision names the parts and categories on which no transform acted. On the origin side of a reroute the obligations stay, and the condition is asked for the views that no reroute flow takes away; where it is not met there, the request is denied (corrected after the review of 2026-12-24, V9-5: this text left the class at `C` and never denied, so a detection that brings a reroute would have lifted the deny of the rest of the request; deviation D-16).

   Before this change the class was lowered as soon as `declassifiable_by` listed the kind, whatever the transform had done. A list of names labelled `pii` left as `internal` after an e-mail redaction that had found nothing. The declaration can be wrong: what a declared detector misses still leaves, one class lower (residual risk of P132).
7. Built-in invariants (credential egress, kill switch, unknown destination, TEE-required-but-unavailable) are applied after, and cannot be overridden.

**Declassifying transforms.** `pseudonymize`, `redact`, `drop-field` and `tokenize` may lower the *effective* class for the destination check when the policy says so (`declassifies_to`) and the condition of step 6 holds, and only then: a declassification is never implied by a transform, a destination or a detector result. The org decides, per class, whether a transform may declassify it, within the invariant below. Transforms are described in the pseudonymization design.

**Declassification invariant (normative for the first release that accepts `pseudonymize` or `tokenize`; P0a review finding PS-01, proposed, awaiting human review).** Pseudonymization is not anonymization: surrogates leak equality and frequency, and models leak context around them (lead note 3). Therefore:

- No transform, and pseudonymization in particular, declassifies `restricted`. The policy parser refuses a file whose `class.restricted.declassifiable_by` lists `pseudonymize` or `tokenize`, and the engine keeps `restricted` as the effective class even if such a list reached it. **The same holds for `redact` and `drop-field` until the owner decides decision 6 (F43, s1-1):** the safe rule is in force, and it is the same in [pseudonymization-dlp.md](pseudonymization-dlp.md) section 2.3. A redaction removes what a detector found, and what it did not find goes out with the class lowered. By default `restricted` data goes to no conventional external inference destination (a declared `llm` or `embedding` destination with `tee = "none"`), only to `internal-model` destinations, as the example org's `restricted-stays-internal` reroute does; an org that changes that default does so in words in its org file.
- `credentials` content in a request is denied (`aegisq.credential-egress`, section 4.4), also when it could be removed, and is never reversibly pseudonymized or tokenized: a transform flow whose `transform.categories` names `credentials` is refused, and the gateway creates no mapping for it. The parser does not refuse such a flow yet; the engine denies the request all the same (4.4).
- `confidential` content is declassified only by an explicit transform flow that sets `declassifies_to`, whose destination meets its `require`, and only when the condition of step 6 holds: the class's `declassifiable_by` lists the transform kind, and a transform acts on every category of every part (P0Ab-1). `internal` content goes only to declared destinations whose flows allow it; `public` content follows the destination policy.
- A DLP pass alone never lowers a class (section 4.3), and a flow that lowers it needs a declared detector or a field drop for every category (step 6).

As built, the parser refuses the kinds `pseudonymize` and `tokenize` altogether (W1-04), so for these two kinds the invariant has nothing to enforce yet. For `redact` and `drop-field` the engine enforces it since 2026-12-24: whatever a file lists, no transform lowers `restricted` (U10, P0A-F43; test `f43_no_transform_declassifies_restricted_data`). The parser still accepts such a list, and `policy lint` warns about it (`restricted-declassifiable`, `restricted-declassified`; threat gap G75). For the other two kinds it becomes a parser and engine requirement in the same change that accepts either kind ([pseudonymization-dlp.md](pseudonymization-dlp.md) section 2.3).

The condition of step 6 (P0Ab-1), the unmapped label (4.2, P0Ab-11) and the merging rule (P0Ab-7) are asked of the engine of the command-line tool in the same round of fixes. The engine at the reviewed commit lowered the class on `declassifiable_by` alone and gave an unmapped label `default_class`. Its union of `transform.categories` was right already. `rehydrate_to` is not in the format as long as `pseudonymize` is refused.

Policy-level constraints:

- `rehydrate_to` lists sinks cleared to receive original values. Rehydration happens only for surrogates minted in the same session for the same principal, and only into a sink cleared for the original class. The policy names sinks; the gateway enforces them (confused-deputy risk). A mapping is bound to the tenant, project, session, workload identity, effective user, sinks and purpose, policy version and expiry, and restoring a value is authorized again under the current policy when it happens, not only when the surrogate was minted (P0a review finding PS-02; [pseudonymization-dlp.md](pseudonymization-dlp.md) sections 2.2.5 and 3.1). A policy change therefore applies to surrogates already minted.
- **Taint records the pre-transform class (normative).** Session taint (section 8) MUST record the class and categories of the data *before* any transform. Only the destination check of the current request uses `declassifies_to`. A later tool call or output in the same session is checked against the original class (threat rows P31, G15).
- The policy names a transform kind, not a cryptographic construction. If format-preserving encryption (FF1/FF3-1) is ever proposed as a transform kind, it is **G-CRYPTO (proposal, not approved)**; the recommended default is random surrogates from a local, ephemeral session table.

**Reroute.** `outcome = "reroute"` with `reroute_to = "internal-llm"` sends the request to another declared destination, which is then itself checked (no reroute chains beyond one hop; a rerouted request that would itself be rerouted is denied). If the reroute target is missing, hidden, killed or unreachable, the request is denied in every enforcing mode (section 7.1).

**A reroute takes the target's full decision (normative; changed in answer to the pre-review, PR-policy-design-3).** A reroute, and a kill-switch fallback to a destination (9.2), carries the decision the target makes for the same facts: its transforms, its declassification, and its rules and waivers. A target that would transform the request receives it transformed; if that transform fails, the request is denied (`aegisq.transform-failed`) in both enforcing modes. Before this change a reroute forwarded the request untransformed even when the target's own flow required a transform.

**A reroute target is judged as a direct request to it (normative; changed 2026-12-24, U10-F1).** The target is asked at every class from the lowest part's to the request's, for every part, and under both the org policy and the effective one (6.2). A deny or a further reroute at any of them denies the request (`aegisq.reroute-failed`). The obligations of all of them apply together, and so do those of the original destination at every class: a reroute never removes a protection. Before this change the target was asked at the request's class only, so data could reach a target that refuses it when sent there directly.

### 5.4 Data residency

Residency is a destination attribute (`region`, `jurisdictions`) plus a flow requirement (`require.jurisdictions`). An org can set a class-wide requirement:

```toml
[class.restricted]
require = { jurisdictions = ["eu"], retention = ["zdr-contracted"] }
```

which every flow for that class inherits. Enforcement means pinning traffic to the declared endpoints of destinations whose declarations meet the requirement, plus drift detection. It does not show where the provider processed the data. Reports say "declared region", never "data stayed in region".

## 6. Org -> project inheritance

### 6.1 Files and resolution

- An **org policy** (`level = "org"`) defines classes' descriptions, categories, destinations, source bindings, flows, modes, limits and crypto posture.
- A **project policy** (`level = "project"`) names its parent by SHA-256: `extends = { sha256 = "..." }`. The CLI and gateway are given both files; the parent is never fetched. A hash mismatch is an error (exit 2), as `--policy-sha256` is today.
- An optional third level (`environment`) follows the same rules. Deeper chains are refused (owner decision).

`aegisq policy resolve` produces the **effective policy**: a single fully expanded file with its own SHA-256 and the hashes of the files it came from. The gateway loads only effective policies.

**A bundle has a generation (normative; adv-24, threat row P23).** A hash alone does not tell an old bundle from a new one: an effective policy of last month has a good hash, and whoever restores the file and its pin together brings back a looser policy. So the channel that delivers the pin ([privacy-architecture.md](privacy-architecture.md) section 10) delivers a generation with it, a whole number that only rises. A replica refuses a bundle whose generation is lower than the highest one the deployment has accepted, and one with the same generation and another hash. The highest accepted generation is kept in the shared enforcement store and, like the freshness value of [vault-and-ledger.md](vault-and-ledger.md) section 1.3.2, outside whatever is restored with the bundle. If it can not be read, no new bundle is loaded and the maximum staleness runs. Going back to the content of an earlier policy is a new generation, and a reviewed change.

### 6.2 What a child may do

The rule is: for every set of facts, the child's decision is at least as restrictive as the parent's.

**The engine guarantees it, not the resolver (normative; changed 2026-12-24, U10-F2 to F8).** An effective policy carries the org file it was resolved from, byte for byte, and the engine decides every request twice: under the org policy and under the effective one, each classifying the request by its own rules. The most restrictive decision stands, with the obligations of both; two reroutes to different targets deny. So a project can only add restrictions, whatever its file contains. The checks below remain as early diagnosis for the author of a project file. They are not exact: the AI review of 2026-12-23 found seven kinds of project file that passed them and loosened the merged rules. Such a project still resolves, and its loosening has no effect.

A purely structural check is not enough (threat rows P24, G9): a child that adds a source binding can assign a class lower than the one the parent would have assigned through `default_class`, and a child that hides a destination can remove the target of a parent reroute or kill-switch fallback. The resolver therefore checks outcomes, not only syntax:

- **Outcome-based binding check.** A child binding MUST NOT assign a class lower than the class the parent policy would assign to the same source, `default_class` included.
- **Reroute and fallback targets are protected.** A child MUST NOT hide a destination that any parent flow uses as `reroute_to` or that the parent `[kill_switch]` uses as a fallback.
- **Closed list.** Any element not listed in the table below is refused in a child policy (exit 2), not ignored.
- The resolver is **G-SEC**: fuzz target, differential tests that compare parent and child decisions over generated facts, and human review.

| Element | Child may | Child may not |
|---|---|---|
| Classes and categories | Add categories (they only add conditions) | Change class order or descriptions' meaning |
| `default_class` | Raise it | Lower it |
| Source bindings | Add bindings whose class is at least what the parent would assign; raise a bound class | Lower a parent binding's class; add a binding below the parent's effective class for that source (including `default_class`) |
| Destinations | Remove (hide) parent destinations that no parent flow or fallback uses as a target; narrow `deployments`, `endpoints`; shorten `review_by` | Add a new destination; widen any list; change declared attributes; hide a reroute or fallback target |
| `[labels]` | Map a label to a higher class | Add a label asserter; map a label to a lower class; map a label that the org does not name to anything below `restricted` (P0Ab-11); remove a `label_asserters` entry (it removes a class raise) |
| `[categories] detected_by` | Nothing | State or change it (org file only, P0Ab-1) |
| `[[detector]]` | Raise `raises_to`; add categories | Remove a detector; lower `raises_to` |
| `[kill_switch]` | Set a stricter fallback (`deny` in place of a reroute) | Add, remove or change operators (org file only); change a fallback to a less restrictive one |
| `[mode].scopes` | Raise the mode of a scope | Lower or remove a scope's mode |
| Flows | Add `deny` and `reroute` rules; add flows with outcome `warn` or stricter for cells the parent allows; add stricter `require` | Add an `allow` or `allow-with-transform` rule for a cell the parent does not allow |
| Transforms | Require a stronger transform (`redact` over `pseudonymize`); add categories to `transform.categories`; remove sinks from `rehydrate_to` | Remove a transform the parent requires; narrow its `transform.categories`; add a sink to `rehydrate_to` (P0Ab-7); set `declassifies_to` |
| Modes | Raise the mode for its scope | Lower the mode |
| Velocity limits | Lower limits | Raise limits |
| Crypto posture | Longer Mosca data lifetime and migration time; earlier deadlines; fewer allowed TLS groups; more deny rules | The reverse |

"Add a new destination" is listed as forbidden because a new destination is new egress. A project that needs one asks the org owners, or uses a waiver.

Reroute in a child is tightening only if the reroute target is a destination the parent already allows for that cell; lint checks this.

**As built (W1-05, UNREVIEWED).** `crates/aegisq-policy/src/data/resolve.rs` implements the two-level case. The effective policy is a TOML document with `level = "effective"` and `resolved_from = { parent_sha256, child_sha256, parent }`, where `parent` is the org file word for word (since 2026-12-24; a file without it, or whose text does not have the digest, is refused, so older effective policies must be resolved again); it lints like an org policy and is never accepted as a parent. A project hides parent destinations with `hide_destinations = [...]`. The table above is applied as a closed list, and every merged result is then checked by outcome: the effective flows must decide at least as restrictively as the org's for the same facts (including when a destination's `require` lapses), and each class a child assigns (`default_class`, source bindings, detectors, labels) must not make any decision less restrictive than the org's. Removing a `label_asserters` entry is refused, because it removes a class raise, and a child flow may not use `declassifies_to`; the table says so since the second revision of 2026-12-24. Because flows need not be monotone in the class (a rule may allow `confidential` and not `internal`), raising a class can loosen a decision; the resolver refuses such a raise rather than accept it, and names the cell.

**Changes in answer to the pre-review (W1-18c, UNREVIEWED).**

- *Transform sets (PR-policy-design-2).* Between two `allow-with-transform` decisions, the child's must apply every transform kind the parent's does; a child decision that drops a required kind is a loosening (`flow-loosens`, `classification-loosens`), even with the same outcome.
- *Coverage (PR-policy-design-1).* The outcome check uses the category coverage rule of 5.3. Because one more category can turn an allow into a deny, matching is no longer monotone in the category set; the resolver's search builds its candidate facts from certificates (a witness for what the child decides, plus, for the parent, a witness of a restrictive flow or, per category, a covering flow) so that it stays exact. A child `allow-with-transform` flow that covers a category the parent left uncovered is refused (`flow-loosens`).
- *Class-keyed elements (PR-policy-engine-1, -2).* A mode scope, velocity limit or waiver keyed by class is not decided by the flows, so the outcome comparison cannot see it. A classification change that moves data out of a class-keyed mode scope (unless a scope at least as broad keeps the mode for the new class), out of a class-keyed limit, or into a class a waiver may loosen and the old class it may not, is refused (`classification-leaves-scope`, `classification-leaves-limit`, `classification-enters-waiver`).
- *Limit actions (PR-policy-engine-4).* A child that turns a parent `reroute` limit into a `deny` limit now resolves: the merge drops the parent's `reroute_to`, which a `deny` limit may not carry. Before this change the allowed tightening always failed to resolve.

**Open questions of W1-18c, answered by the owner on 2026-12-09 (W1-19a, UNREVIEWED).** (1) Content that carries no category is now checked: it carries the implicit `uncategorised` category (5.3, step 5), which a flow that lists categories covers only by naming it (and, since W1-19c, a flow that lists none does not cover it either). (2) `match.source` and `match.detected` stay any-of for matching and are all-of for coverage (5.3, step 5). (3) Lint reports a transform flow whose `transform.categories` is narrower than its `match.categories` (`transform-narrower-than-match`, a warning). The outcome check follows: its search draws candidate facts from every value a flow names, and one that stands for the unnamed ones, in all three dimensions; a covering of the later side's facts is built one uncovered value at a time; and a project binding or detector that gives categories to data the org gives none is checked with and without `uncategorised`, because that data may have been the request's only uncategorised part. Every request carries at least one category.

**Strict `uncategorised` (W1-19c, the owner's answer of 2026-12-09, UNREVIEWED).** The outcome check uses the same coverage function as the engine (`engine::flow_covers`), so it applies the strict reading with it: a parent flow without `match.categories` no longer covers uncategorised content, so a child flow that names `uncategorised` where the parent has only such a flow loosens a decision and is refused (`flow-loosens`). The candidate facts always include `uncategorised` beside the category that stands for every unnamed one, because the two are no longer decided alike by a flow that names no categories. The reference model and the engine are compared on generated facts, including policies whose only flows for uncategorised content name no categories.

**Waivers and strict `uncategorised` (W1-19d, the owner's answer of 2026-12-13, UNREVIEWED).** The outcome check still compares flows only; waivers are org-only and reach a project unchanged. A classification change can still move data into a waiver, and the check refuses it (`classification-enters-waiver`): by class as before (PR-policy-engine-2), and now also when a project binding or detector gives categories to data the org gives none and an org waiver whose grant does not name `uncategorised` reaches the new categories (it leaves `categories` out, or names every added one). The resolver's reference model has a variant with waivers (`reference_decision_waived`: destination waivers that keep a lapsed declaration, then the least restrictive flow waiver, at the destination and at a reroute target), and a test checks that it and the engine decide the same on generated facts and waivers, grants with and without `categories` included.

**Coverage per data part (W1-19e, the owner's choice of 2026-12-13, UNREVIEWED).** The residual gaps recorded here before (coverage by the request's sets, and unbound content that added no source) are closed by 5.3, "Coverage per data part". The resolver's reference model decides per part (`reference_decision_parts`: provenance and detection views, `(unbound)`, reroutes that need coverage, and the range of classes from the provenance class to the detector-raised class), written apart from the engine, and a test checks that it and the engine decide the same on generated policies and facts, waivers included. The outcome check's search still compares one set of facts at a time and treats it as one view; on one view the per-part rule is the combined rule it had (a matching reroute flow matches the view, permissive flows must cover every element), and its candidate sources now always include `(unbound)`. A project binding for data no org binding covers is checked with and without `(unbound)` after the change, as it is with and without `uncategorised`; a project detector is checked without taking `uncategorised` away, since its categories form a view of their own, and the W1-19d waiver check by categories now applies to bindings only. For flows, a loosening of a multi-part request is a loosening of one of its views on its own (a flow that covers an element of a view matches that view), so the coverage comparison stays exact, except possibly where reroute flows with different targets match the request and not each view. For classification changes, the step from single facts to multi-part requests is argued, not searched. That open question is answered since 2026-12-24: the argument was wrong for some multi-part requests (FORMAL_POLICY_SPEC FP-9, FP-10), and the guarantee now rests on the engine deciding by both policies (start of this section), not on the search. For every policy and request the engine now decides at least as restrictively as it did before W1-19e.

### 6.3 Waivers

A waiver is the only way to loosen.

```toml
[[waiver]]
id = "support-eval-anthropic-2027q1"
loosens = "flow"                     # flow | mode | limit | destination
grant = { class = ["internal"], destination = ["anthropic-us"], operation = ["llm.chat"], outcome = "allow" }
scope = { project = "support" }
approved_by = "Jane Doe"             # a named human; tools never fill this
ticket = "SEC-481"
reason = "Two-week model evaluation on internal tickets"
until = 2027-01-31                   # required
```

Rules:

- **Where waivers may live.** A loosening waiver is accepted only from the org file, or from a separate waiver file whose SHA-256 the org file pins (`waivers.file_sha256`). A waiver found in a project file is refused (exit 2), because the project is the party being restricted (threat rows P25, G10). The approval control is code-owner review of the org or waiver file by the org's owners, enforced by the repository host, not by the parser.
- **A flow waiver grants `allow` or `warn` only (AQ-01, code review of 2026-12-14).** A grant carries no transform, so `grant.outcome = "allow-with-transform"` would turn a deny into an allow-with-transform with nothing to apply. Such a waiver is refused (exit 2), and the engine never applies one. Loosening to a transform is written as a flow with a `transform`, not as a waiver.
- `until` is required and at most `org.waivers.max_days` (default 90) after the waiver's `granted_on`.
- `approved_by` is filled in by a person, never by a tool or agent, as with `verified_by` today. It is a record of who approved, not authentication: the parser cannot check that the named person approved.
- The org can forbid waivers per class (`[class.restricted] waivable = false`, recommended).
- **Destination waivers are scoped by class (normative; changed in answer to the pre-review, PR-policy-design-4).** A `loosens = "destination"` waiver keeps a lapsed destination declaration (never one whose `declared_on` is still to come, 5.1) in force only for requests whose class its `grant.class` lists (and whose categories its `grant.categories` covers, when given), and never for a class with `waivable = false`. Before this change such a waiver applied to every class, so it could keep `restricted` data flowing to a lapsed destination.
- A grant's `categories` must list every category of the request (the coverage rule of 5.3); a grant for `pii` does not waive a request that also carries `pci`.
- **Only a grant that names `uncategorised` reaches uncategorised content (normative; the owner's choice of 2026-12-13, W1-19d).** A grant that leaves `categories` out reaches every category except the built-in `uncategorised` (5.3, step 5), so it no longer waives content that nothing classified, nor a request that mixes such content with categorised data. Only a grant whose `categories` names `uncategorised` reaches it, and, the list being all-of, it must also name every other category of the request. This applies to every kind of waiver (`flow`, `mode`, `limit` and `destination`), as each reaches a request through the same grant match, and follows W1-19c for flows: content that nothing classified is loosened only where the org says so in words. Before this change a grant without `categories` reached every request its other keys matched. `policy lint` warns about every waiver without `grant.categories` when no waiver of the file (or of its org, when linted with `--parent`) names `uncategorised` in `grant.categories` (`waiver-uncategorised-not-reached`); a flow that names it does not silence the warning. The outcome check of `policy resolve` (6.2) refuses a project binding or detector that gives categories to data the org gives none when an org waiver that does not name `uncategorised` would then reach that data (`classification-enters-waiver`): the data may have been the request's only uncategorised part, so the change can move it into the waiver. The example org keeps its decisions with a second evaluation waiver that names `uncategorised` (`support-eval-anthropic-uncategorised-2027q1`).
- No waiver can touch built-in invariants or the kill switch.
- Every decision that a waiver changed names the waiver id; lint and `policy test` list waivers that expire within 14 days.
- Expired waivers stop applying on `until + 1`; the policy still loads, with a warning.
- **Dates are UTC calendar days (normative; adv-22).** `until`, `granted_on`, `review_by` and every other date of the file are days of the UTC calendar, never local days. `until` and `review_by` include the whole day: a waiver with `until = 2027-01-31` ends at 2027-02-01T00:00:00Z everywhere. `as_of` is the UTC day of the decision. The gateway takes the time from a clock whose error it can bound, for example a synchronised clock that reports its maximum error. In the span in which the day is uncertain it uses the later day, so a waiver ends early and never late. A gateway that has no bound on its clock, or one above the deployment's limit (proposed 60 seconds), treats every waiver and every declaration with a date as expired. A date in `granted_on` that lies in the future makes the waiver invalid.

## 7. Progressive enforcement modes

### 7.1 Modes

Each scope (org, project, environment, and optionally destination or class) has a mode. The mode decides what happens to a decision; the decision is always computed and recorded.

| Mode | Would-be `deny` | Would-be `allow-with-transform` | Would-be `reroute` | Built-in invariants |
|---|---|---|---|---|
| `observe` | Forwarded; recorded as would-deny | Forwarded untransformed; recorded | Forwarded to original; recorded | Authentication, kill switch, credential egress (4.4), request limits and unparseable requests enforced (section 7.3; privacy-architecture.md section 9) |
| `warn` | Forwarded; warning returned to client and recorded | Forwarded untransformed; warning | Forwarded to original; warning | All enforced |
| `transform` | Denied if an explicit flow rule produced the deny (unless that flow is `transformable`) or no transform or reroute rule applies; else transformed or rerouted (see below) | Transformed; transform failure denies | Rerouted; reroute failure denies | All enforced |
| `fail-closed` | Denied | Transformed; transform failure denies | Rerouted; reroute failure denies | All enforced |

The mode in force is the strictest of the modes of the scopes the request falls in. A mode is never lowered automatically (for example on errors or load); lowering a mode is a policy change that goes through review.

In `transform` mode, a would-be deny with no applicable transform is still denied. **Any transform error or unavailable reroute target denies the request in both enforcing modes (`transform` and `fail-closed`) (normative).** A fallback to forwarding the original would be a fail-open path that an attacker can trigger on purpose: by filling the session table, sending malformed input, or getting the reroute target hidden or killed (threat rows P27, G12). Warn-and-forward applies only in `observe` and `warn`. The difference between `transform` and `fail-closed` is only in the would-be-deny column: `transform` lets an applicable transform or reroute rule turn a deny into an allow-with-transform or a reroute; `fail-closed` denies.

**Explicit flow denies are final in `transform` mode (normative; owner decision of 2026-12-09, W1-06b).** A transform or reroute rule may replace only a deny that no explicit flow rule produced:

- **The default deny** (no flow matches). A matching transform flow already decides such a request by itself, so nothing needs replacing.
- **A class above the destination's ceiling**: the class's own `require` (5.4) is not met by the destination, so every matching flow denies. Only a matching transform flow whose own `require` holds and whose `declassifies_to` (honoured only under the condition of 5.3, step 6, asked of all candidate flows together) brings the class within that ceiling, that is to a class whose `require` the destination meets, may replace it, and only when every matching transform and reroute flow qualifies in the same way (since 2026-12-24, U10-F9). A transform that leaves the class above the ceiling, or does not declassify, does not; neither does a reroute.

A deny produced by an explicit flow rule, through its `deny` outcome (for example `support-no-source-code-out`) or through its own `require` not being met, is final unless that flow sets `transformable = true` (default `false`), which `policy lint` reports as a warning. A redaction of one kind of data says nothing about another, so letting it lift an unrelated category deny would be a silent loosening. Velocity limits, failed reroutes and transforms, and built-in invariants are never replaced. Session taint still records the pre-transform class (5.3).

**Exceeded limits are final in `transform` mode (normative; changed in answer to the pre-review, PR-policy-engine-3).** A velocity limit whose `on_exceed` is `deny`, `kill` or `reroute` and whose counters are exceeded takes away the transform alternative: a request that a transformable flow deny would otherwise have let through transformed is denied (or rerouted by the limit). Before this change the alternative could stand in for an exceeded deny limit. A transform alternative must also cover every category of the request (5.3).

**As built (W1-06b, UNREVIEWED).** `crates/aegisq-policy/src/data/engine.rs` applies the rule above; `transformable` is in the format and `schemas/aegisq-policy.v2.schema.json`; lint code `transformable-flow`. The resolver's outcome check (6.2, `data/resolve.rs`) now also treats a class's own `require` as a deny, as the engine does, and a test checks that its model and the engine decide the same on generated facts.

### 7.2 Readiness to move up

Moving a scope from one mode to the next is an owner or org-policy decision, supported by measurements the gateway records without plaintext. Suggested readiness criteria (thresholds are org settings, these are starting points):

| Measure | Definition | observe -> warn | warn -> transform | transform -> fail-closed |
|---|---|---|---|---|
| Coverage | Share of AI egress for the scope that passes through the gateway, estimated from network flow logs and AIBOM bypass findings | Known | >= 95% | >= 99%, and direct egress blocked by network controls |
| Provenance coverage | Share of input parts whose class comes from rows 1-3 of section 4.2, not from defaults or detectors | Measured | >= 80% | >= 95% |
| Would-deny rate | Would-be denies per 1,000 requests | Measured | Stable over 2 weeks | Stable, each cause triaged |
| False positives | Sampled would-denies a reviewer judged wrong (reviewing metadata and, only with authorisation, the source data at its origin) | Sampled | <= 5% | <= 1% |
| Transform failure rate | Transforms that failed or rehydrations that missed | n/a | Measured | <= 0.1% |
| Unknown destinations | Requests to undeclared destinations | Listed | Each declared or blocked | Zero for 2 weeks |
| Fixtures | `policy test` fixtures covering each flow rule of the scope | Some | Every rule | Every rule and every built-in invariant |
| Open waivers | Count and age | Listed | Each has an owner | Reviewed |
| Time in mode | Minimum | 2 weeks | 2 weeks | 4 weeks |

`policy test --readiness REPORT.json` (a later addition, not in the first CLI slice) could compare a gateway's exported metrics against these thresholds.

### 7.3 Requests the gateway cannot parse

A request the gateway cannot parse to a known schema, or that carries fields outside the known schema, is denied in every mode, observe included (lead note 8). The reasoning: a request that cannot be parsed cannot be classified or even observed, and forwarding it would be blind pass-through. Operators in observe mode see these as errors to fix (extend the schema, or point the client elsewhere). This is an owner decision; the alternative (forward in observe mode, flagged) makes observe mode easier to adopt but means observe mode measures nothing about those requests.

## 8. Session taint

### 8.1 Semantics

A **session** is a gateway-minted id bound to one principal. A client-supplied conversation id is accepted only as a key within that principal's sessions, so one principal cannot attach to another's session. Session ids are opaque, at least 128 bits from the operating system's CSPRNG, always checked against the authenticated principal, never sufficient alone to authorise anything, and never logged in clear ([pseudonymization-dlp.md](pseudonymization-dlp.md) section 2.2).

**Taint is not a client right to reset (normative; threat rows P29, G14).**

- Agent principals MUST present a gateway-minted session. A request from an agent principal without one is denied in enforcing modes.
- A new session for a principal starts at that principal's **taint floor**: the highest class that entered any of the principal's sessions within a configured period (`taint.floor_period`, default 24 hours, an org setting). The floor is a class and category set per principal; it holds no content.
- Stored session taint applies whatever history the client resends; omitting earlier messages does not lower it.
- Two operations lower something, and they are separate (r1-13). `declassify` (8.2) lowers the taint of one session. Lowering the floor is an operation of its own, `declassify-floor`, under the same conditions: a listed principal, the version of the floor record that was reviewed, no request of that principal in flight, a ledger record, never for `restricted` unless the org file allows it. Neither implies the other, a session started later begins at the floor again, and neither is ever a client right.

**Taint** is the session's high-water mark: the maximum class and the union of categories of everything that entered the model's context in that session: prompts, attachments, system prompts, retrieved chunks, tool results.

- Taint is monotone within a session. It decreases in one way only: a person lowers it with `declassify` (8.2). When the session ends, the floor keeps the class. No transform, detector result, time-out or restart lowers it.
- Where the taint is kept, what counts as a confirmed write, and what happens after a failover or restore is [privacy-architecture.md](privacy-architecture.md) section 4.4 (F3): a session or floor that may have lost a write counts as `restricted`.
- Model output inherits the session's taint.
- Tool calls the model emits carry the session's taint as their class. A tool call to an external destination is checked as an egress flow with that class.
- A child agent or sub-session started from a tainted session inherits the taint.
- Rehydration of surrogates is limited to sinks cleared for the original class, regardless of taint.

**Stateless APIs.** Most chat APIs resend the whole conversation each request. The gateway classifies every part present, and the request's taint is the maximum over all parts plus the stored session taint. Parts already classified in this session can be recognised from an ephemeral, session-scoped table keyed by a keyed hash of the part (so that, for example, a restricted tool result pasted back by the client keeps its class). The keyed hash is **G-CRYPTO (proposal, not approved)**; a plain hash of a low-entropy part is not hiding. Exact-match recognition depends on canonicalising the text first (whitespace, Unicode normalisation), shared with the DLP normaliser; the canonicalisation is part of the same G-CRYPTO item. If the owner chooses a principal-scoped table (section 15), it keeps keyed hashes of restricted content beyond the session: it counts as restricted derived data, and its key lifetime and destruction follow the vault rules ([vault-and-ledger.md](vault-and-ledger.md) section 1.10).

**Stateful APIs.** Where a provider keeps the thread (assistant threads, server-side conversation state), the gateway keeps taint per provider thread id, and a thread id it has not seen, or whose record it lost, is `restricted` (adv-19): the gateway did not see what is in it, and nobody knows whether another client filled it. Only a thread that the gateway created itself in this session starts at the session's own taint. Stateful APIs are outside the W1 endpoints.

### 8.2 Granularity and over-tainting

Taint through an LLM can only be coarse: session or context-window granularity (lead note 9). The gateway cannot know which output tokens depend on which input. So the model is deliberately conservative: once restricted data enters a session, every later output and tool call in that session is restricted.

Trade-off:

| Effect | Consequence | Mitigation |
|---|---|---|
| Over-tainting | A long agent session that read one restricted record can no longer call any external tool | Split work into short sessions; run restricted lookups in a dedicated sub-session whose output is a minimal, policy-classified result; reroute tainted sessions to an internal model |
| Explicit declassification | A person decides an output is safe | `declassify` is a separate, logged operation by a principal listed in `declassifiers`, naming the session, the new class and the version of the taint record that the person reviewed; never automatic; never for `restricted` unless the org allows it. It takes effect only if that version is still current and no request of the session is in flight, otherwise it is refused and reviewed again (F5). It lowers the session only; the principal's floor stays, and lowering that is the separate operation `declassify-floor` (8.1) |
| Under-tainting | A client starts a new session to shed taint, then pastes restricted output into it | The principal taint floor (section 8.1) carries the class into the new session for the floor period. The keyed-hash table additionally catches verbatim reuse after the floor period only if the owner chooses a principal-scoped table. A different principal (another workload or user) and paraphrase are not caught. This is a stated residual risk |

## 9. Velocity limits and the provider kill switch

### 9.1 Exfiltration velocity limits

Limits are declared in the policy and counted by the gateway, without plaintext.

**What one counter covers (normative; adv-15, r1-13).** There is one counter per limit, principal and capped quantity. It counts everything of that principal that the limit's `match` covers, over all destinations, classes, categories, sessions and replicas. It is not split by destination or class: a split would let a client have the limit once per destination. The principal is the identity that authenticated the request ([privacy-architecture.md](privacy-architecture.md) section 6: the workload or the user), not a name inside the request. An effective user whom a workload states does not start a new counter.

**The window slides (normative).** At time `t` the counter holds what was counted after `t - window` up to `t`. An implementation may count in smaller buckets; then the whole oldest bucket still counts. The time is that of the shared store, not of a replica. A window that starts new at the full hour would let twice the limit pass around the hour.

**Units.** `KB`, `MB` and `GB` are powers of 1000; `KiB`, `MiB` and `GiB` are powers of 1024. Bytes are those of the request body after decoding.

```toml
[[limit]]
id = "pii-entities-per-hour"
match = { categories = ["pii"], destination = ["*external"] }   # "*external": every destination whose kind is not internal-model
window = "1h"
max_distinct_entities = 200       # pseudonymized values; the same value in two sessions counts twice
max_requests = 2000
max_bytes = "50MB"
on_exceed = "deny"                # deny | warn | reroute | kill
```

Counters: requests, request bytes, tool calls, distinct entities pseudonymized, rehydrations, and denied attempts (a burst of denials is itself a signal). To know that two sessions hold the same value needs a keyed representation of entity values; that is **G-CRYPTO (proposal, not approved)**. Until it is approved the counter does without: the first use of a value in a session within the window adds one to the shared counter, in the same atomic step as the other counters, whatever other sessions hold. A value that occurs in two sessions counts twice. So the count may be too high and is never too low, it holds for the whole deployment, and a new session does not reset it. (The earlier text called this counter session-scoped and also said that a limit holds for the deployment; the stricter statement stands.) A limit's `on_exceed` follows the mode table: in observe mode it is recorded only; in `transform` mode an exceeded `deny`, `kill` or `reroute` limit is never replaced by a transform (7.1, PR-policy-engine-3). A project may turn an org `reroute` limit into a `deny` limit; the effective limit then has no `reroute_to` (6.2, PR-policy-engine-4). `kill` sets the kill switch for that principal and destination (section 9.2) and is allowed only if the owner approves automatic switches (section 15).

**Counters are shared and reserved before sending (normative; F4, threat row P124).** A limit holds for the deployment, not per replica. The counters live in the shared enforcement store of [privacy-architecture.md](privacy-architecture.md) section 4.5. A request raises each counter by its own amount in one atomic step before its first byte is written, and is decided on the values that step returns, so that parallel requests cannot pass a limit together. If the store cannot be read or does not confirm, the counter is missing, and the next rule applies. After a restore of the store, the counters of the current windows count as exceeded.

**A missing counter counts as exceeded (normative; code review of 2026-12-14, AQ-03).** When a limit matches a request and caps a counter (`max_requests`, `max_bytes`, `max_distinct_entities`, `max_tool_calls`) that the request facts do not carry, the limit is treated as exceeded and its `on_exceed` applies. An unknown count must not pass a limit; before this change it did. A counter the limit does not cap is not needed, and a limit that does not match the request needs none.

### 9.2 Kill switch

A kill switch stops traffic to a destination, a provider, a deployment, a category of destination or everything, at once.

- Its *state* lives outside the policy file, because it must act faster than a policy review: an operator command to the gateway over its authenticated control channel. The channel is mTLS with an allow-list of operator SPIFFE IDs (**G-SEC**), and it MUST NOT depend on the policy bundle it controls: a gateway with a missing or invalid bundle still accepts kill-switch commands.
- **Persistence (normative; threat rows P28, G13).** Switch state is persisted durably and read before the gateway serves any request. If the state cannot be read, the gateway keeps the last-known active switches active (fail to active) and denies traffic to destinations whose state is unknown, in every mode. Every set and lift is recorded in the audit ledger.
- **Maximum confirmed age (normative; F2).** A replica that was cut off before a switch was set does not know about the switch, and so cannot know that anything is unknown to it. Therefore the state has an age: the time since the replica last confirmed it with the authoritative store. Beyond `T_kill` (proposed 10 seconds) the replica denies every outbound request in every mode, `observe` included, until it has confirmed again. The age and the state are compared once more directly before the first byte is written. The price is stated: an outage of the kill-switch store longer than `T_kill` stops the traffic (owner decision 14).
- **Lifting is the dangerous direction (F2).** Setting a switch stops traffic; lifting one lets data flow again. Proposed: any listed operator can set a switch alone; a lift needs a second listed operator, names the switch and its generation, and is refused if the switch was set again in the meantime. After a restore of the store, every switch that the ledger shows as set and not lifted is set.
- The *policy* declares who may set and lift it (`kill_switch.operators`, principals) and the fallback per destination (`deny` or `reroute_to`). A fallback to a destination takes that destination's full decision, its transforms included, as a reroute does (5.3; changed in answer to the pre-review, PR-policy-design-3); if the fallback's transform fails, the request is denied.
- An active switch applies in every mode, cannot be waived, and only tightens. Setting and lifting it are recorded.
- A switch can be set automatically by a velocity limit with `on_exceed = "kill"` (section 9.1), scoped to that principal and destination (owner decision).
- `policy test` fixtures can state `kill_switch = ["openai-eu-gpt"]` to test fallbacks.

## 10. One file for crypto posture and data posture

Today crypto posture lives in two files: `aegisq.toml` (Mosca parameters, thresholds, scopes) and the `policy check` rule file. The unified file carries both under `[crypto]`, so inheritance, waivers, hashing and testing are the same for both.

| Today | Unified file | Notes |
|---|---|---|
| `aegisq.toml` `[mosca]`, `[thresholds]`, `[[scope]]` | `[crypto.mosca]`, `[crypto.thresholds]`, `[[crypto.scope]]` | Same keys and meaning |
| Rule file `[[rule]]` | `[[crypto.rule]]` | Same keys; `aegisq.private-key` still built in |
| (none) | `[crypto.tls]` `allowed_groups`, `min_version` | Applied by the gateway to its own TLS, and checkable against `aegisq probe` reports |
| (none) | `destination.tls.require_groups` | Per destination, for example require a hybrid group where the provider offers one |
| Rule file `[ai]` approved lists and AIBOM `match` keys ([aibom.md](aibom.md) section 6) | `[discovery.ai]` (`approved_hosts`, `approved_mcp_servers`, exact entries only) and `[[discovery.rule]]` | Same grammar and meaning as the v1 rule file additions; in a gateway deployment the approved hosts for code are the gateway's own hosts |

TLS group names are the names in the IANA TLS Supported Groups registry. Which groups an org should allow, and what AegisQ calls hybrid among them, is classification and is **G-CRYPTO (proposal, not approved)**, as the classification snapshot is today. A hybrid group that is still an Internet-Draft is named with "(reference to confirm)" in examples until its registration is final.

Compatibility: `aegisq.toml` and rule files with `schema_version = 1` keep working unchanged in every 1.x release. A 1.x `policy check` that learns the unified format reads only `[crypto]` and ignores nothing silently: other sections are parsed and validated, so a malformed data section is an error, not skipped. A 1.x binary that predates the unified format refuses it (unknown keys, exit 2), which fails closed.

Mosca inheritance: a child can lengthen data lifetime (X) and migration time (Y), and shift the CRQC distribution earlier (each CDF point's probability >= the parent's), never the reverse. Mosca inputs remain estimates; inheritance stops a project from shortening them to pass a gate.

## 11. `aegisq policy test`

### 11.1 Fixtures

A fixture is a set of request facts and an expected decision. Fixtures are TOML, small, and contain **no real data**: content, where needed for detector rules, is synthetic.

```toml
schema_version = 1
policy_sha256 = "..."        # optional pin of the effective policy

[[case]]
id = "crm-pii-to-eu-llm-is-pseudonymized"
as_of = 2027-02-01
principal = "spiffe://corp/ns/support/sa/triage-agent"
scope = { project = "support", env = "prod" }
operation = "llm.chat"
destination = "openai-eu-gpt"
parts = [
  { role = "user", source = { mcp_server = "crm", tool = "get_customer" } },
  { role = "user", text = "Customer jane@example.invalid asked about invoice 42" },
]
expect = { outcome = "allow-with-transform", rule = "conf-pii-to-eu-llm-pseudonymized", transform = "pseudonymize" }

[[case]]
id = "restricted-session-cannot-call-web-tool"
operation = "mcp.tool_call"
destination = "web-search"
session_taint = { class = "restricted" }
expect = { outcome = "deny" }

[[case]]
id = "credential-never-leaves"
operation = "llm.chat"
destination = "openai-eu-gpt"
parts = [{ role = "user", detections = [{ detector = "aws-access-key-id", count = 1 }] }]
expect = { outcome = "deny", rule = "aegisq.credential-egress" }
```

`detections` can be given directly as facts, so a fixture never needs to contain anything that looks like a real credential. The fixture parser runs the credential detectors over `text` fields and refuses a fixture whose text matches one (reporting only the pattern name and the case id), so a real key is not committed by accident.

### 11.2 Command

```
aegisq policy test --policy EFFECTIVE_OR_PROJECT.toml [--parent ORG.toml]
    FIXTURES.toml... [--as-of DATE] [--policy-sha256 HEX]
    [--format text|json|sarif|markdown] [--output FILE]
    [--baseline DECISIONS.json] [--fail-on-change loosening|any]
```

- Exit 0: every case got its expected decision. Exit 1: at least one did not, or (with `--baseline`) a decision changed in the forbidden direction. Exit 2: usage, parse or pin errors. Same codes as `diff` and `policy check`.
- **Coverage.** The output lists flow rules, limits, waivers and built-in invariants that no case exercised. `--require-coverage` makes uncovered rules exit 1.
- **Decision diff.** `--baseline` compares this run's decisions with a stored decision file from the base branch and classifies each changed case as tightening or loosening (by the restrictiveness order). A pull request that loosens any decision is visible in review, as `aegisq diff` shows new findings. `--fail-on-change loosening` gates on it.
- **The baseline cannot be edited by the change it gates (threat rows P26, G11).** CI MUST read the baseline and the fixtures it was computed from out of the protected base branch, never from the pull request tree. A case that is removed or renamed counts as a change in the forbidden direction. CI SHOULD run with `--require-coverage`, and the repository SHOULD require code-owner review on policy, fixture and baseline files, as for pinned rule files today (T10, T26).
- No network access, no file reads beyond the files named, outputs created 0600, as today.

**As built (W1-06, UNREVIEWED).** `crates/aegisq-policy/src/data/engine.rs` is the decision engine, `fixture.rs` the fixture parser and `replay.rs` the replay and baseline comparison; `examples/data-policy/` holds an org, a project and fixtures for both, including the three examples above. Differences from the sketch: `transform = "redact"` stands in for `pseudonymize`, which is deferred until its G-CRYPTO review; `expect.outcome` is the decision after the mode and `expect.would_be` the one before it, so the examples run in a project in `transform` mode; a destination that is not declared, such as `web-search`, is decided by `aegisq.unknown-destination`; fixture `text` is checked for credential shapes (raw and after TOML unescaping) and then dropped, never run through detectors, so detector rules are tested through `detections`; facts can also state `kill_switch`, `drift`, `counters`, `unreachable` and `transform_fails`. A class's own `require` (5.4) denies a matching flow like a flow's `require`. The baseline is the JSON output of an earlier run; a removed or renamed case and a change the restrictiveness order cannot rank both count as loosening, and so does a change that loses an obligation or moves a reroute while the outcome gets stricter (since 2026-12-24, U10-F10). Org waivers kept in a separate waiver file are not applied by `policy test` yet; the output says so. Since the code review of 2026-12-14 (AQ-04), a case that expects `allow-with-transform` must state `expect.transform`, and one that expects `reroute` must state `expect.reroute_to` (otherwise the fixture file is refused); a case may state `expect.waivers`, the waivers the decision reports in any order (an empty list expects none), and `expect.categories`, the request's categories in any order; and the baseline also records each decision's mode, effective class, sorted waivers, rules and sorted categories, so a change in any of them with the same outcome is a change that fails `--fail-on-change` (a baseline written before these were recorded is still read, and what it lacks is not compared). Which transform acts on which categories of which part is recorded (`obligations`, AQ-02 part (b)) and compared since then: an obligation that is lost is a loosening. Since W1-19e the example fixture's second part comes from a binding (the staff directory, `pii`): unbound text with an e-mail address is no longer carried out by the PII flow (5.3, "Coverage per data part"), and a fixture case shows that.

## 12. TOML schema sketch

The sketch below is illustrative. Key names will change in review.

```toml
# org.policy.toml
schema_version = 2
kind = "aegisq-policy"
level = "org"
name = "Corp data and crypto policy"
default_class = "confidential"

[class.public]
description = "Published material"
[class.internal]
description = "Internal, low harm if disclosed"
[class.confidential]
description = "Customer and business data"
declassifiable_by = ["redact", "pseudonymize"]   # and only under the condition of 5.3, step 6
[class.restricted]
description = "Regulated data, secrets of the business"
waivable = false
declassifiable_by = []                      # no transform lowers restricted
require = { jurisdictions = ["eu"], retention = ["zdr-contracted"] }

[categories]
names = ["pii", "phi", "pci", "source-code", "customer-content", "contact-email"]   # "credentials" is built in
detected_by = { contact-email = ["email"] }  # org file only: this category is nothing but what this detector finds (5.3, step 6)

[labels]
label_asserters = ["spiffe://corp/ns/platform/sa/doc-connector"]
map = { "Corp-Restricted" = "restricted", "Corp-Confidential" = "confidential" }   # any other label is restricted

[[source]]
id = "crm-customers"
match = { mcp_server = ["crm"], tool = ["get_customer", "search_customers"] }
class = "confidential"
categories = ["pii", "customer-content"]

[[source]]
id = "payments-db"
match = { db = ["payments"], table = ["cards*"] }
class = "restricted"
categories = ["pci"]

[[source]]
id = "newsletter-addresses"                 # a table column with e-mail addresses and nothing else
match = { db = ["newsletter"], table = ["addresses"] }
class = "confidential"
categories = ["contact-email"]

[[detector]]
name = "email"                              # built-in detector names only; no user regex in v1 of the format
raises_to = "confidential"
adds = ["contact-email"]

[[destination]]
id = "openai-eu-gpt"
kind = "llm"
provider = "openai"
api = "openai-chat"
deployments = ["gpt-example-2027-01"]       # placeholder id
endpoints = ["api.example-provider.invalid:443"]   # placeholder host
tls = { server_names = ["api.example-provider.invalid"] }
region = "eu-west"
jurisdictions = ["eu"]
retention = "zdr-contracted"
training_use = "excluded-by-contract"
credential_ref = "openai-eu-prod"
declared_by = "Procurement, contract C-2027-014"
declared_on = 2026-11-30
review_by = 2027-11-30
evidence = "https://contracts.corp.invalid/C-2027-014"

[[destination]]
id = "internal-llm"
kind = "internal-model"
provider = "self-hosted"
api = "openai-chat"
deployments = ["corp-llm-8b"]
endpoints = ["llm.internal.corp.invalid:8443"]
tls = { server_names = ["llm.internal.corp.invalid"] }
region = "eu-central"
jurisdictions = ["eu"]
retention = "days:0"
training_use = "excluded-by-contract"
declared_by = "Platform team"
declared_on = 2026-11-30
review_by = 2027-05-30

[[flow]]
id = "public-internal-anywhere-declared"
match = { class = ["public", "internal"], destination = ["*external"] }
outcome = "allow"

[[flow]]
id = "conf-pii-to-eu-llm-pseudonymized"
match = { class = ["confidential"], categories = ["pii"], destination = ["openai-eu-gpt"] }
require = { retention = ["zdr-contracted"], jurisdictions = ["eu"] }
transform = { kind = "pseudonymize", categories = ["pii"], rehydrate_to = ["principal"] }
outcome = "allow-with-transform"
# No declassifies_to: names that no detector finds leave with this data, so it leaves as confidential, in words.

[[flow]]
id = "addresses-to-eu-llm-lowered"
match = { class = ["confidential"], categories = ["contact-email"], source = ["newsletter-addresses"], destination = ["openai-eu-gpt"] }
transform = { kind = "pseudonymize", categories = ["contact-email"], rehydrate_to = ["principal"] }
declassifies_to = "internal"        # honoured: detected_by declares a detector for the only category (5.3, step 6)
outcome = "allow-with-transform"

[[flow]]
id = "restricted-stays-internal"
match = { class = ["restricted"], destination = ["*external"] }
outcome = "reroute"
reroute_to = "internal-llm"

[mode]
default = "observe"
scopes = [{ project = "payments", mode = "fail-closed" }]

[[limit]]
id = "pii-entities-per-hour"
match = { categories = ["pii", "contact-email"], destination = ["*external"] }
window = "1h"
max_distinct_entities = 200
on_exceed = "deny"

[kill_switch]
operators = ["oidc:security-oncall@corp.invalid"]
fallback = { default = "deny", "openai-eu-gpt" = "internal-llm" }

[waivers]
max_days = 90

[crypto.mosca]
data_lifetime_years = 10
migration_years = 5

[crypto.tls]
min_version = "1.3"
allowed_groups = ["x25519", "secp256r1"]    # hybrid group choice: G-CRYPTO, to be added after review

[[crypto.rule]]
id = "no-sha1"
description = "No SHA-1, anywhere"
match = { family = ["sha1"] }
severity = "critical"
```

```toml
# support.policy.toml
schema_version = 2
kind = "aegisq-policy"
level = "project"
name = "Support project"
extends = { sha256 = "<sha-256 of org.policy.toml>" }
project = "support"

[mode]
default = "warn"                            # raises org observe

[[flow]]
id = "support-no-source-code-out"
match = { categories = ["source-code"], destination = ["*external"] }
outcome = "deny"                    # final in transform mode; transformable = true would let a transform replace it (7.1)

[[limit]]
id = "pii-entities-per-hour"                # same id: overrides with a lower limit only
match = { categories = ["pii", "contact-email"], destination = ["*external"] }
window = "1h"
max_distinct_entities = 50
on_exceed = "deny"
```

Format rules carried over from rule files: data only; no includes; no fetched URLs; unknown keys rejected at every level; size caps (1 MiB file, bounded counts and strings); control characters rejected; dates as TOML local dates; ids `[A-Za-z0-9._-]{1,64}`, `aegisq.*` reserved. Wildcards are only the named sets (`*external`), never globs over hosts.

## 13. What the policy layer can and cannot guarantee

| Claim | Holds when | Does not hold when |
|---|---|---|
| A flow the policy denies does not reach the destination | Traffic passes through the gateway in `transform` or `fail-closed` mode | The workload has a direct route and provider credentials, or a cloud identity allowed to invoke a cloud-hosted model (bypass). Prevented only by network and IAM controls outside AegisQ (egress NetworkPolicy or egress gateway, cloud egress firewall, DNS policy, deny of model-invocation permissions to every identity but the gateway's) and by credential brokering; detected by AIBOM scans and the gateway's egress canary |
| A destination's ZDR, retention and region match the policy | Never shown by AegisQ | Always operator-declared; AegisQ pins endpoints and detects drift only |
| Classes are right | Provenance labels and bindings are right | Unlabelled sources fall to `default_class` and detectors, which miss. A label that the map does not name is `restricted`, which is safe and may be wrong |
| A lowered class fits what leaves | Every category of the part was dropped, or the org's declaration in `detected_by` is right and the detector finds every value | The declared category holds more than its detectors find, or a detector misses a value. AegisQ does not check the declaration |
| Taint stops leaks via the model | Within a session, verbatim and derived output, conservatively | Paraphrased reuse across sessions; deliberate splitting by a principal |
| `policy test` passes means the policy is right | The fixtures express the org's intent | Fixtures and policy written by the same mistaken person |

## 14. What ships first, in the CLI, with no gateway

These are additive 1.x features: new subcommands and a new file format accepted alongside the old ones. They make no network access and no security claim beyond "this policy file is well formed and does what these fixtures say". They start behind a non-default feature (`experimental-data-policy`, name for the owner) and outside the stability contract until reviewed.

| Piece | Command | Gate | Notes |
|---|---|---|---|
| Parser and schema for the unified file | (library) | G-SEC: new parser of untrusted input; fuzz target, threat-model row, human review | Published schema `aegisq-policy.v2.schema.json` (name to decide) |
| Lint | `aegisq policy lint FILE [--parent FILE]` | G0 for messages; G-SEC for the tightening check | Unknown destinations in flows, detector-only allow rules, lapsed declarations, waivers without `until` or past `max_days`, unreachable rules, `restricted` declassification, missing `default_class`, transform flows narrower than their match, flows with `declassifies_to` whose lowering can never be honoured (`lowering-never-honoured`, P0Ab-1), allowing flows without categories when no flow names `uncategorised`, waivers without `grant.categories` when no waiver names `uncategorised` |
| Inheritance resolution | `aegisq policy resolve --parent ORG CHILD` | G-SEC | Writes the effective policy and its SHA-256; refuses any loosening not covered by a waiver |
| Decision engine | (library) | G-SEC | Pure function of section 3 |
| Policy test | `aegisq policy test` | G-SEC for the fixture parser | Section 11 |
| Explain | `aegisq policy explain --case ID` | G0 | Optional: prints the matching rules for one case |
| `policy check` reads `[crypto]` of a unified file | existing command | G-SEC (parser change of a gated path, `rules.rs`) | v1 files unchanged |

### MVP for Wave 1 (P0)

- The unified format with classes, categories, source bindings for MCP tools, paths and data stores, built-in detector names, destinations, flows with outcomes `allow`, `deny`, `reroute`, `warn`, and transform kinds `redact` and `drop-field` only; modes; waivers (org-controlled files only); kill-switch declaration; org -> project inheritance (two levels) with the outcome-based check of section 6.2.
- CLI: `lint`, `resolve`, `test` with coverage and baseline decision diff.
- Gateway (separate design) consumes effective policies only.

### Deferred

| Item | Wave | Why |
|---|---|---|
| `pseudonymize` transform and `rehydrate_to` | W1-late at the earliest, otherwise W2 (P1) | Depends on the pseudonymization design and its G-CRYPTO review; the same timing as [privacy-architecture.md](privacy-architecture.md) section 14 |
| `tokenize` transform (persistent, vault-backed) | W2 (P1) | Depends on the vault design and its G-CRYPTO review |
| Keyed-hash part recognition and cross-session entity counting | W2 | G-CRYPTO |
| User-defined detectors (regexes) | W2 | Regex denial of service and false-positive control; G-SEC |
| Environment level of inheritance | W2 | Two levels first |
| `tee = "required"` destinations that are reachable | W3 (P2) | Attestation-bound key release design and G-CRYPTO review |
| Readiness reports from gateway metrics | W2 | Needs the gateway's metric format |
| Policy signatures | After review | G-CRYPTO; until then pin by SHA-256 |
| Differential-privacy and synthetic-data transform kinds | W3 | Research |

## 15. Decisions for the owner

1. **Fixed four classes plus org categories**, or org-defined classes? Recommended: fixed four.
2. **Unknown default class**: require every org to set `default_class`, recommended `confidential`.
3. **Credential egress in observe mode**: block even in observe (recommended; a leaked credential cannot be recalled), or record only. Until decided, it is blocked in every mode (4.4, s1-12).
4. **Unparseable requests in observe mode**: deny in every mode (recommended), or forward flagged in observe only.
5. **`transform` mode on transform failure**: deny (fail-closed default, adopted after review finding P27). Confirm; warn-and-forward remains only in `observe` and `warn`.
6. **Can `restricted` ever be declassified** by a transform or by a human `declassify` operation? Recommended: not by transforms; by humans only if the org explicitly enables it. Since the P0a remediation (PS-01) "not by pseudonymization or tokenization" is proposed as an invariant of the first release that accepts those kinds (5.3); what remains open is `redact` (with `drop-field`) and the human `declassify` operation. **Rule in force until the owner decides (F43):** no transform declassifies `restricted`, and the human operation does not either unless the org file enables it. An answer that allows `redact` would have to state which detectors must have run, for which categories, and who accepts what they miss.
7. **Projects adding destinations**: forbidden without a waiver (recommended), or allowed for `internal-model` destinations only.
8. **Waiver maximum** (90 days proposed) and whether waivers need two approvers for `confidential`.
9. **Inheritance depth**: two levels in W1, three later.
10. **Velocity limit may set the kill switch** automatically for one principal and destination.
11. **Format naming**: `schema_version = 2` with `kind = "aegisq-policy"` alongside v1 rule files, and the feature name `experimental-data-policy`.
12. **Taint table scope**: session-scoped (privacy-preserving, weaker) or principal-scoped (catches pasting across sessions, keeps more state). The principal taint floor of section 8.1 applies either way; its default period (24 hours proposed) is also an owner decision.
13. **Lifting a kill switch**: two operators (proposed, 9.2), or one.
14. **Kill-switch outage**: confirm that traffic stops in every mode when the state has not been confirmed for `T_kill`, and the value (10 seconds proposed, 9.2).
15. **Lowering by a declared detector** (5.3, step 6, P0Ab-1). Three answers are possible: only a field drop lowers a class; a field drop, or a detector that the org declares for the category (proposed, the text above); or no transform lowers a class in the first release. The second puts the risk of a wrong declaration on the org that writes it.
16. **Unmapped labels** (4.2, P0Ab-11): confirm `restricted`. Expect denials when a labelling system introduces a new label before the policy names it; that is intended.
17. **Clock limit** (6.3): the largest clock error at which waivers and declarations with a date still count (60 seconds proposed).

## 16. Review gates

### G-CRYPTO (proposal, not approved)

| Item | Section |
|---|---|
| Keyed hash of message parts for taint recognition (key custody, lifetime, canonicalisation before the MAC, and why a plain hash is not hiding) | 8.1 |
| Keyed representation of entity values for cross-session distinct-entity counting | 9.1 |
| Allowed TLS groups and what counts as hybrid; any per-destination `require_groups` | 10 |
| Any format-preserving encryption transform (FF1/FF3-1) if ever proposed; random session surrogates are the recommended alternative | 5.3 |
| Surrogate generation (randomness source, 128-bit identifiers, collision handling with real values, namespace isolation) | 5.3, pseudonymization design 2.2.1, 2.2.2 |
| Policy file signatures, if added instead of SHA-256 pinning | 14 |
| Keyed tags in decision records shared with the audit ledger | [vault-and-ledger.md](vault-and-ledger.md) section 2.3 |
| `tee = "required"` and attestation binding | 5.1, attestation design (P2) |

### G-SEC

| Item | Section |
|---|---|
| Parser of the unified policy file, fixture files and decision baseline files (fuzz targets, size caps, unknown keys rejected) | 12, 11 |
| Inheritance resolver and the tightening check: a bug here silently loosens a project | 6 |
| Decision engine combination order and built-in invariants | 5.3, 4.4 |
| The condition for lowering a class, the merging of flows, and the parsing of `detected_by` | 5.3, 4.2 |
| Generation of the policy bundle and its freshness outside a restore | 6.1 |
| Clock source and its error bound for waivers and declarations | 6.3 |
| Label ingestion from connectors and asserted headers (who may assert, raise-only, a label no map names) | 4.2 |
| Destination matching: exact host, port, path, TLS identity; optional SPKI pins; drift signals | 5.1, 5.2 |
| Kill-switch control channel (mTLS, operator SPIFFE ID allow-list), its persistence, its maximum confirmed age and fail-to-active behaviour | 9.2 |
| Shared counters: atomic reservation, behaviour on failure and after a restore | 9.1 |
| `declassify` as a compare-and-set on the taint version | 8.2 |
| Credential detector: names and locations only, never values, including in fixtures and lint output | 4.4, 11.1 |
| Change to `policy check` to read `[crypto]` (touches `crates/aegisq-policy/src/rules.rs`, a gated path) | 10 |
| New threat-model rows in the same commit as each feature. They are proposed as P-rows in [privacy-threat-model.md](privacy-threat-model.md) (P21 label spoofing; P24 to P28 inheritance, waivers, `policy test` baselines, transform failure and kill switch; P15 secrets in fixtures) and take the next free T-number only when integrated into THREAT_MODEL.md | 14 |
