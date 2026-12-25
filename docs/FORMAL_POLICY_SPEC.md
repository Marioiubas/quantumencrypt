# Formal policy specification: the data-policy decision engine as built

Status: **proposed, unreviewed.** This is an agent-written description of the code. It is not a proof, and it is not an independent review. It describes `crates/aegisq-policy/src/data/{format,engine,resolve,replay}.rs` as of commit `3a58c9c`, plus the FP-1 fix committed with this document, updated on 2026-12-20 for the owner's decisions of that day: FP-2 and FP-4 fixed, AQ-02(b) built as Option B, and FP-5, found while building it, fixed; on 2026-12-22 for the owner's waiver tie-break (S-8.7), and on 2026-12-24 for the findings of the review of 2026-12-23 (section 15, FP-8 to FP-16), of which the largest change is the org floor (S-11.6), and on the same day for the findings of the review of 2026-12-24 (FP-17 to FP-22), of which the largest is the condition for lowering a class (S-7.3). Where it says "the code does X", that was read from the code and, where a test is named, checked by that test. Where the code and [design/data-policy.md](design/data-policy.md) (the design, pinned) differ, section 12 lists the difference; the design is not edited here.

The engine is behind the non-default `experimental-data-policy` feature. It is outside the stability contract and is a G-SEC gated path. Nothing here approves it for deciding real traffic, and nothing here claims that a policy which passes the engine makes a system secure: the engine decides on the facts it is given, and every fact comes from a gateway that does not exist yet (section 2).

Roadmap item: P3.1 of [AEGISQ_TRUST_MASTER_ROADMAP.md](AEGISQ_TRUST_MASTER_ROADMAP.md). Section 13 records the owner's choice for AQ-02(b) and what was built for it.

## Contents

1. Scope and conventions
2. What the engine trusts
3. Domains and orders
4. Classification
5. Flow matching and coverage
6. The policy stage
7. Transforms and declassification
8. Waivers
9. Velocity limits and counters
10. Reroutes, built-ins and modes
11. Deciding across classes; inheritance
12. Where the code and the design differ
13. AQ-02(b): what a transform obligation is (owner decision: Option B)
14. Invariants and their evidence
15. Findings
16. Bounded checks to add, and their assumptions

## 1. Scope and conventions

In scope: `evaluate(policy, facts) -> Decision` for one request, the inheritance check of `policy resolve`, and what `policy test` compares. Out of scope: parsing limits and schema validation (format.rs tests and the `data_policy` fuzz target cover those), the crypto half of the unified policy (`[crypto]`), the gateway, session tables, surrogate vaults and the kill-switch control channel, none of which exist.

Notation. `max` over classes and outcomes uses the orders of section 3. A list in a match is `None` when the key is left out. "Any-of" means the fact's set shares a value with the list; "all-of" means every value of the fact's set is in the list. Each numbered statement (S-n) is a claim about the code; tests that check it are named in section 14.

## 2. What the engine trusts

The engine is a pure function. It reads no clock, file or network: `as_of` is a fact. It takes these facts as given and checks none of them:

| Fact | Who must supply it truthfully | Consequence if it is wrong |
|---|---|---|
| `principal`, `scope` | The gateway's authentication | A wrong scope picks the wrong mode, waivers and limits |
| `operation`, `destination` | The gateway's request parsing and destination matching | A wrong destination is decided under another destination's flows |
| `parts[].source`, `label`, `asserted_label` | Connectors; asserted labels only from listed asserters | Wrong provenance gives a wrong class and categories |
| `parts[].detections` | Content detectors | A miss is a lower class or fewer categories (design 4.3); a hit can only tighten (S-4.5) |
| `session_taint` | The gateway's session table | A lost taint lowers the class |
| `counters` | The gateway's counters | A missing counter counts as exceeded (S-9.2); a counter that is too low passes a limit |
| `kill_switch`, `drift`, `unreachable`, `transform_fails` | The operator channel and the gateway | A missed switch or drift is not enforced |

So every guarantee below is relative to the facts. A request whose content no detector recognises and whose source no binding matches gets `default_class` and `uncategorised`, and the engine cannot do better than that.

## 3. Domains and orders

S-3.1 **Classes** (`format::Class`): `public < internal < confidential < restricted`, a total order (derived `Ord`).

S-3.2 **Outcomes** (`Outcome::restrictiveness`): `allow (0) < warn (1) < allow-with-transform (2) < reroute (3) < deny (4)`. Outcomes are compared only through this rank. Two different reroutes have the same rank, which is why reroute targets need their own rule (S-10.4, S-11.2).

S-3.3 **Modes**: `observe < warn < transform < fail-closed` (derived `Ord`); "stricter" means greater.

S-3.4 **Transform kinds** accepted: `drop-field` and `redact`. Their application order is `drop-field` then `redact` (`application_rank`). `pseudonymize` and `tokenize` are refused by the parser until their G-CRYPTO review.

S-3.5 **Built-in binding level** (`Builtin`): `None < Enforcing < Always`. `Enforcing` built-ins are enforced in `warn`, `transform` and `fail-closed`; `Always` built-ins in every mode.

S-3.6 **Reserved names.** `uncategorised` is a built-in category; `(unbound)` (`UNBOUND_SOURCE`) is a built-in source that no flow can name, since it is not a valid id. Rule ids under `aegisq.` are reserved: `class-not-lowered`, `unmapped-label`, `default-deny`, `credential-egress`, `kill-switch`, `unknown-destination`, `tee-unavailable`, `destination-drift`, `reroute-failed`, `transform-failed`.

## 4. Classification (`classify`)

For each data part (a request with no parts is treated as one empty part):

S-4.1 **Provenance class** = the maximum of the classes of every matching source binding and of the class of the part's label: its label map entry, or `restricted` when no entry names it (S-4.7). When neither applies, it is `default_class` (`restricted` if the policy sets none; `policy test` refuses such a policy). Only a binding, a mapped label and `default_class` set the *lowest class* of S-11.1: an unmapped label, an asserted label, a detector and the session taint raise the request's class, and never take a lower class out of the range that is decided (FP-15).

S-4.2 An `asserted_label` counts only when the request's principal is listed in `label_asserters`, and only when it raises the class.

S-4.3 **Categories** come from the matching bindings; a part that gets none carries `uncategorised`. The session taint's categories are added to every part *beside* its own: they form views of their own (S-5.4) and never take `uncategorised` away (FP-15).

S-4.4 **Sources** are the ids of the matching bindings, or `(unbound)` when none matches.

S-4.5 **Detections.** Each detection with `count > 0` names its detector. A credential detector adds the category `credentials`. A configured detector raises the part's class to at least its `raises_to` and adds its `adds`. A detection never removes a category, so it never takes `uncategorised` away.

S-4.6 **Request.** The request class is the maximum over its parts and the session taint's class. The *provenance class* is the same maximum without detector raises. Categories, sources and detections are unions over the parts.

S-4.7 **Unmapped labels (P0Ab-11).** A label that `[labels] map` does not name says that somebody classified the data, and not how, so the part is `restricted`. The comparison is code point for code point; the empty string is a label; a policy without a map maps none. The same holds for an `asserted_label` of a listed asserter. The lowest class stays what it is without the label, so the label takes no class out of the range that is decided and cannot lift a deny. `unmapped_labels` lists the parts by index, and `aegisq.unmapped-label` stands last among the rules; it decides nothing itself. A project may map a label that its org does not, but only to `restricted` (`label-lowered`).

## 5. Flow matching and coverage

S-5.1 **Matching** (`flow_matches`): every key given must hold. `class` contains the request class; `destination` contains the destination id, or `*external` and the destination's kind is not `internal-model`; `operation` contains the operation; `categories`, `source` and `detected` are any-of against the request's unions. A key left out matches anything. **An `allow-with-transform` flow applies only where it holds on some part** (`flow_applies`, FP-6 option (a), the owner's decision of 2026-12-21): besides matching the unions, its match must hold on a view of at least one part (S-5.4). A transform flow that matches only through the union of different parts does not apply: it neither counts as matching nor carries a transform. Deny and reroute flows keep matching the unions, which only adds restrictions.

S-5.2 **A flow's outcome at a request.** A matching flow's outcome is its own `outcome` when its `require` and the class's own `require` are met by the destination on the declaration date, and `deny` otherwise. A declaration counts from `declared_on` to `review_by`, both included. Outside that time the retention and the training use read as `unknown`, and the destination has no declared jurisdiction, so no `require` for one is met. Strictly after `review_by` an org destination waiver may keep it in force (S-8.5); before `declared_on` nothing does (V9-2, V9-3; before, a declaration of the future counted, and jurisdictions did not lapse).

S-5.3 **Covering one category** (`flow_covers`): a flow covers category `c` when its `match.categories` names `c`, or leaves categories out and `c` is not `uncategorised` (W1-19c: only a flow that names `uncategorised` covers it). For `allow-with-transform`, `transform.categories` must also name `c` or be absent. Sources and detections are covered when the flow names them or leaves that list out.

S-5.4 **Views** (`parts_covered`). Each part has a provenance view (its provenance categories, its sources) and one detection view per detection (the provenance view's sets, plus the categories that detection adds, plus the detector's name). When the session taint has categories, each of these views exists a second time with the taint's categories added; the second provenance view has the detection `(session taint)`, which no flow can name, so only a flow that leaves `detected` out covers it. A view is covered when one of the eligible flows (matching flows of a non-deny outcome whose match also holds on the view's own sets) is a reroute, or when every category, source and detection of the view is covered (S-5.3) by some eligible flow. A request is covered when every view of every part is.

So coverage is all-of per view while matching is any-of per request. Adding a value to a set can therefore turn a match into a non-covered request: matching is not monotone in the sets, and the resolver's search is built around that (S-11.5).

## 6. The policy stage (`Ctx::stage`)

The stage decides one destination before reroute targets, failures, built-ins and modes.

S-6.1 **Most restrictive wins.** Among matching flows (with outcomes per S-5.2), the most restrictive outcome stands. File order never decides the outcome or the target; it decides only which flow's id is reported first. When the winning outcome is `reroute` and the matching reroute flows name more than one target, the request is denied with `aegisq.reroute-failed` first (FP-4, fixed 2026-12-20), as two classes' reroutes are (S-11.2).

S-6.2 **Default deny.** No matching flow: `deny` with `aegisq.default-deny`. A winning non-deny outcome whose flows do not cover the request (S-5.4): `deny` with `aegisq.default-deny` first. A default deny from S-5.4 is not replaceable. A winning `allow-with-transform` one of whose transform flows holds on no view of any part is a deny with `aegisq.transform-failed` first, not replaceable: its transform would apply nowhere (S-7.2, I-20). Since FP-6 option (a) (S-5.1) such a flow does not apply, so this deny is kept as a defensive check and is not reached by matching alone.

S-6.3 **Final and replaceable denies.** A winning deny is *replaceable* in `transform` mode when no matched flow is a *final deny*. A flow is a final deny when its outcome at the request is `deny`, it is not `transformable`, and the deny came from its own `outcome = "deny"` or from its own `require`. A deny that comes only from the class's own `require` (a class above the destination's ceiling) is not final.

S-6.4 **The alternative** for a replaceable deny. Candidates are matching flows whose own `require` holds. The transform flows among them must lower the class as S-7.3 asks, or the deny stands. *Every* matching transform and reroute flow must be a candidate that qualifies, or nothing stands in: a rule that would have steered the data and cannot is not passed over (FP-9). When the deny came from the class `require`, a transform candidate qualifies only if its honoured `declassifies_to` brings the class to one whose `require` the destination meets, and a reroute candidate does not qualify. The candidates together must cover the request. A reroute among them stands in, unless they name different targets, when nothing stands in (FP-4); otherwise every `allow-with-transform` candidate together does.

S-6.5 **Order inside the stage:** flows, then flow waivers (S-8.2), then velocity limits (S-9). A limit applies after a waiver, so a waiver never removes a limit's effect; only a limit waiver does (S-9.3).

## 7. Transforms and declassification

S-7.1 **Combination** (`combine_transforms`). When the stage outcome is `allow-with-transform`, the kinds of every matching `allow-with-transform` flow are applied, each kind once, in application order (`drop-field+redact`). Where several flows require one kind on one part, the categories are united, and a flow without a list, which is about all of the part, absorbs them (P0Ab-7). A deferred `rehydrate_to` would be the other way round, an intersection: it is a permission. The two kinds always combine; a kind that could not would have to deny, and the exhaustive match in `application_rank` makes adding a kind without an order a compile error.

S-7.2 **What a decision records** (AQ-02(b), Option B; section 13). `Decision.transforms` is the combined list of kinds. `Decision.obligations` says what each applies to: one entry per part and kind, `(part, kind, categories, flows)`. A transform flow contributes its kind to every part with a view (provenance, or one detection) its match holds on, for the categories its `transform.categories` names, or all of the part when absent; entries of one part and kind unite their categories (all absorbs) and flows. The kinds of the obligations are exactly `transforms`, and both are set or empty together.

S-7.3 **Declassification (P0Ab-1).** A flow with `declassifies_to` below the request class `C` permits the data *as* the lower class. So the transforms must bring all of it there. Let `N` be the applied transform flows with a `declassifies_to` below `C`, and `to` the lowest of these. When `N` is empty, nothing is lowered and nothing is asked. Otherwise the lowering is honoured when all of this holds:

1. `C` is not `restricted`. **`restricted` data is never declassified**, by any transform, `redact` included, whatever `class.restricted.declassifiable_by` lists (the safe direction until the owner decides decision 6 of the design; P0A-F43).
2. The `declassifiable_by` of `C` lists the transform kind of every flow of `N`.
3. For every part whose own class is above `to`, on each of its views (S-5.4), and for every category of the view (as the design says; this text said "every category that brings a class above `to`", which asks for less than the code does, V9-5): some applied flow whose match holds on that view reaches the category, and drops it, or redacts it and the org's `[categories] detected_by` has an entry for the category. A binding, a label, `default_class` or a detector that gives such a class without a category counts as `uncategorised`, which only a transform of all the part, or one that names it, reaches, and only `drop-field` removes. The view does not get that category for the match: a flow that holds only through it has no obligation on the part (S-7.2), so it removes nothing there.

`detected_by = { c = ["d"] }` is the org's statement that content of category `c` consists of values that these detectors find. The engine does not check it. A detector's `adds` is no such statement: until the review of 2026-12-24 a redaction of `pii`, which changes the values a detector finds, made a record `internal` with the names and addresses that no detector finds.

When it is honoured, the effective class of the part of the decision is the highest class that any applied flow leaves, where a flow without a `declassifies_to` leaves `C`. When it is not, the request is denied with `aegisq.class-not-lowered` first. The deny is an ordinary one of the rules: it is not replaceable, a flow waiver may lift it (S-8.2), and `warn` and `observe` record it. `not_lowered` names the parts and the categories. `policy lint` warns (`lowering-never-honoured`) about a flow that can never lower the class it names.

`to` is the *lowest* `declassifies_to` of `N`. The design said the highest (design 5.3, step 6) until 2026-12-25; then one more matching flow with a higher `declassifies_to`, which a detection can bring, would ask for less and lift a deny, against I-3.

S-7.4 `effective_class` is the declassified class only when the enforced outcome is `allow-with-transform` or `reroute`; otherwise it is the request class. It is the highest class that the rules leave the data at, over every class and layer that decided (S-11.1, S-11.6), also where that class's own decision was less restrictive than the one that stands (FP-15). Session taint is not computed by the engine; the design requires it to record the pre-transform class (design 5.3), which the engine's `class` field reports.

## 8. Waivers

S-8.1 **Where they apply** (`waiver_applies`): scope (project and env, each when given) matches, and `granted_on <= as_of <= until`. Waivers in project files never reach the engine (the parser refuses them).

S-8.2 **Flow waivers.** If the request class is waivable (`waivable` is not `false`), and every view of every part is *addressed* by the matching flows (each category, source and detection of the view covered, as by a permissive flow, by a matching flow whose match holds on the view, whatever its outcome; FP-2, fixed 2026-12-20), the least restrictive grant whose outcome is below the stage outcome and that applies and matches wins. It sets that outcome and clears transforms, obligations, declassification, reroute and alternative. So a waiver loosens only what a rule decides: a source, category or detection that no matching rule addresses stays a default deny, which no waiver lifts. *Addressed* leaves `transform.categories` out of account: a flow that matches a part and redacts only `pii` in it addresses the part's other categories as well. Such a request is a default deny without a waiver (the redaction does not cover the rest, S-5.3), and a waiver may lift that deny. So "a waiver never lifts a default deny" holds only for a deny whose cause is something no matching flow names. A grant of `allow-with-transform` is refused by validation and skipped by the engine (AQ-01).

S-8.3 **Grant match** (`grant_matches`): class contains, destination (with `*external`) contains, operation contains, and `covered_by(categories)`: when listed, every category of the request is in the list; when left out, the request carries no `uncategorised` (W1-19d). An empty category set never matches. A grant has no `source` or `detected` key; S-8.2's addressing rule keeps it from reaching a source or detection that no matching flow addresses.

S-8.4 **Mode waivers** lower the mode in force to the least strict granted mode below it, for a waivable class.

S-8.5 **Destination waivers** read a declaration that lapsed (not one before its `declared_on`) as of `review_by`, for a waivable class and a request the grant matches, when the grant lists the destination by its id. A destination waiver is recorded in the decision's `waivers` when a class or flow `require` holds only because of it.

S-8.6 **Limit waivers** skip the limit whose id the grant names (S-9.3).

S-8.7 **Ties between waivers (the owner's decision of 2026-12-22).** When several flow waivers apply and their grants are equally permissive, the first applicable one in file order is recorded, in the engine and in the reference model. "Applicable" means it passes S-8.1 to S-8.3: a waiver that is out of scope, not in force or does not match is passed over, wherever it stands. A more permissive grant wins from any position, so file order breaks ties only.

File order determines audit attribution only, never authorisation. It decides which id appears in the decision's `waivers` and counts as exercised; it changes no other field. Two consequences for readers of those fields: `policy test --require-coverage` reports the waiver that lost the tie as not exercised, and a baseline that pins `waivers` shows a reordering as a change.

The decision was already the code's behaviour; it was not specified until now. As built, mode waivers (S-8.4) and limit waivers (S-8.6) break ties the same way. Of several destination waivers that would do, the first is recorded. When decisions of equal rank are merged (S-11.2), `waivers` is the union of theirs.

**Which waivers a decision names (U10b-2).** `waivers` holds every waiver without which the decision would be another. Those are the waivers of the cells (a class under a layer, S-11) whose decision stands, and those of a cell that would have changed the whole if it had been decided without waivers. Until the review of 2026-12-24 only the first were named: a deny at one class that a waiver lifted, beside a stricter flow at another class, left no trace. A waiver that changed nothing is not named. A mode waiver is named when the mode would be stricter without it.

Tested by `among_equal_flow_grants_the_first_applicable_waiver_in_the_file_is_recorded` (both orders, engine and reference model) and `property_the_order_of_waivers_never_changes_an_authorisation` (reversed and rotated waiver orders on generated requests, all four kinds).

## 9. Velocity limits and counters

S-9.1 A limit matches on class, destination, operation and any-of categories. Its counters are its own (design 9: one for each limit, principal and capped quantity, over a sliding window): the facts give one set for each limit (`limit_counters`), or one that stands for all of them (`counters`). When the first is given, a limit without an entry is exceeded (S-9.2).

S-9.2 **A missing counter counts as exceeded** (AQ-03). A limit is exceeded when any counter it caps is missing from the facts or above its maximum.

S-9.3 A matching, exceeded limit is skipped when a limit waiver for its id applies and the class is waivable. Otherwise `on_exceed` maps `deny` and `kill` to `deny`, `warn` to `warn` and `reroute` to `reroute` (to the limit's `reroute_to`). The engine does not set a kill switch; `kill` is a deny here.

S-9.4 A firing `deny`, `kill` or `reroute` limit removes replaceability and the alternative, even when it does not change the outcome (PR-policy-engine-3). A limit more restrictive than the current outcome clears every effect and decides, with its id first. A `reroute` limit that fires on a reroute to another target denies with `aegisq.reroute-failed` first (FP-4).

## 10. Reroutes, built-ins and modes

S-10.1 **One hop, judged as a direct request** (`take_target`). The target must accept the request as it would accept it directly: its stage is taken for the same facts **at every class of the range (S-11.1) and under every layer (S-11.6)**, not only at the class whose flow rerouted. The reroute fails, as a deny with `aegisq.reroute-failed`, when the target is undeclared, killed, unreachable or TEE-required, or when any of those stages is itself a deny or a reroute. Until the review of 2026-12-23 only the stage of the rerouting class was taken, so data could be rerouted to a destination that denies it directly (FP-8).

S-10.2 **Full target decision.** A successful reroute carries, from every one of those stages, the target's transforms and obligations, declassification, rules and waivers (PR-policy-design-3). It also carries the protections of the original destination (I-24, owner's invariant, built 2026-12-20): the obligations of every matching `allow-with-transform` flow there whose own `require` the original destination meets go with the request and are merged with the target's. When the original destination's flows carry transforms, the request declassifies only to the highest of those flows' and, when the target transforms, the target's `declassifies_to`. The condition of S-7.3 is asked at the target, as for a direct request. At the original destination it is asked for the views on which none of the reroute flows holds; those that a reroute flow takes away are the target's matter. When it is not met there, the request is denied with `aegisq.class-not-lowered`. (The design said until 2026-12-25 that the origin never denies for this. Then a detection that brings a reroute would lift the deny of the rest of the request, against I-3.) A protecting flow whose transform applies to no part fails the reroute (`aegisq.reroute-failed`), as an unplaced transform denies (S-7.2). This only adds transforms. The kill-switch fallback carries them in the same way. A reroute that carries transforms, or an `allow-with-transform`, with `transform_fails` set is a deny with `aegisq.transform-failed`.

S-10.3 **Built-ins** apply after the stage and settle, and clear every effect, replaceability included:

| Built-in | Fires when | Level |
|---|---|---|
| `aegisq.unknown-destination` | The destination is not declared | Enforcing |
| `aegisq.tee-unavailable` | The destination requires a TEE (unreachable until attestation is designed) | Enforcing |
| `aegisq.destination-drift` | Any drift fact | Enforcing |
| `aegisq.kill-switch` | The destination is killed; a non-deny outcome with a fallback destination takes that destination's full decision instead (S-10.2), else deny | Always |
| `aegisq.credential-egress` | The request carries `credentials` | Always |

S-10.4 **Modes** (`mode_in_force`). At one class, the mode is the strictest of the default (`observe` when none) and every matching scope (project, env, class, destination), then possibly lowered by a mode waiver (S-8.4). **The mode of the request is the strictest over its classes and layers,** and every one of them is decided in it (U10b-9). Before, each class kept its own, and one decision could say `allow`, `would_be: deny` and `fail-closed` at once.

A scope with a `project` or `env` matches a request that does not say which one it has (U10b-8): what is unknown may be the stricter one. The effective policy knows its own project, and that is used for its own scopes; the org policy that it carries is asked as if it stood alone, where every project scope matches (U10B-2). So a request that names no project is decided no looser than by its org, also when the project file gives a name that is in no scope of the org. A waiver is the other way round: one with a scope does not apply to a request that does not say.

Then:

| Mode | What is enforced |
|---|---|
| `fail-closed` | The decision as it stands |
| `transform` | The decision, except that a replaceable deny with an alternative becomes the settled alternative (S-6.4, S-10.1) |
| `warn` | With an Enforcing or Always built-in: the decision. Otherwise any non-allow outcome becomes `warn`, and transforms, obligations, reroute and declassification are dropped |
| `observe` | With an Always built-in: the decision. Otherwise `allow`, effects dropped |

`would_be` is always the outcome before the mode was applied. Where the mode dropped the effects of `would_be` (`warn`, `observe`), `would_be_effects` records the reroute targets and obligations it would have had, so that replay can compare them (FP-13).

The mode under the effective policy is never below the org's own mode for the same request (S-11.6), and the recorded `mode` is that one, also when the project hides the destination that an org mode scope names (U10-adv-6).

**Work (U10b-1).** `Engine::evaluate_within` takes a number of steps and refuses a request that would need more, before it does the work. The number is an upper bound that depends on the policy and the facts alone. A step stands for 2 to 9 ns, whatever it is spent on; that includes the names of categories, sources and detections that the classification copies for each part (V9-1: these were not counted, and one step of a policy with 64 categories in each binding took more than 300 ns). `policy test` gives a run 10,000,000,000 steps and lets its decisions name at most 1,000,000 ids; more is an error (exit 2), and nothing is reported. A gateway needs a limit of its own, far below that.

## 11. Deciding across classes; inheritance

S-11.1 **Every class from the lowest part up** (`evaluate`). The request is decided at each class from the lowest provenance class of a part (bindings, label map and `default_class` only, S-4.1) to its class, each time with the mode, waivers, limits and flows judged at that class, under every layer of S-11.6. The most restrictive outcome stands. Until FP-5 (fixed 2026-12-20) the range started at the request's provenance class, the highest of the parts', so one more part of a higher class could move the decision past flows keyed to the other parts' class.

S-11.2 **Equal outcomes** (`merge_equal`). The decision at the higher class stands, with the rules of both. For `allow-with-transform`, and for two reroutes to the same target, the transforms and the obligations of both are combined (S-7.1, S-7.2) and the effective class is the higher of the two. Two reroutes to different targets deny with `aegisq.reroute-failed`, in `would_be` as well, in every mode (U10b-3). The reroute case is new with FP-1 (section 15): before it, the higher class's reroute kept only its own transforms.

S-11.3 `would_be` is the most restrictive over the classes, and `class` is the request class.

S-11.4 **Inheritance** (`resolve`). A project may only use the closed list of design 6.2, in the stated direction, and the result is also checked by outcome. For every set of facts the effective decision must be at least as restrictive as the org's, and between two `allow-with-transform` decisions the effective one must apply every kind the org's did. Classification changes must only raise, and must not move data out of a class-keyed mode scope or limit, or into a waiver's reach (the resolver's module comment lists the refusal codes). A project flow of any outcome that addresses data, within an org flow waiver's grant, that no single org flow addresses is refused (`flow-enters-waiver`, FP-2): it would bring a default deny into the waiver's reach while both sides deny on the flows alone. The check is per flow and per org flow, so it may refuse a flow that several org flows address together.

S-11.5 **What the resolver's search is, and is not.** The outcome check searches certificates of the facts the flows can tell apart, for one view of one part, on the flows' own outcomes. It is not exact, and this document's earlier claim that it was is withdrawn. The review of 2026-12-23 found changes it accepts whose merged rules alone are looser than the org's; it does not see:

- requests of several parts (a classification change can take out of the range the one class that denied another part);
- the alternative of `transform` mode, reroute targets, and the obligations of a reroute;
- a deny that comes from two conflicting reroutes, which needs two witnesses;
- everything a class raise does to waivers and limits beyond the checks of S-11.4: for example data that no flow names, which no waiver reaches, raised to a class where a transform flow does not lower it (S-7.3), a deny that a flow waiver may lift.

The search still refuses most loosening changes, and says where they are. It is a diagnosis for the author of the project file. **The guarantee is S-11.6**, which does not depend on it. A pair too large to check is refused, never answered from part of the search; since FP-7 the limit counts all of the search's work, and since the review also the comparison of source patterns.

S-11.6 **The org floor** (`evaluate`, layers). An effective policy carries the org file it was resolved from, word for word, in `resolved_from.parent`. The parser refuses an effective policy without it, and one whose text does not have the digest `resolved_from.parent_sha256`. The engine decides every request under two layers, the org policy and the effective policy, each classifying the request by its own rules, at every class of its own range. The decisions are merged as those of several classes are (S-11.2): the most restrictive outcome stands, equal outcomes unite their obligations and rules, and reroutes to different targets deny. A reroute target is judged under both layers (S-10.1). In the effective layer the mode is at least the org's. What an effective policy says of the org's own entries is compared with the org it carries when it is read (`beyond_org`, U10b-9): a file whose merged endpoints, deployments, regions or attributes of an org destination are not those of the org, or a permitted change of them, is refused.

It follows, for **every** request and whatever the project file contains:

1. the outcome and `would_be` are at least as restrictive as the org's;
2. every obligation of the org's decision is held, unless the outcome is a deny;
3. a reroute goes where the org's reroute goes, or the request is denied; a reroute the org does not make goes only where the org policy would let the same request go directly, with the obligations it would have there;
4. a waiver the org grants loosens only the org's own rules as the org wrote them: under the effective layer it cannot loosen further, since the org layer's decision without the project's change still stands.

This holds by construction for the outcome (a maximum over a set that contains the org's decision); the tests of section 14 (I-10) check it, and 2 and 3, on the code. The floor compares with the org policy *as carried*. A person who writes an effective file by hand, with another org policy in it, has written another org policy: the digest of the effective file, or `--parent-sha256`, is what a consumer pins.

What the floor does not do: it does not make the effective policy mean what the project's author intended. A change that the resolver's search misses resolves without a message and has no loosening effect.

## 12. Where the code and the design differ

| Id | Design | Code | Direction |
|---|---|---|---|
| D-1 | 4.4: credential egress is enforced "in every mode above observe"; observe is owner decision 15.3 | `Always`: also enforced in `observe` (the recommended answer to 15.3, tested by `credentials_are_denied_in_every_mode_and_cannot_be_waived`) | Stricter; the design text should record the answer once the owner confirms 15.3 |
| D-2 | 7.1: observe enforces "authentication, kill switch and unparseable requests" | The engine has no authentication or parse facts; those belong to the gateway. Observe enforces the kill switch and credential egress | Partly not applicable to an offline engine |
| D-3 | 9.1: `kill` sets the kill switch for that principal and destination (owner decision 15.10) | `kill` is a deny; nothing is set | Gateway work; not a loosening of the decision |
| D-4 | 8.1: agent principals without a gateway-minted session are denied; the taint floor applies | No session or principal-kind facts; taint is a fact | Gateway work |
| D-5 | 3 and 5.3: `transform` names every transform "with their parameters" | Kinds, plus obligations per part with categories and requiring flows (S-7.2) | Resolved by Option B (section 13); parameters beyond categories do not exist for the two kinds |
| D-6 | 6.3: a grant must cover every category of the request | Categories are all-of, and a flow waiver applies only to a request whose every view the matching flows address (S-8.2) | Resolved by the owner's FP-2 decision (2026-12-20); the design text does not state the addressing rule |
| D-7 | 5.3 step 5 (W1-19e): among equal decisions "the one at the higher class, with the transforms every equal decision requires" | Before FP-1, reroutes to the same target kept the higher class's transforms only | Fixed with this document (FP-1) |
| D-8 | 5.3 example and 6.2: `pseudonymize`, `tokenize`, `rehydrate_to` | Refused by the parser until G-CRYPTO | Stricter, as documented in the design |
| D-9 | 5.3 step 3: "Rule order does not matter" | Two matching reroutes (or a reroute limit and flow) to different targets deny (S-6.1, S-9.4) | Resolved by the owner's FP-4 decision (2026-12-20); tested by a permutation property (I-19) |
| D-10 | 4.2 and 5.3 step 5: the request's class is the maximum over its parts, and detector raises are decided from the provenance class up | Decided from the lowest part's provenance class up (S-11.1) | Stricter: it only adds decisions, of which the most restrictive stands (FP-5) |
| D-11 | 5.3 step 3 and 7.4: a reroute takes the target's decision | The target's decision plus the transforms the original destination's flows require (S-10.2, I-24) | Stricter: it only adds transforms; the design text should record the owner's invariant |

| D-12 | 6.2: the resolver proves that a project is at least as restrictive | The engine decides by the org policy as well (S-11.6); the resolver's check is a diagnosis | Stricter. The design text must state the floor, the `parent` key and what the check does not see |
| D-13 | 5.3 step 5 and 7.4: a reroute takes the target's decision | The target is judged at every class of the request (S-10.1) | Stricter: it only adds denies and obligations |
| D-14 | 5.4 and decision 6 (open): an org may list `redact` for `restricted` | No transform declassifies `restricted` (S-7.3) | Stricter, until the owner decides |
| D-15 | 5.3 step 6, until the design was corrected on 2026-12-25: `to` is the highest `declassifies_to` of the flows that lower the class | The lowest (S-7.3) | Stricter; with the highest, one more matching flow could lift a deny (I-3) |
| D-16 | 5.3 step 6, until the design was corrected on 2026-12-25: a reroute keeps the origin's obligations, and the origin does not deny for a class that is not lowered | It does, for the views that no reroute flow takes away (S-10.2) | Stricter, for the same reason |
| D-17 | 4.2 and 5.3: a binding without categories beside one with categories | Counts as `uncategorised` in S-7.3 when its class is above `to` | Stricter |

## 13. AQ-02(b): what a transform obligation is (owner decision: Option B)

**Decision (owner, 2026-12-20): Option B**, obligations per part. Built as S-7.2 describes, and the options table below is kept as the record of what was chosen between.

**The gap it closes.** A decision said `drop-field+redact`, but not which categories each kind applies to, nor which flow required it, nor on which part. A gateway reading the decision could not tell "redact the PII" from "redact everything". Replay compared only the label, so a policy change that narrows `transform.categories` from `[pii, pci]` to `[pii]` passed `--fail-on-change loosening` unseen.

**What was built.**

1. **Shape.** `Decision.obligations` lists `(part, kind, categories, flows)`: `part` is the index of the part in the request (0 for a request without parts, which is one part); `categories` is absent for all of the part; `flows` names every flow that requires it. Sorted by part, then in application order.
2. **Origin.** Each matching `allow-with-transform` flow contributes, on each part with a view its match holds on, its kind for its `transform.categories`. This is the same per-view matching that coverage uses (S-5.4), so a flow that covers nothing of a part does not oblige anything of it either.
3. **No target, no execution.** A transform flow that holds on no view of any part (it matched only through the union of the parts) denies the request with `aegisq.transform-failed`; in `transform` mode such an alternative stands in for nothing. The reference model (resolve.rs) does the same, written apart. *Superseded in part on 2026-12-21 by FP-6 option (a):* such a flow no longer applies at all (S-5.1), so the deny is a defensive check that matching alone no longer reaches.
4. **Carried and combined.** Obligations go with the transforms: through the alternative (S-6.4), the reroute target and the kill-switch fallback (S-10.2), and the merge of equal decisions across classes (S-11.2, by union). They are cleared with the transforms: by a flow waiver (S-8.2), by any deny, and in `warn` and `observe` (S-10.4).
5. **Replay.** The report records `obligations`. Against a baseline that records them, an obligation that is gone or narrowed (a part, a category or a requiring flow fewer), with nothing else changed, is a loosening; a wider one is a tightening; both at once is *changed*, which gates as a loosening. A baseline written before obligations existed is not compared on them.
6. **Meaning for a gateway** (unchanged from the proposal): each obligation applies its kind to the content of its part that the classifier attributed to a category in its scope, and with all to the whole part. The engine cannot check that a gateway does this.

**The proposal's open questions, as built and confirmed by the owner on 2026-12-20:** (2) an obligation with all categories does not need `uncategorised` named: it follows `transform.categories` being absent, and covers the whole part. (3) A requiring flow fewer, with the same part, kind and categories, counts as a loosening in replay (the conservative reading). The resolver's outcome check is unchanged: it searches one view of one part, where the obligations are the kinds with their flows' categories, and the org's own obligations are held whatever the project changes (S-11.6). (Until 2026-12-24 this sentence argued from "a project can only add flows", which was untrue: a raised class can leave a flow, and its obligation, behind.)

**The options as proposed:**

| Option | Decision carries | For | Against |
|---|---|---|---|
| A (recommended then) | One set of `(kind, scope, flows)` per request | Small change: the engine already has every input. Replay can rank scope changes | A gateway applies each obligation to every part with those categories, which may transform more than one flow intended |
| B (chosen) | Obligations per part `(part index, kind, scope, flows)` | Exact: no part is transformed for another part's sake | Larger change. Decisions grow with parts, and the resolver's single-part search would need a per-part argument |
| C | Kinds only, with "apply to all content" as the contract | No engine change | Wrong for `drop-field`, which would drop everything; it hides the narrowing that replay should catch |

The proposal asked the owner (1) A, B or C; (2) whether an obligation with scope `all` should also need `uncategorised` named, to match W1-19c; (3) whether replay should treat a change of the `flows` set with the same scope as a change that gates. (1) was answered with B; (2) and (3) as built above, confirmed by the owner the same day.

## 14. Invariants and their evidence

"Tested" names example or property tests; none of this is a proof. "Argued" means the reasoning is in this document or the resolver's comment and nothing checks it.

| Id | Invariant | Evidence |
|---|---|---|
| I-1 | No matching flow, or an uncovered permissive or reroute outcome: deny, and that deny is never replaced | Tested: `pr_policy_design_1_*`, `w1_19a_*`, `w1_19c_*`, `a_reroute_needs_coverage_too` |
| I-2 | Coverage per part: a flow covers a part's provenance only through a match on that view | Tested: `coverage_is_decided_for_each_part_not_for_the_union`, `a_flow_keyed_by_a_detection_covers_only_what_the_detection_adds` |
| I-3 | Adding a detection to any part never makes the outcome or `would_be` less restrictive | Tested: property `property_adding_a_detection_to_any_part_never_turns_a_deny_into_an_allow` (400 generated policies; the test asserts at least 40,000 compared pairs). Was **violated** in the full bounded universe by FP-6 (found and fixed 2026-12-21 with option (a)); holds in the full bound since |
| I-4 | Adding a detection never drops a transform at an equal `allow-with-transform` or at an equal reroute to the same target | Tested: `aq_02_a_detection_keeps_the_lower_class_transform`, `fp_1_*`, and the property above (which reaches the reroute branch at least 20 times but did not reach the FP-1 counterexample before the fix; see FP-1) |
| I-5 | Credential egress and an active kill switch hold in every mode and cannot be waived | Tested: `credentials_are_denied_in_every_mode_and_cannot_be_waived`, `the_kill_switch_uses_its_fallback_and_holds_in_every_mode` |
| I-6 | A failed transform or reroute denies in `transform` and `fail-closed` | Tested: `a_failed_transform_denies_in_every_enforcing_mode`, `a_reroute_is_checked_at_its_target_one_hop_only` |
| I-7 | An explicit flow deny is final in `transform` mode unless `transformable` | Tested: `an_explicit_flow_deny_is_final_in_transform_mode` and the W1-06b tests |
| I-8 | A firing deny, kill or reroute limit is never replaced; a missing counter is exceeded | Tested: `pr_policy_engine_3_*`, `aq_03_a_missing_counter_does_not_pass_a_limit` |
| I-9 | A reroute and a kill-switch fallback carry the target's full decision | Tested: `pr_policy_design_3_a_reroute_takes_the_targets_full_decision` |
| I-10 | For every request, the effective policy decides at least as restrictively as its org, holds the org's obligations, and reroutes only where the org would (S-11.6) | By construction for the outcome, and tested: `data_floor.rs` (each counterexample of the review of 2026-12-23 with its control; `generated_projects_that_resolve_never_loosen_their_org`; `an_org_layer_holds_under_any_policy`), E-7 and E-11 of the bounded checks, `differential_*`, and the invariant of the `data_policy` fuzz target. Until 2026-12-24 it rested on the resolver's search and was **violated** (FP-9) |
| I-11 | The engine decides as the specification says | Tested on generated facts against two reference models: the resolver's (`the_resolvers_reference_model_*`), and one written from this document's text alone (`model` in `data_floor.rs`), which covers several parts and classes, detections, taint, asserted labels, modes, waivers, limits, reroute targets, the alternative and the org floor. The second reads retention only of `require`, and globs with one `*` at the end |
| I-12 | Every mandatory obligation is kept and incompatible obligations deny | Kinds and, since Option B, obligations per part are kept across classes, reroutes and alternatives (I-4, I-22, I-23). No incompatible pair of kinds exists today |
| I-13 | Uncertainty fails closed: a declaration that lapsed or that nobody has made yet reads `unknown`, an undeclared destination denies, a missing counter is exceeded, no flow is a deny | Tested for each case named; "uncertainty" in general is not a checkable property |
| I-14 | The engine is deterministic: equal inputs give equal decisions | Argued: no clock, randomness, I/O or hash iteration order (only `BTreeSet`, `BTreeMap` and `Vec`) |

**The owner's proposed invariants (2026-12-20).** The owner proposed ten more, numbered I-13 to I-22 in their message. This document already used I-13 and I-14, so they are numbered I-15 to I-24 here, with the owner's number in brackets. Like the rows above, "tested" means checked by the named tests on example and generated inputs, not proved. Where a test is said to fail on the earlier engine, that was checked by running it against the engine of the commit before the fix.

| Id | Invariant | Evidence |
|---|---|---|
| I-15 [I-13] | A transformation never escapes the parts its flows authorise it on | Tested: `property_obligations_name_their_part_their_flows_and_nothing_else` (1,500 generated policies in `fail-closed` or `transform`; each obligation's flows are checked, apart from the engine's code, to hold on its part, and its categories to be exactly the union of its flows' `transform.categories`), `aq_02b_each_part_carries_only_the_transforms_its_own_flows_require` |
| I-16 [I-14] | Every transformation keeps the flows that require it | Tested: the same property (every obligation names at least one flow, of its kind; the obligations' kinds are exactly `transforms`) |
| I-17 [I-15] | A waiver authorises no source, category, detection or view that no matching rule addresses | Tested: `fp_2_a_waiver_never_reaches_a_source_or_view_no_rule_addresses` (the owner's CRM and wiki table), `property_a_waiver_never_lifts_a_default_deny` (written apart from the reference model: a request the policy without waivers leaves to the default deny is lifted by no flow waiver; it holds for the policies generated there, none of which has the exception of S-8.2), and for inheritance `fp_2_a_project_flow_that_addresses_what_no_org_flow_does_inside_a_waiver_is_refused`. The first two fail on the earlier engine |
| I-18 [I-16] | Conflicting mandatory reroutes deny | Tested: `fp_4_*` (two flows in both orders, alternatives in `transform` mode, a reroute limit with a flow), all failing on the earlier engine. In `warn` and `observe`, `would_be` is the deny and the mode decides the outcome, as for every deny |
| I-19 [I-17] | The order of rules changes no authorisation or routing | Tested: `property_the_order_of_flow_rules_never_changes_a_decision`, comparing normalised decisions (outcome, `would_be`, mode, classes, transforms, obligations, target, waivers, and rules as a set) over reversed and rotated flow orders, with flows aimed at reroute conflicts. Fails on the earlier engine. Waivers: `property_the_order_of_waivers_never_changes_an_authorisation` permutes them and compares every field except the two that attribute the decision to waivers (S-8.7). Limits are not permuted |
| I-20 [I-18] | A transform with no part to apply to prevents execution | Since FP-6 option (a) (2026-12-21), a transform flow with no part to apply to does not apply (S-5.1), so it never authorises execution; the deny with `aegisq.transform-failed` stays as a defensive check. Tested: `aq_02b_a_transform_flow_that_holds_on_no_part_does_not_apply`, `fp_6_a_transform_flow_applies_only_where_it_holds_on_a_part`, and the property of I-15, which now asserts that no generated decision reaches that deny (it did 8 times with its seed before) |
| I-21 [I-19] | Removing or narrowing an obligation does not pass replay unseen | Tested: `aq_02b_the_baseline_ranks_a_narrowed_obligation_as_a_loosening`. Holds only for cases in the fixtures and against a baseline that records obligations |
| I-22 [I-20] | Adding a part does not remove the obligations of the other parts, nor loosen the decision | Tested: the property of I-15 adds a part to each request and checks both. It found FP-5, and fails on the engine before the FP-5 fix. Was **violated** in the full bounded universe by FP-6 (found and fixed 2026-12-21 with option (a)); holds in the full bound since. The session taint and an asserted label raise in the same way: `reroutes_and_raises_never_loosen_on_generated_policies` (FP-15) |
| I-23 [I-21] | A detection does not reduce the required transforms | Tested: `property_adding_a_detection_to_any_part_never_turns_a_deny_into_an_allow` now checks that, at an equal `allow-with-transform` or reroute to the same target, every obligation is still held. A detection that changes the outcome is a visible change, covered by I-3 |
| I-24 [I-22] | Rerouting keeps every applicable mandatory protection | Tested (2026-12-20): a reroute, the kill-switch fallback included, carries the target's whole decision and the transform obligations of the original destination's flows (S-10.2, D-11); built-ins and limits apply to it. `i_24_a_reroute_carries_the_protections_of_the_original_destination` and `pr_policy_design_3_a_reroute_takes_the_targets_full_decision`, and the reference model agrees on generated facts; all three fail on the earlier engine. "Applicable" is read as: flows that match the request at the original destination and whose own `require` that destination meets. A flow whose own `require` is unmet is a final deny (S-6.2) and so carries nothing to a reroute |
| I-25 | A request is rerouted only where the same request, sent there directly, is neither denied nor rerouted, and it carries the obligations it would have there | Tested: `f1_*` and `reroutes_and_raises_never_loosen_on_generated_policies` in `data_floor.rs`. New with FP-8 |
| I-26 | No transform lowers `restricted` data | Tested: `f43_no_transform_declassifies_restricted_data` |
| I-27 | A class is lowered only when every category that brings a higher class is dropped, or redacted and declared in `detected_by`, on every view | Tested: `p0ab_1_*` and `property_nothing_added_lifts_a_deny` in `data_lowering.rs`, the model of `data_floor.rs`, and exhaustively for one and two flows and one and two parts: E-12 (`bounded_a_class_is_lowered_only_when_all_of_the_data_is`) |
| I-28 | A part with a label that no map names is `restricted`, and the label lifts no deny | Tested: `p0ab_11_*` and the property above |
| I-29 | Every waiver without which the decision would be another is named, and no other | Tested: `u10b_2_*`, and `waivers_named` on generated policies, which decides each request again without the waivers |

## 15. Findings

**FP-1: an equal reroute dropped the lower class's target transforms (fixed with this document).** Writing S-11.2 from the code showed that `merge_equal` combined transforms only for `allow-with-transform`. A request whose detector raised it from `internal` to `confidential`, under flows that reroute both classes to `internal-llm`, where the target redacts `internal` data and allows `confidential` data, was rerouted with transform `none`. Without the detection it was rerouted with `redact`. So a detection removed a redaction, against design 5.3 step 5 and the W1-19e property. The fix is the AQ-02(a) rule applied to reroutes with the same target; it only adds transforms. The regression test `fp_1_a_detection_keeps_the_lower_class_transform_of_an_equal_reroute` fails without the fix and passes with it. The property test gained the same check, but its generator did not produce the counterexample on the old code, so the targeted test is the evidence. Severity: a loosening in an experimental engine that decides no real traffic.

**FP-2: waivers did not see sources or detections (fixed 2026-12-20; D-6).** A flow waiver could turn the default deny for an uncovered source or detection into `allow`. The owner confirmed it from the source (grants have no source or detection keys, and the waiver replaced the decision without checking coverage per part) and decided that waivers may not authorise uncovered sources or views. Fix: a flow waiver applies only when every view is addressed by the matching flows (S-8.2), in the engine and, written apart, in the reference model; and the resolver refuses a project flow that would bring data into an org waiver's reach (S-11.4). Consequence for policies: a waiver can no longer lift a default deny, so an org that means a waiver to lift a deny must state the deny as a flow. The example org now does (`conf-to-anthropic-us-denied`, `transformable` as the default deny it stands for).

**FP-4: two reroutes at one class were settled by file order (fixed 2026-12-20; D-9).** The owner confirmed it and asked for both paths to be corrected. Fix: conflicting reroute targets deny with `aegisq.reroute-failed` at the stage, between a reroute limit and a flow, and leave no alternative in `transform` mode (S-6.1, S-6.4, S-9.4); the reference model denies alike; `policy lint` warns (`reroute-conflict`) on reroute rules whose matches can overlap with different targets. The report as it was: when two matching flows reroute to different targets at the same class and nothing more restrictive matches, the target was the first flow's in file order. Swapping the two flows in the file swaps the target; this was checked with a throwaway test and is not committed. Across classes the same conflict denies with `aegisq.reroute-failed` (S-11.2), so the engine is not consistent with itself. `policy lint` does not report it. The resolver appends a project's flows after the org's, so where an org reroute flow matches, the org's target stands in the effective policy. Whether the resolver's outcome check would see a project change that moves a request to a different reroute target of equal rank was not checked here. The fix above is the one proposed then; it made some decisions of existing policies more restrictive, and the reference model changed with it.

**FP-5: one more part could loosen a decision or drop the other parts' obligations (fixed 2026-12-20; D-10).** Found by the property written for I-22 while building Option B. The request was decided from its provenance class up, and that class is the highest of its parts'. Adding a part of a higher class therefore moved the decision past flows keyed to the other parts' class. In the counterexample, an internal wiki part carried a `drop-field` obligation from a flow for internal data; a confidential part added beside it raised the request to confidential, and the wiki part's obligation was gone. The same mechanism loosened outcomes: internal personal data alone was a default deny, and with a customer record beside it the request was allowed with a transform (`fp_5_adding_a_part_of_a_higher_class_never_loosens_the_decision`). Fix: decide from the lowest provenance class of a part up (S-11.1). It only adds decisions, of which the most restrictive stands. Severity: a loosening in an experimental engine that decides no real traffic.

**FP-6: a transform flow matched through different parts denies, and one more detection lifts the deny (found 2026-12-21; fixed 2026-12-21 with option (a), the owner's decision).** Found by the bounded check E-1 at the full bound ([FORMAL_VERIFICATION_PLAN.md](FORMAL_VERIFICATION_PLAN.md), section 3.1). Flows are matched against the request's unions (S-5): a flow `{ source = ["crm-records"], detected = ["email"] }` matches a request whose CRM part has no email and whose wiki part does. Its obligations are placed per part (Option B), and no single part holds both conditions, so I-20 denies with `aegisq.transform-failed`; at a reroute target the same deny becomes `aegisq.reroute-failed`. Add an email detection to the CRM part, or a third part that is CRM data with an email, and the flow holds on that part: the request is allowed with the transform, or rerouted. Minimal case, `fail-closed`, destination `internal-llm`:

```toml
[[flow]]
id = "f0"
match = {  }
outcome = "allow"
[[flow]]
id = "f1"
match = { source = ["crm-records"], detected = ["email"] }
transform = { kind = "redact" }
outcome = "allow-with-transform"
[[flow]]
id = "acc"
match = { categories = ["pii", "pci", "hr", "uncategorised"], destination = ["internal-llm", "openai-eu-gpt"] }
outcome = "allow"
```

with parts CRM (no detection) and wiki (email): deny, `aegisq.transform-failed`. The same with an email detection on the CRM part as well: allow-with-transform, redact on the CRM part.

This breaks I-3 and I-22 as stated (a detection, or a part, makes the decision less restrictive). The deny it lifts is stricter than the policy reads part by part: no part meets `f1`, and `f0` allows the request, so the per-part reading is `allow`, and the lifted decision is not looser than that reading. Content can trigger it (an email address in one part), so it matters for predictability more than for confidentiality. Severity: a monotonicity defect, in the fail-closed direction, in an experimental engine that decides no real traffic.

The options put to the owner were: (a) a permissive flow with a transform applies only where it holds on some part, so a flow that matches only through the union of different parts neither applies its transform nor counts as matching (deny flows keep matching the union, which only adds restrictions); (b) keep the deny and restate I-3 and I-22 to exclude it, which leaves content-triggered non-monotonicity. Recommended: (a), with E-1 and E-2 at the full bound as its acceptance test.

Fix (2026-12-21, option (a), chosen by the owner): `flow_applies` in `engine.rs` (S-5.1) and the same filter in the reference model's `decide_views` (`resolve.rs`). In the minimal case, CRM and wiki-with-email is now `allow` by `f0`, and the CRM part with an email as well is `allow-with-transform` with redact on that part. Both are G-SEC gated files: the change adds review debt (REVIEW_STATUS.md). Tests: `fp_6_a_transform_flow_applies_only_where_it_holds_on_a_part`; `aq_02b_a_transform_with_no_part_to_apply_to_denies` asserted the old deny and is rewritten as `aq_02b_a_transform_flow_that_holds_on_no_part_does_not_apply`; the property of I-15 now asserts that no generated decision reaches `aegisq.transform-failed` without a failed transform. Acceptance test: E-1 and E-2 at the full bound (FORMAL_VERIFICATION_PLAN.md, section 3.1). Effect on policies: some requests that were denied with `aegisq.transform-failed` are now decided by the other flows, which may allow them. Whether every such decision matches a part-by-part reading of the policy is argued from the mechanism, not checked. That is a loosening of individual decisions, chosen by the owner, in an experimental engine that decides no real traffic.

**FP-7: the resolver's step limit did not count all of its work (found and fixed 2026-12-22; the owner approved the change).** `MAX_CHECK_STEPS` counted flow evaluations and covering steps, but not the candidate facts the check builds and then drops as already seen. Many flows with the same match made the same candidates again, so 1,000 identical deny flows (a 155 KB policy) took 27.8 s in a release build on a 4-core machine. A single flow that lists 49 categories, 255 sources and 9 detections (24 KB) had not finished after 55 s. The effect was on time only: the check still refused rather than answering from part of the search. But whoever can edit an org or project policy could make `aegisq policy resolve` slow, for example in CI.

Fix, in `resolve.rs`: one flow of each kind makes the candidates, where a kind is the same category, source and detection lists (and, for a transform, the same transformed categories), with permissive and restrictive flows kept apart. Every flow still takes part in every decision. Every candidate, witness set, cell and waiver comparison now counts, and a flow evaluation counts more when its lists are long. The limit goes from 50,000,000 to 100,000,000 steps, because a step is now a smaller amount of work: at the old number, a policy of 40 flows that used to resolve in 2 s was refused. A pair close to the old limit whose lists are long may still be refused where it resolved before.

Evidence (measured with a throwaway harness, not committed): 6,000 generated org and project pairs gave the same result before and after the change (the same effective policy digest, or the same refusal codes at the same places); one refusal names a different, equally valid example. The bounded check E-7 at the full bound also gives the same counts as before the change (40,372 projects resolved, none looser than its org, and 149,708 refused; FORMAL_VERIFICATION_PLAN section 3.2). The 1,000 identical flows now take 0.4 s. The slowest pair tried took 18 s and 1.6 GB of memory (three runs shared the machine) before it was refused. That is the slowest of the shapes tried, not a proven worst case. Tests: `flows_with_the_same_lists_add_work_in_proportion`, `candidates_and_listed_values_count_as_steps`, `each_part_of_the_check_counts_what_it_does`, `flows_repeated_under_other_ids_change_no_result`, `a_reroute_with_the_lists_of_an_allow_before_it_is_still_searched`, `transforms_of_different_categories_are_searched_apart`. Undoing the grouping, the counting, or the split between permissive and restrictive flows makes one of them fail; without that split, a loosening is resolved. `resolve.rs` is a G-SEC gated file: the change adds review debt (REVIEW_STATUS.md).

**FP-8 to FP-16: the review of 2026-12-23** (its ids are U10-F1 to U10-F16 and P0A-F43; all fixed 2026-12-24). The engine decides no real traffic. Each counterexample is a test of its own with a control that shows the loosening without the fix (`data_floor.rs`, `data_engine.rs`, `data_policy_errors.rs`, `data_resolve.rs`).

- **FP-8 (U10-F1): a reroute target was judged only at the class whose flow rerouted.** Data whose lower class the target denies was sent there. Now S-10.1.
- **FP-9 (U10-F2 to F8): a project could loosen its org in ways the resolver did not see.** A project deny marked `transformable`, or a class raise, made a deny of the org replaceable in `transform` mode (F2); a class raise or an added category brought data into the reach of an org waiver (F3); a raise of one part's class took the class that denied another part out of the range (F4); a hidden destination turned an enforced deny into an `Enforcing` built-in, which `observe` drops (F5); a raise narrowed a redaction or moved a reroute (F6) or took data out of a limit (F7); a new flow or raise removed one of two conflicting reroutes and with it the deny (F8). Patching each case in the search would have left the next one open, so the engine now decides by the org policy as well (S-11.6). S-6.4 was also tightened.
- **FP-10 (U10-F9): the step from single-part checks to multi-part requests was argued, and wrong.** The argument is withdrawn (S-11.5).
- **FP-11 (P0A-F43): `restricted` data could be declassified** by a transform the org lists. Now S-7.3.
- **FP-12 (U10-F16): a flow and a limit of one id were one rule to the coverage gate,** and destination waivers left no trace. Coverage is by kind and id; S-8.5.
- **FP-13 (U10-F10): the change gate called a change a tightening although a protection was lost,** when `would_be` rose at the same time. A tightening now needs that nothing got weaker: no category of the data is lost (U10B-4), and the new outcome is `deny`, or the data goes to no destination that the baseline does not name for it (U10B-1), every obligation is held, the mode is not lower and no waiver was added. A reroute to a new destination in place of `allow` is *changed*, which gates as a loosening. In `warn` and `observe` the dropped effects are compared.
- **FP-14 (U10-F11 to F15): errors repeated input that contains quotes, one long key took quadratic time, common credential forms passed the fixture check, glob work was not bounded, and an over-long waiver was refused by lint only.** Errors are now fixed texts by kind; the work is linear or bounded; the parser refuses more than 4,096 different patterns with a wildcard, an endpoint or host with a second spelling, and a waiver longer than `waivers.max_days`.
- **FP-15 (part of U10-F16): a session taint or an asserted label could loosen a decision** by raising the lowest class or by taking `uncategorised` away, and `effective_class` could be below the class of a part that no transform lowers. Now S-4.1, S-4.3 and S-7.4.
- **FP-16 (U10-F16): waivers of equal decisions were lost in the merge.** They are united; authorisation never depended on them.

What this costs: a reroute whose target denies any class of the request is a deny; an effective file written before 2026-12-24 has no `parent` and is refused (resolve again); an effective file is larger by its org file.

**FP-17 to FP-22: the review of 2026-12-24** (its ids are P0Ab-1, P0Ab-7, P0Ab-11 and U10b-1 to U10b-10; all fixed the same day; tests in `data_lowering.rs`, `data_replay.rs`, `data_policy_errors.rs` and `data_resolve.rs`).

- **FP-17 (P0Ab-1): a redaction lowered the class of data it did not touch.** Now S-7.3. This makes decisions stricter that existing policies rest on: a flow that redacts `pii` and says `declassifies_to = "internal"` now denies. Leave `declassifies_to` out to send the data redacted at its own class, use `drop-field`, or declare the category.
- **FP-18 (P0Ab-11): a label that no map names was ignored.** Now S-4.7.
- **FP-19 (U10b-1, U10b-6): the work and the report of `policy test` were not bounded.** 350 KB of policy and one request had given no decision after 100 s. The merge of obligations is now linear in the flows, and both have a limit (S-10.4).
- **FP-20 (U10b-2, U10b-3): the record of a decision could leave out a waiver it rests on, and call a deny a reroute.** Now S-8.7 and S-11.2.
- **FP-21 (U10b-8, U10b-9): the mode of a request.** Now S-10.4. A request without a project or environment got the default mode although a stricter scope might be its own.
- **FP-22 (U10b-5, U10b-7, U10b-10): what replay did not compare or say.** A lower request class is a loosening. A baseline without cases, or of another `schema_version`, is refused, as is one whose ids have the shape of a credential. The report says how many cases it compared, lists a flow that another rule overrides in every case, and has a note for a case in `observe` or `warn` that passes whatever the rules say, for a baseline made with other fixture files, and for a waiver file that is not read. An endpoint has one spelling: `host:443/` is refused beside `host:443`, as are IPv4 addresses written as IPv6.

**FP-14, corrected.** "Errors are now fixed texts by kind" was not true for a table header given twice, whose error still named a key of the input (U10b-4), nor of a control character, whose error was empty (U10b-10). Both are fixed. The patterns for credentials know more forms, and stay a heuristic.

**FP-3: modes are judged per class (observation; settled 2026-12-24, S-10.4: one request has one mode).** The text as it was: in S-11.1, a class-keyed mode scope applies only at that class. A request raised into a `fail-closed` class is enforced there, and the most restrictive decision stands, so this does not loosen. But the reported `mode` is that of the decision that stood, which may not be the strictest mode the request touched. Reported here so that readers of decisions do not read `mode` as "the strictest mode of the request".

## 16. Bounded checks to add, and their assumptions

The first bounded results (exhaustive checks E-1 to E-6 of a stated universe, with negative controls) and the current plan are in [FORMAL_VERIFICATION_PLAN.md](FORMAL_VERIFICATION_PLAN.md), which supersedes the list below as the plan of record; the list is kept as written.

Each check states its scope. A passing check says nothing outside it, and results will be kept apart from test results.

1. **Kani on `combine_transforms` and `merge_equal`:** for every pair of decisions of equal rank, the merged transforms contain both inputs' transforms, and two reroutes to different targets deny. Bounded: two decisions, both kinds, every outcome. Assumes the rest of the engine produced the inputs.
2. **Proptest of I-3 and I-4 with a generator aimed at reroute targets:** policies with class-keyed flows at the target, so the FP-1 shape is reached on purpose rather than by chance.
3. **Proptest of the reference model across classes (I-11):** detector raises included, so that `reference_decision_parts` and the engine are compared where S-11.1 matters.
4. **SMT encoding of S-5.4 and S-11.4** for one part: find facts where the merged rules alone are less restrictive than the org. This checks the resolver's search independently; since S-11.6 the engine's guarantee does not rest on it.
5. **TLA+**: not for the engine, which has no state. Planned for the kill-switch persistence and revocation state machines once they exist.

Assumptions shared by all of them: the facts are truthful (section 2), the parser's validation holds (no `allow-with-transform` grant, no project waiver, no deferred transform kind), and the policy is an org or effective policy with `default_class` set.
