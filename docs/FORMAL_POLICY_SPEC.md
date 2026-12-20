# Formal policy specification: the data-policy decision engine as built

Status: **proposed, unreviewed.** This is an agent-written description of the code. It is not a proof, and it is not an independent review. It describes `crates/aegisq-policy/src/data/{format,engine,resolve,replay}.rs` as of commit `3a58c9c`, plus the FP-1 fix committed with this document. Where it says "the code does X", that was read from the code and, where a test is named, checked by that test. Where the code and [design/data-policy.md](design/data-policy.md) (the design, pinned) differ, section 12 lists the difference; the design is not edited here.

The engine is behind the non-default `experimental-data-policy` feature. It is outside the stability contract and is a G-SEC gated path. Nothing here approves it for deciding real traffic, and nothing here claims that a policy which passes the engine makes a system secure: the engine decides on the facts it is given, and every fact comes from a gateway that does not exist yet (section 2).

Roadmap item: P3.1 of [AEGISQ_TRUST_MASTER_ROADMAP.md](AEGISQ_TRUST_MASTER_ROADMAP.md). It also pins the open question of AQ-02(b) (section 13), which is the owner's to decide before any code.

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
13. AQ-02(b): what a transform obligation is (owner decision)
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

S-3.6 **Reserved names.** `uncategorised` is a built-in category; `(unbound)` (`UNBOUND_SOURCE`) is a built-in source that no flow can name, since it is not a valid id. Rule ids under `aegisq.` are reserved: `default-deny`, `credential-egress`, `kill-switch`, `unknown-destination`, `tee-unavailable`, `destination-drift`, `reroute-failed`, `transform-failed`.

## 4. Classification (`classify`)

For each data part (a request with no parts is treated as one empty part):

S-4.1 **Provenance class** = the maximum of the classes of every matching source binding and of the label map entry for the part's label. When neither applies, it is `default_class` (`restricted` if the policy sets none; `policy test` refuses such a policy).

S-4.2 An `asserted_label` counts only when the request's principal is listed in `label_asserters`, and only when it raises the class.

S-4.3 **Categories** come from the matching bindings; a part that gets none carries `uncategorised`. The session taint's categories are added to every part.

S-4.4 **Sources** are the ids of the matching bindings, or `(unbound)` when none matches.

S-4.5 **Detections.** Each detection with `count > 0` names its detector. A credential detector adds the category `credentials`. A configured detector raises the part's class to at least its `raises_to` and adds its `adds`. A detection never removes a category, so it never takes `uncategorised` away.

S-4.6 **Request.** The request class is the maximum over its parts and the session taint's class. The *provenance class* is the same maximum without detector raises. Categories, sources and detections are unions over the parts.

## 5. Flow matching and coverage

S-5.1 **Matching** (`flow_matches`): every key given must hold. `class` contains the request class; `destination` contains the destination id, or `*external` and the destination's kind is not `internal-model`; `operation` contains the operation; `categories`, `source` and `detected` are any-of against the request's unions. A key left out matches anything.

S-5.2 **A flow's outcome at a request.** A matching flow's outcome is its own `outcome` when its `require` and the class's own `require` are met by the destination on the declaration date, and `deny` otherwise. A declaration is read as lapsed (retention and training use `unknown`) strictly after `review_by`, unless an org destination waiver keeps it in force (S-8.5).

S-5.3 **Covering one category** (`flow_covers`): a flow covers category `c` when its `match.categories` names `c`, or leaves categories out and `c` is not `uncategorised` (W1-19c: only a flow that names `uncategorised` covers it). For `allow-with-transform`, `transform.categories` must also name `c` or be absent. Sources and detections are covered when the flow names them or leaves that list out.

S-5.4 **Views** (`parts_covered`). Each part has a provenance view (its provenance categories with the taint's, its sources) and one detection view per detection (the provenance view's sets, plus the categories that detection adds, plus the detector's name). A view is covered when one of the eligible flows (matching flows of a non-deny outcome whose match also holds on the view's own sets) is a reroute, or when every category, source and detection of the view is covered (S-5.3) by some eligible flow. A request is covered when every view of every part is.

So coverage is all-of per view while matching is any-of per request. Adding a value to a set can therefore turn a match into a non-covered request: matching is not monotone in the sets, and the resolver's search is built around that (S-11.5).

## 6. The policy stage (`Ctx::stage`)

The stage decides one destination before reroute targets, failures, built-ins and modes.

S-6.1 **Most restrictive wins.** Among matching flows (with outcomes per S-5.2), the most restrictive outcome stands. File order never decides the outcome. It does decide two things: which flow's id is reported first, and, when the winning outcome is `reroute`, the target. The first matching reroute flow in file order gives `reroute_to`, so two matching reroutes to different targets are settled by file order (FP-4). File order also picks the reroute alternative of S-6.4.

S-6.2 **Default deny.** No matching flow: `deny` with `aegisq.default-deny`. A winning non-deny outcome whose flows do not cover the request (S-5.4): `deny` with `aegisq.default-deny` first. A default deny from S-5.4 is not replaceable.

S-6.3 **Final and replaceable denies.** A winning deny is *replaceable* in `transform` mode when no matched flow is a *final deny*. A flow is a final deny when its outcome at the request is `deny`, it is not `transformable`, and the deny came from its own `outcome = "deny"` or from its own `require`. A deny that comes only from the class's own `require` (a class above the destination's ceiling) is not final.

S-6.4 **The alternative** for a replaceable deny. Candidates are matching flows whose own `require` holds. The first reroute in file order stands in when the candidates cover the request; otherwise every `allow-with-transform` candidate together, when they cover it. When the deny came from the class `require`, a transform candidate qualifies only if its honoured `declassifies_to` brings the class to one whose `require` the destination meets.

S-6.5 **Order inside the stage:** flows, then flow waivers (S-8.2), then velocity limits (S-9). A limit applies after a waiver, so a waiver never removes a limit's effect; only a limit waiver does (S-9.3).

## 7. Transforms and declassification

S-7.1 **Combination** (`combine_transforms`). When the stage outcome is `allow-with-transform`, the kinds of every matching `allow-with-transform` flow are applied, each kind once, in application order (`drop-field+redact`). The two kinds always combine; a kind that could not would have to deny, and the exhaustive match in `application_rank` makes adding a kind without an order a compile error.

S-7.2 **What a decision records.** `Decision.transforms` is a list of kinds only. A flow's `transform.categories` affects coverage (S-5.3) but is not carried in the decision, and neither is the flow it came from. This is the gap AQ-02(b) names (section 13).

S-7.3 **Declassification.** A flow declassifies only when it sets `declassifies_to` below the request class and that class's `declassifiable_by` lists the flow's transform kind. The combined class of several flows is the highest class any of them leaves, where a flow that does not declassify leaves the request class. So a request is declassified only when every applied flow declassifies it.

S-7.4 `effective_class` is the declassified class only when the enforced outcome is `allow-with-transform` or `reroute`; otherwise it is the request class. Session taint is not computed by the engine; the design requires it to record the pre-transform class (design 5.3), which the engine's `class` field reports.

## 8. Waivers

S-8.1 **Where they apply** (`waiver_applies`): scope (project and env, each when given) matches, and `granted_on <= as_of <= until`. Waivers in project files never reach the engine (the parser refuses them).

S-8.2 **Flow waivers.** If the request class is waivable (`waivable` is not `false`), the least restrictive grant whose outcome is below the stage outcome and that applies and matches wins. It sets that outcome and clears transforms, declassification, reroute and alternative. A grant of `allow-with-transform` is refused by validation and skipped by the engine (AQ-01).

S-8.3 **Grant match** (`grant_matches`): class contains, destination (with `*external`) contains, operation contains, and `covered_by(categories)`: when listed, every category of the request is in the list; when left out, the request carries no `uncategorised` (W1-19d). An empty category set never matches. A grant has no `source` or `detected` key, so a waiver can loosen a request whose sources or detections no flow covers (section 12, D-6).

S-8.4 **Mode waivers** lower the mode in force to the least strict granted mode below it, for a waivable class.

S-8.5 **Destination waivers** read a lapsed declaration as of `review_by`, for a waivable class and a request the grant matches, when the grant lists the destination.

S-8.6 **Limit waivers** skip the limit whose id the grant names (S-9.3).

## 9. Velocity limits and counters

S-9.1 A limit matches on class, destination, operation and any-of categories.

S-9.2 **A missing counter counts as exceeded** (AQ-03). A limit is exceeded when any counter it caps is missing from the facts or above its maximum.

S-9.3 A matching, exceeded limit is skipped when a limit waiver for its id applies and the class is waivable. Otherwise `on_exceed` maps `deny` and `kill` to `deny`, `warn` to `warn` and `reroute` to `reroute` (to the limit's `reroute_to`). The engine does not set a kill switch; `kill` is a deny here.

S-9.4 A firing `deny`, `kill` or `reroute` limit removes replaceability and the alternative, even when it does not change the outcome (PR-policy-engine-3). A limit more restrictive than the current outcome clears every effect and decides, with its id first.

## 10. Reroutes, built-ins and modes

S-10.1 **One hop** (`settle`). A reroute takes the target's stage for the same facts. It fails, as a deny with `aegisq.reroute-failed`, when the target is undeclared, killed, unreachable or TEE-required, or when the target's stage is itself a deny or a reroute.

S-10.2 **Full target decision.** A successful reroute carries the target's transforms, declassification, rules and waivers (PR-policy-design-3). A reroute that carries transforms, or an `allow-with-transform`, with `transform_fails` set is a deny with `aegisq.transform-failed`.

S-10.3 **Built-ins** apply after the stage and settle, and clear every effect, replaceability included:

| Built-in | Fires when | Level |
|---|---|---|
| `aegisq.unknown-destination` | The destination is not declared | Enforcing |
| `aegisq.tee-unavailable` | The destination requires a TEE (unreachable until attestation is designed) | Enforcing |
| `aegisq.destination-drift` | Any drift fact | Enforcing |
| `aegisq.kill-switch` | The destination is killed; a non-deny outcome with a fallback destination takes that destination's full decision instead (S-10.2), else deny | Always |
| `aegisq.credential-egress` | The request carries `credentials` | Always |

S-10.4 **Modes** (`mode_in_force`). The mode is the strictest of the default (`observe` when none) and every matching scope (project, env, class, destination), then possibly lowered by a mode waiver (S-8.4). Then:

| Mode | What is enforced |
|---|---|
| `fail-closed` | The decision as it stands |
| `transform` | The decision, except that a replaceable deny with an alternative becomes the settled alternative (S-6.4, S-10.1) |
| `warn` | With an Enforcing or Always built-in: the decision. Otherwise any non-allow outcome becomes `warn`, and transforms, reroute and declassification are dropped |
| `observe` | With an Always built-in: the decision. Otherwise `allow`, effects dropped |

`would_be` is always the outcome before the mode was applied.

## 11. Deciding across classes; inheritance

S-11.1 **Every class from provenance up** (`evaluate`). The request is decided at each class from its provenance class to its class, each time with the mode, waivers, limits and flows judged at that class. The most restrictive outcome stands.

S-11.2 **Equal outcomes** (`merge_equal`). The decision at the higher class stands, with the rules of both. For `allow-with-transform`, and for two reroutes to the same target, the transforms of both are combined (S-7.1) and the effective class is the higher of the two. Two reroutes to different targets deny with `aegisq.reroute-failed`. The reroute case is new with FP-1 (section 15): before it, the higher class's reroute kept only its own transforms.

S-11.3 `would_be` is the most restrictive over the classes, and `class` is the request class.

S-11.4 **Inheritance** (`resolve`). A project may only use the closed list of design 6.2, in the stated direction, and the result is also checked by outcome. For every set of facts the effective decision must be at least as restrictive as the org's, and between two `allow-with-transform` decisions the effective one must apply every kind the org's did. Classification changes must only raise, and must not move data out of a class-keyed mode scope or limit, or into a waiver's reach (the resolver's module comment lists the refusal codes).

S-11.5 The resolver's outcome check is an exhaustive search over certificates of the facts the flows can tell apart, for one view of one part. Multi-part requests are not searched: for flows, a loosening of a multi-part request is argued to be a loosening of one of its views, and for classification changes this is an argued step, an open question for the reviewers. A pair too large to check is refused.

## 12. Where the code and the design differ

| Id | Design | Code | Direction |
|---|---|---|---|
| D-1 | 4.4: credential egress is enforced "in every mode above observe"; observe is owner decision 15.3 | `Always`: also enforced in `observe` (the recommended answer to 15.3, tested by `credentials_are_denied_in_every_mode_and_cannot_be_waived`) | Stricter; the design text should record the answer once the owner confirms 15.3 |
| D-2 | 7.1: observe enforces "authentication, kill switch and unparseable requests" | The engine has no authentication or parse facts; those belong to the gateway. Observe enforces the kill switch and credential egress | Partly not applicable to an offline engine |
| D-3 | 9.1: `kill` sets the kill switch for that principal and destination (owner decision 15.10) | `kill` is a deny; nothing is set | Gateway work; not a loosening of the decision |
| D-4 | 8.1: agent principals without a gateway-minted session are denied; the taint floor applies | No session or principal-kind facts; taint is a fact | Gateway work |
| D-5 | 3 and 5.3: `transform` names every transform "with their parameters" | Kinds only (S-7.2) | The AQ-02(b) gap, section 13 |
| D-6 | 6.3: a grant must cover every category of the request | Categories are all-of; a grant has no source or detection keys, so a waiver can loosen a request with uncovered sources or detections | Not addressed in the design; an owner question |
| D-7 | 5.3 step 5 (W1-19e): among equal decisions "the one at the higher class, with the transforms every equal decision requires" | Before FP-1, reroutes to the same target kept the higher class's transforms only | Fixed with this document (FP-1) |
| D-8 | 5.3 example and 6.2: `pseudonymize`, `tokenize`, `rehydrate_to` | Refused by the parser until G-CRYPTO | Stricter, as documented in the design |
| D-9 | 5.3 step 3: "Rule order does not matter" | Two matching reroute flows to different targets at one class: the first in file order gives the target (FP-4) | Order-dependent; across classes the same conflict denies (S-11.2) |

## 13. AQ-02(b): what a transform obligation is (owner decision)

**The gap.** A decision says `drop-field+redact`, but not which categories each kind applies to, nor which flow required it. A gateway reading the decision cannot tell "redact the PII" from "redact everything". Replay compares only the label, so a policy change that narrows `transform.categories` from `[pii, pci]` to `[pii]` passes `--fail-on-change loosening` unseen, as long as coverage still holds through another flow.

**What is already settled by the code** (S-5.3, S-7.1): a transform flow covers category `c` only when its `transform.categories` names `c` or is absent, and the kinds of every matching transform flow apply. So "which categories must a transform cover" is answered for coverage. What is open is what the decision carries and what a gateway must do with it.

**Proposed semantics (for the owner to accept, change or reject; no code before the decision):**

An *obligation* is a triple `(kind, scope, flows)`. `scope` is a set of categories, or `all` when the flow's `transform.categories` is absent. `flows` is the set of flow ids that require it.

1. **Origin.** Each matching `allow-with-transform` flow contributes `(kind, scope, {id})`, at the stage, the alternative, the reroute target, and every class of S-11.1.
2. **Combination.** Obligations of the same kind merge: scopes unite (`all` absorbs) and flow sets unite. Kinds apply in application order. An obligation is never dropped by merging decisions (S-11.2), reroutes (S-10.2) or the alternative (S-6.4).
3. **Meaning for a gateway.** Each obligation applies its kind to every part content the classifier attributed to a category in its scope, and with `all` to every part. This is a contract for the gateway, not something the engine can check.
4. **Conflict.** A pair of obligations that cannot both be met denies (`aegisq.transform-failed`). None can conflict with the two kinds of this version. The rule exists so that a third kind cannot be added without deciding it.
5. **Replay.** `policy test` compares the obligation set. A narrower scope, a missing kind or a missing flow counts as a loosening; a wider scope or a new kind counts as a tightening.

**Options:**

| Option | Decision carries | For | Against |
|---|---|---|---|
| A (recommended) | Obligation set as above, per request | Small change: the engine already has every input. Replay can rank scope changes | A gateway applies each obligation to every part with those categories, which may transform more than one flow intended |
| B | Obligations per part `(part index, kind, scope, flows)` | Exact: no part is transformed for another part's sake | Larger change. Decisions grow with parts, and the resolver's single-part search would need a per-part argument |
| C | Kinds only, with "apply to all content" as the contract | No engine change | Wrong for `drop-field`, which would drop everything; it hides the narrowing that replay should catch |

Questions for the owner: (1) A, B or C; (2) whether an obligation with scope `all` should also need `uncategorised` named, to match W1-19c; (3) whether replay should treat a change of the `flows` set with the same scope as a change that gates (it does for rules today).

## 14. Invariants and their evidence

"Tested" names example or property tests; none of this is a proof. "Argued" means the reasoning is in this document or the resolver's comment and nothing checks it.

| Id | Invariant | Evidence |
|---|---|---|
| I-1 | No matching flow, or an uncovered permissive or reroute outcome: deny, and that deny is never replaced | Tested: `pr_policy_design_1_*`, `w1_19a_*`, `w1_19c_*`, `a_reroute_needs_coverage_too` |
| I-2 | Coverage per part: a flow covers a part's provenance only through a match on that view | Tested: `coverage_is_decided_for_each_part_not_for_the_union`, `a_flow_keyed_by_a_detection_covers_only_what_the_detection_adds` |
| I-3 | Adding a detection to any part never makes the outcome or `would_be` less restrictive | Tested: property `property_adding_a_detection_to_any_part_never_turns_a_deny_into_an_allow` (400 generated policies; the test asserts at least 40,000 compared pairs) |
| I-4 | Adding a detection never drops a transform at an equal `allow-with-transform` or at an equal reroute to the same target | Tested: `aq_02_a_detection_keeps_the_lower_class_transform`, `fp_1_*`, and the property above (which reaches the reroute branch at least 20 times but did not reach the FP-1 counterexample before the fix; see FP-1) |
| I-5 | Credential egress and an active kill switch hold in every mode and cannot be waived | Tested: `credentials_are_denied_in_every_mode_and_cannot_be_waived`, `the_kill_switch_uses_its_fallback_and_holds_in_every_mode` |
| I-6 | A failed transform or reroute denies in `transform` and `fail-closed` | Tested: `a_failed_transform_denies_in_every_enforcing_mode`, `a_reroute_is_checked_at_its_target_one_hop_only` |
| I-7 | An explicit flow deny is final in `transform` mode unless `transformable` | Tested: `an_explicit_flow_deny_is_final_in_transform_mode` and the W1-06b tests |
| I-8 | A firing deny, kill or reroute limit is never replaced; a missing counter is exceeded | Tested: `pr_policy_engine_3_*`, `aq_03_a_missing_counter_does_not_pass_a_limit` |
| I-9 | A reroute and a kill-switch fallback carry the target's full decision | Tested: `pr_policy_design_3_a_reroute_takes_the_targets_full_decision` |
| I-10 | The effective policy decides at least as restrictively as its org (A_project ⊆ A_org) for single-part facts | Tested: `differential_*` and the resolver's tests, with a merge without checks as a negative control. For multi-part requests: argued (S-11.5) |
| I-11 | The resolver's reference model and the engine decide the same | Tested on generated facts: `the_resolvers_reference_model_*`. Not tested on multi-class requests where a detector raises the class |
| I-12 | Every mandatory obligation is kept and incompatible obligations deny | Partly: kinds are kept (I-4, S-7.1); categories per kind are not carried (section 13). No incompatible pair exists today |
| I-13 | Uncertainty fails closed: a lapsed declaration reads `unknown`, an undeclared destination denies, a missing counter is exceeded, no flow is a deny | Tested for each case named; "uncertainty" in general is not a checkable property |
| I-14 | The engine is deterministic: equal inputs give equal decisions | Argued: no clock, randomness, I/O or hash iteration order (only `BTreeSet`, `BTreeMap` and `Vec`) |

## 15. Findings

**FP-1: an equal reroute dropped the lower class's target transforms (fixed with this document).** Writing S-11.2 from the code showed that `merge_equal` combined transforms only for `allow-with-transform`. A request whose detector raised it from `internal` to `confidential`, under flows that reroute both classes to `internal-llm`, where the target redacts `internal` data and allows `confidential` data, was rerouted with transform `none`. Without the detection it was rerouted with `redact`. So a detection removed a redaction, against design 5.3 step 5 and the W1-19e property. The fix is the AQ-02(a) rule applied to reroutes with the same target; it only adds transforms. The regression test `fp_1_a_detection_keeps_the_lower_class_transform_of_an_equal_reroute` fails without the fix and passes with it. The property test gained the same check, but its generator did not produce the counterexample on the old code, so the targeted test is the evidence. Severity: a loosening in an experimental engine that decides no real traffic.

**FP-2: waivers do not see sources or detections (open; D-6).** A flow waiver can turn the default deny for an uncovered source or detection into `allow`. Whether that is intended (a waiver is the named, dated, human-approved way to loosen) or a gap (a grant written for one source reaches every source) is an owner question. No code change is proposed before the answer.

**FP-4: two reroutes at one class are settled by file order (open; D-9).** When two matching flows reroute to different targets at the same class and nothing more restrictive matches, the target is the first flow's in file order. Swapping the two flows in the file swaps the target; this was checked with a throwaway test and is not committed. Across classes the same conflict denies with `aegisq.reroute-failed` (S-11.2), so the engine is not consistent with itself. `policy lint` does not report it. The resolver appends a project's flows after the org's, so where an org reroute flow matches, the org's target stands in the effective policy. Whether the resolver's outcome check would see a project change that moves a request to a different reroute target of equal rank was not checked here. Proposed fix, for the owner: a conflict of reroute targets at one class denies with `aegisq.reroute-failed`, as across classes, and lint warns about pairs of reroute flows whose matches can overlap. The same rule would apply to the reroute alternative of S-6.4. The change would make some decisions of existing policies more restrictive, and the resolver's reference model would change with it, so it waits for the owner's answer.

**FP-3: modes are judged per class (observation).** In S-11.1, a class-keyed mode scope applies only at that class. A request raised into a `fail-closed` class is enforced there, and the most restrictive decision stands, so this does not loosen. But the reported `mode` is that of the decision that stood, which may not be the strictest mode the request touched. Reported here so that readers of decisions do not read `mode` as "the strictest mode of the request".

## 16. Bounded checks to add, and their assumptions

Each check states its scope. A passing check says nothing outside it, and results will be kept apart from test results.

1. **Kani on `combine_transforms` and `merge_equal`:** for every pair of decisions of equal rank, the merged transforms contain both inputs' transforms, and two reroutes to different targets deny. Bounded: two decisions, both kinds, every outcome. Assumes the rest of the engine produced the inputs.
2. **Proptest of I-3 and I-4 with a generator aimed at reroute targets:** policies with class-keyed flows at the target, so the FP-1 shape is reached on purpose rather than by chance.
3. **Proptest of the reference model across classes (I-11):** detector raises included, so that `reference_decision_parts` and the engine are compared where S-11.1 matters.
4. **SMT encoding of S-5.4 and S-11.4** for one part: find facts where the effective policy is less restrictive than the org. This checks the same property as the resolver's search, independently.
5. **TLA+**: not for the engine, which has no state. Planned for the kill-switch persistence and revocation state machines once they exist.

Assumptions shared by all of them: the facts are truthful (section 2), the parser's validation holds (no `allow-with-transform` grant, no project waiver, no deferred transform kind), and the policy is an org or effective policy with `default_class` set.
