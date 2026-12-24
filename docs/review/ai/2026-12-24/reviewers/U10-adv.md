# U10 experimental-data-policy: adversary report (U10-adv)

Pin 4cfb9218338a. Role: attack only, blind (no old findings, reports, review directory, or commit messages opened).
Reviewer and author are both AI models, possibly of the same family; this is not a human review.

## 1. What was read

Under `crates/aegisq-policy/src/data/`:

| File | Read | SHA-256 |
|---|---|---|
| engine.rs | in full | 4211e8a5e3c574f0aebf7919f8d3c2dcd5b40b7d65da6fe58512c84a196a5b7f |
| resolve.rs | in full | c11b7664ae7d931b71525c7320ec55f73df45f57c02835c9f20cf7bf2354bfc0 |
| format.rs | all but part of its unit tests | 147358845d7837aca6578e9c930338d6891969f8c22db2895b98bb9f4a8502cb |
| fixture.rs | in full | c5e8d7f9e039e2a53a91b167946cda4c455686461731781586dbfaba3b5dcec6 |
| replay.rs | in full | 06427091809ffdfdccf1ad71958c1146bfbb9aacb3fd929b7bc7868b57e3630f |

In part: `aegisq-cli/src/cmd/policy_test.rs` (lines 1-420), `tests/data_bounded.rs`, FORMAL_POLICY_SPEC, THREAT_MODEL T40/T42, design/data-policy.md sections 7 and 11.
Scripts and generator: `work/U10-adv/` (gen.py, run.py, perf.py, hand.py, hand2.py, mode.py, sec.py, echo2.py, many.py, adv_u10.rs). Run them there with the binary path as argument.

## 2. Verdicts

| Path | Verdict | Because of |
|---|---|---|
| engine.rs | changes requested | U10-adv-1 |
| replay.rs | changes requested | U10-adv-2, U10-adv-3 |
| format.rs | changes requested | U10-adv-4 (low, but the rule stated in the code is false) |
| fixture.rs | approved, low finding open | U10-adv-7 |
| resolve.rs | approved, no loosening found | only the attacks in section 4 |

No high finding. Nothing found lets a project file loosen the org's outcome, obligations or reroute target.

## 3. Findings

### U10-adv-1, medium, engine.rs:370-393 (`merge_obligations`): `policy test` runs for minutes per case
Every merge rebuilds a set of all flow ids so far, for each part, so the work is quadratic in the matching transform flows, times the parts. The engine has no step limit (the resolver has one).
- Input (gen.py): m2.org.toml, 352 KB, 4096 flows `match={}` with `allow-with-transform`; m2.fx.toml, 874 bytes, one case of 256 parts. All within the caps.
- Command: `python3 run2.py aegisq-pin policy test --policy m2.org.toml m2.fx.toml`
- Observed: exit 0 after 100.4 s. Smaller: 2048 flows x 64 parts 3.5 s; 4096 x 32 6.6 s. The machine was shared, so times are approximate.
- A 1 MiB fixture file holds over 1000 such cases; by extrapolation (not run) that is more than a day.
- Not refuted: the caps on flows, parts and file size all hold and do not bound the product.
- Fix: collect the ids and sort once at the end (the final pass already does), and add a step limit per run that refuses with exit 2.

### U10-adv-2, medium, replay.rs (report built in memory): gigabytes from two small files
Each case keeps its own copies of the rule ids and exercised rules, so memory is flows x cases.
- Input (gen.py): m1.org.toml 405 KB (4096 flows `match={}`, `outcome="warn"`), m1.fx.toml 335 KB (4096 cases).
- Observed: text output, exit 0, peak 4020 MB. With `-f json` under a 6 GB address-space limit: abort, signal 6, "memory allocation of 2147483648 bytes failed". 200 cases already give 61 MB of JSON.
- Not refuted: it fails closed (no exit 0 on abort), so it is not a gate bypass; it can exhaust a CI runner. `MAX_RUN_CASES` (65,536) allows 16 times as many cases.
- Fix: share the ids (`Arc<str>` or indexes), stream the JSON, and cap the total of recorded ids.

### U10-adv-3, medium, replay.rs:152-176, 368-388 (`Compared`): a lowered data class passes `--fail-on-change any`
`Compared` holds `effective_class` but not `class`. When a transform declassifies, a lowered source binding is invisible.
- Input (hand.py, "2 base" and "2 after"): source crm goes from `confidential` to `internal`; a redact flow with `declassifies_to="public"` decides both.
- Command: `policy test --policy new --baseline base.json --fail-on-change any`
- Observed: exit 0, `changes: []`, while the report's own `class` changed from confidential to internal. Expected: a change, gating as a loosening.
- Why it matters: design 5.3 (normative) makes session taint record this pre-transform class, so later requests of the session are judged at a lower class. The baseline JSON already contains the value.
- Limit: the outcome of the compared case itself is the same, and the gateway that keeps the session taint is not built yet. Without declassification `effective_class` changes too, and the comparison covers that.
- Fix: add an optional `class` to `Compared`; lower is weaker.

### U10-adv-4, low, format.rs:1582-1610 (`scrub`): a parse error repeats a key of the input
The section is headed "Errors that never repeat the input" and says duplicate keys give "the kind alone". For a table header, `toml`'s message starts with "invalid table header duplicate key", so the branch for `invalid ...` keeps it whole.
- Input (echo2.py): `["dbPassword=Tr0ub4dor-canary"]` given twice, in a fixture or a policy.
- Observed: `invalid table header duplicate key `"dbPassword=Tr0ub4dor-canary"` in document root (line 3)`. The previous candidate printed `(value)` there, so this is a regression.
- Limit: a key with a known credential shape is refused before parsing and is not printed. Control characters are escaped.
- Fix: reduce any message containing "duplicate key" to the kind, and drop `invalid ...` messages that contain a quote character.

### U10-adv-5, low, engine.rs (`evaluate`): a request recorded as `fail-closed` with `would_be = deny` is forwarded
- Input (hand.py, "1"): scope `confidential` is fail-closed, default mode observe; one confidential part (allowed) and one uncovered part of class internal (a flow denies internal).
- Observed: `outcome: allow, would_be: deny, mode: fail-closed, class: confidential`. The generator finds it with org policies alone too.
- Against the text: design 7.1 ("the mode in force is the strictest of the modes of the scopes the request falls in"; fail-closed denies) and spec S-10.4 ("the decision as it stands"). Spec S-11.1 does say that each class is judged with its own mode, and FP-3 records that `mode` may mislead, but only for the opposite case. Hence low: the behaviour is specified in one place and contradicted in others.
- Fix: decide by the strictest mode of the request, or correct both texts and record the mode per class.

### U10-adv-6, low, engine.rs (merge of equal outcomes): the recorded mode under a project can be below the org's
- Input (mode.py): the org denies by `no-pii` in fail-closed; a project that only sets `hide_destinations=["ext"]` is accepted.
- Observed: org `deny, mode fail-closed`; project `deny, mode warn`. Spec S-10.4 says the mode is never below the org's. The outcome is the same; only the record is wrong.
- Fix: on equal outcomes record the stricter mode.

### U10-adv-7, low, fixture.rs:100-133 (`CREDENTIAL_SHAPES`): common credential forms are accepted
sec.py puts synthetic values in `source.path`, `label` and `description`. Accepted (not refused with exit 2):
- assignments: `aws_session_token = ...` in lower case, `refresh_token=`, `dbPassword=`
- prefixes: `xoxe-1-`, `whsec_`, `shpat_`, `dckr_pat_`, `glrt-`, `gldt-`, `dapi`, `SK` + 32 hex, `ATATT3x`, a Telegram bot token
- others: an Azure SAS `sig=`, a JWE, the SSH2 "ENCRYPTED PRIVATE KEY" header, and base64 bodies of OpenSSH and PKCS#8 keys without a header
- a `ghp_` token split by U+034F or U+FE00 (U+200B is caught), or with a full-width first letter
The code says secrets without a known form are missed, but these have one.

### U10-adv-8, info
- Baselines match by case id only. hand2.py: a loosening for source crm passes `--fail-on-change any` (exit 0, "no decision changed") when the same id now describes source hr. The design already requires CI to take fixtures from the protected base. The baseline records the fixture SHA-256, so a note on a difference would be cheap.
- An empty baseline (`"cases":[]`) passes `--fail-on-change any` with exit 0.
- A policy that pins a separate waiver file is tested without it; only stderr says so, not the JSON `notes`.
- Merged policies over 4096 flows end in "internal error: the effective policy does not load" (exit 2, nothing written).
- An unused project-scoped waiver can appear in `waivers` of an equal decision.

## 4. What held, and what was not checked

- **A, floor.** Generator over class raises, bindings, categories, hidden destinations, reroutes, transforms, limits, waivers, multi-part requests, taint, asserted labels and scopes. 2830 project files the resolver accepted, 169,800 requests; and 1,621,680 requests against effective policies whose merged rules were replaced by unrelated ones. No looser outcome, would-be outcome, obligation or reroute target, also by the author's own relation (`floor_relation`, second runs only). Only `mode` and `waivers` in the record differed (findings 6 and 8).
- Weak spot: accepted project files produced no reroute the org did not make in the second run; the replaced policies produced 83.
- **B, invariants.** In the same runs: no credential, killed destination, bad or refusing reroute target, or failed transform was forwarded; unknown destinations and drift were denied in every mode above observe.
- **C.** No cases, or `--fail-on-change` without a baseline: exit 2. Coverage reported unexercised flows and built-ins.
- **E.** Refused: duplicate keys (also escaped), repeated tables, dotted key plus table, duplicate, upper-case and Cyrillic ids, upper-case, full-width and trailing-dot hosts, ports 0443 and 65979, dates with time or offset, integers too large or negative, huge windows.
- **F.** Dotted keys, headers and arrays nested 100 to 200,000 deep: refused by the recursion limit. Long strings of near-credentials: under 0.2 s.
- Not checked: resolver time close to its step limit, SARIF and markdown output, `policy lint` beyond nesting, the baseline parser with hostile JSON, Windows.
