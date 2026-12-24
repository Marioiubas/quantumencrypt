# U10-adv: adversary (G-SEC), experimental data policy

## Read

| File | SHA-256 | Lines read |
|---|---|---|
| crates/aegisq-policy/src/data/engine.rs | 41abc181770aab6404deb9a4a9b17b9807d9ca90791d3cf982371f125a363ca3 | all 1576 |
| crates/aegisq-policy/src/data/fixture.rs | 2a7ab7c83d7fbfd6b5721f2106d28f72267e6e892ce0aabb3c9ada7e73433bb9 | all 744 |
| crates/aegisq-policy/src/data/format.rs | e7b17d11269aa1c1c7c1165fea86177627bd323ae6295a6e20b5231b15b9d5bb | all 2482 |
| crates/aegisq-policy/src/data/replay.rs | 49de76ba09992148688e1d65b4b2d1eed9bf6596bb421c0432a40cfa0f5048bc | all 642 |
| crates/aegisq-policy/src/data/resolve.rs | 4b34a02baa2947f4d3247e0d49c21db8415bcb31aea80eaa89d176fc0e7a3b92 | 1-2127 (test module only in part) |

Context, read in part only: data/mod.rs, data/lint.rs, crates/aegisq-cli/src/cmd/policy_test.rs, docs/design/data-policy.md, docs/FORMAL_POLICY_SPEC.md.

## Verdicts

| Path | Verdict | Reason |
|---|---|---|
| data/resolve.rs | CHANGES REQUESTED | S-11.4 is false: U10-adv-1 to -5 |
| data/replay.rs | CHANGES REQUESTED | U10-adv-6 |
| data/format.rs | CHANGES REQUESTED | U10-adv-7, -8 |
| data/fixture.rs | CHANGES REQUESTED | U10-adv-9 |
| data/engine.rs | APPROVE | No outcome below what the documents require was found, except the low U10-adv-10; U10-adv-11 (low) also applies. Limited to the attacks listed here |

## Findings

All CLI results are from the prebuilt `aegisq-all`. "Accepted" means `policy resolve` exits 0. In each of 1 to 5, `policy lint --parent` also exits 0. Unless stated otherwise the org has categories `a` and `b`, one current `llm` destination `ext`, and mode `fail-closed`; `ta` and `tb` are tools bound by sources `sa` and `sb`; the request is `llm.chat` to `ext`.

### U10-adv-1 (high): in `transform` mode a project turns an org deny into a transform
- **Where:** resolve.rs:1111 (`looser` compares flow-level rank, so deny equals deny) and closed_list (resolve.rs:323), which does not look at `transformable`. Replaceability is decided in engine.rs:890-892.
- **Input A:** org mode `transform`, `sb` = confidential/[b], and no flow for `b`. Project:
  ```toml
  [[flow]]
  id="p-deny"
  match={class=["confidential"],categories=["b"]}
  outcome="deny"
  transformable=true
  [[flow]]
  id="p-awt"
  match={class=["confidential"],categories=["b"]}
  outcome="allow-with-transform"
  transform={kind="redact"}
  ```
- **Input B:** the org has a `transformable` deny on `b` and no alternative; the project adds only `p-awt`.
- **Input C:** `sa` is internal/[a] with no flow (default deny). At confidential the org has a class `require` that is not met and a redact flow with `declassifies_to="public"`. The project only raises `sa` to confidential.
- **Observed:** all three accepted. Org alone: `deny`. Effective: `allow-with-transform` (redact), `would_be` deny.
- **Expected:** refusal. Design 6.2 forbids adding `allow-with-transform` "for a cell the parent does not allow"; S-11.4 requires the effective decision to be at least as restrictive for every set of facts.
- **Verified:** CLI, and found independently by the random harness (mode `transform`: 5 loosening pairs in 1,000 accepted).
- **Fix:** compare also the decision after `transform` mode (final deny, replaceable deny with its alternative, replaceable deny without one), whenever a scope, default or mode waiver can give that mode.

### U10-adv-2 (high): raising a class brings a default deny into a flow waiver's reach
- **Where:** resolve.rs:1904-1906 (`class_keys` compares only the waiver's class list and `waivable`). FP-2's addressing rule is applied to project flows (`flows_enter_waivers`) but not to classification changes.
- **Input:** org: `sa` = confidential/[a]; one flow `d` {class restricted} deny; one waiver `loosens="flow"`, `grant={outcome="allow"}`. Project: the same `sa` with `class="restricted"`.
- **Observed:** accepted. Org: `deny` (default deny, which no flow addresses, so it is not waivable). Effective: `allow`, waiver applied. Mode is fail-closed and the request has one part.
- **Expected:** `classification-enters-waiver`.
- **Verified:** found by the harness (seed 3, pair 62), minimised by hand, rerun with the CLI. A second harness hit in `warn` mode came through a binding and detector change.
- **Fix:** for each class change, refuse when a flow waiver can apply at the new class and the matching flows address the data there but not at the old class; or run the outcome search with waivers.

### U10-adv-3 (high): raising a class loosens a request with two parts (counterexample to the argued step in S-11.5)
- **Where:** resolve.rs, the classification part of the outcome check: one view at a time. The specification records this as an open question; this answers it.
- **Input:** org: `sa` = internal/[a], `sb` = confidential/[b]; allow flows g1 {internal, [a]}, g2 {internal, [b], source [sa]}, h {confidential, [a,b]}. Project: `sa` raised to confidential. Request: one part from `ta`, one from `tb`.
- **Observed:** accepted. Org: `deny` (judged from internal up; the `sb` part is not covered at internal). Effective: `allow` (judged only at confidential).
- **Expected:** refusal. I-10 fails for multi-part requests.
- **Verified:** CLI. The part from `ta` alone is `allow` before and after, which is why the search misses it. The random harness did not hit this shape.
- **Fix:** model a second part and the class range in the search, or refuse a raise when some class it leaves would deny another part.

### U10-adv-4 (medium): hiding a destination removes its stricter mode scope
- **Where:** resolve.rs:859-860 (`merge` drops org `mode.scopes` naming a hidden destination).
- **Input:** org `mode={default="observe",scopes=[{destination="ext",mode="fail-closed"}]}`, no flow allowing the data. Project: `hide_destinations=["ext"]`.
- **Observed:** accepted. Org: `deny`. Effective: `allow`, `would_be` deny, rule `aegisq.unknown-destination`.
- **Expected:** still denied; design 6.2 forbids removing a scope's mode.
- **Verified:** CLI. A gateway may have no route to a hidden destination, which limits the impact.
- **Fix:** keep the scope for the hidden id, or enforce a hidden destination in every mode.

### U10-adv-5 (medium): raising a class drops the redaction of a category
- **Where:** resolve.rs:1111 (`looser` compares transform kinds, not the categories transformed).
- **Input:** org: `sa` = internal/[a,b]; internal: redact everything; confidential: redact with `categories=["b"]` for [a,b], plus allow [a]. Project: `sa` raised to confidential.
- **Observed:** accepted. The obligation goes from redact (all categories) to redact `[b]`, so `a` is sent as is.
- **Expected:** refusal. `policy test` itself ranks a narrowed obligation as a loosening. S-11.4 as written compares kinds only, so the specification has the same gap.
- **Verified:** CLI.
- **Fix:** compare obligations with `engine::obligations_held`.

### U10-adv-6 (medium): `--fail-on-change loosening` passes a lost transform or a changed reroute target when `would_be` rises
- **Where:** replay.rs:489-490. With an equal outcome and a higher `would_be`, the change is `tightening` before obligations or target are looked at.
- **Input A (mode `transform`):** baseline: two flows, redact and drop-field. After: drop-field only, plus a `transformable` deny on the same match. `allow-with-transform` both times; redact is gone.
- **Input B:** baseline: reroute `ext` to `int` (internal model). After: reroute to `evil` (external `llm`), plus the same kind of deny.
- **Observed:** both `tightening`, exit 0. Controls without the added deny: `changed`, exit 1.
- **Expected:** `changed`, which gates.
- **Verified:** CLI with controls.
- **Fix:** when the outcome is equal, compare target, transforms and obligations first; a loss together with a higher `would_be` is `changed`.
- **Related (low, partly documented):** in `observe` and `warn` a changed would-be target (`int` to `evil`) or transform kind under the same flow id gives no change at all, even with `any`, because obligations and target are cleared. The loosening appears only when the mode is raised.

### U10-adv-7 (medium): parse errors quote input values
- **Where:** format.rs:1509-1540 (`scrub`). A quote character inside the value ends the quoted piece, and what follows is copied as plain message text.
- **Input:** fixture ``transform_fails = "pw\"CANARYq9Zs3cr3t\"x"``; fixture ``drift = ["pw`CANARYq9Zs3cr3t`x"]``; policy ``mode = { default = "fa`CANARYq9Zs3cr3t`il" }``; a key containing a backtick.
- **Observed:** `invalid type: string (value)CANARYq9Zs3cr3t\(value), expected a boolean (line 7)`; the same for policy files. A key containing the word "expected" also gets its later quoted pieces kept.
- **Expected:** no input text; the function's comment says anything that may be the input becomes `(value)`.
- **Verified:** CLI, 9 of 10 variants leaked, in both parsers.
- **Fix:** do not parse the message. Emit a fixed text by error kind, line and known field name, or drop everything from the first quote to the last ", expected".

### U10-adv-8 (medium): the error scrubber is quadratic
- **Where:** format.rs:1526 (`msg.contains("expected")` once per quote character).
- **Input:** a policy with the key ``"a` ''''…"`` (many `'`).
- **Observed:** release build: 50 kB 0.18 s, 100 kB 0.47 s, 200 kB 1.65 s, approaching four times per doubling (about 40 s extrapolated to the 1 MiB cap). The debug build of the CLI did not finish 100 kB in 60 s.
- **Expected:** linear in the input.
- **Verified:** timing test in a private build; CLI.
- **Fix:** cap the message before scrubbing and keep a flag instead of searching again.

### U10-adv-9 (medium): common real credential shapes are accepted in fixtures
- **Where:** fixture.rs:92-113.
- **Observed accepted in `text`:** `-----BEGIN PGP PRIVATE KEY BLOCK-----`, `npm_…`, `sk_test_…`, `ya29.…`, `AccountKey=…==`, `SG.…`, `hvs.…`, `pypi-AgEI…`, `dop_v1_…`, `xapp-…`, a bare 40-character AWS secret key, `Authorization: Basic …`, `redis://:PASSWORD@host`, and JSON `{"password": "…"}`. Also accepted: `sk_test_…` in a comment, a key split over two parts, a PEM header with a zero-width space.
- **Expected:** refusal of at least the unsplit forms; design 11.1 says the check is there "so a real key is not committed by accident".
- **Verified:** CLI, synthetic values only. Controls (`hf_…`, a JWT) are refused.
- **Fix:** add these shapes, allow a quote between the name and `:` in `code-secret-assignment`, allow an empty user in the connection string, and allow ` BLOCK` in the PEM pattern.

### U10-adv-10 (low): a waiver longer than `max_days` is applied
- **Where:** checked only at lint.rs:704-726.
- **Input:** `[waivers] max_days=1`; a flow waiver granted 2020-01-01 until 9999-12-31.
- **Observed:** `policy test` applies it (`allow`). `policy lint` reports the error `waiver-too-long`, exit 1.
- **Expected:** design 6.3: `until` is "at most `org.waivers.max_days`" after `granted_on`. S-8.1 does not mention the limit.
- **Verified:** CLI. The org owns the file, so impact is low where lint is a required check.
- **Fix:** refuse in the parser, or state that only lint enforces it.

### U10-adv-11 (low): glob compilation has no budget
- **Where:** engine.rs:500-503 (every glob compiled again per part and evaluation); resolve.rs:711-722 (`covers`, not counted in `MAX_CHECK_STEPS`).
- **Input and observed:** a 924 kB policy with 80,000 globs: 1.4 s per part in a release build; one case with 20 parts did not finish in 60 s with the CLI. An org with 40,000 globs and a project with 400 literal bindings: `resolve` did not finish in 110 s in a release build. Small sizes grow as globs times bindings (4,000 x 80: 15.6 s with the CLI).
- **Fix:** compile once at load, and count `covers` and `overlaps` as steps. More serious if the engine runs in a gateway.

### U10-adv-12 (low): endpoint and date-range forms with more than one reading
- **Where:** format.rs:1751-1800.
- **Observed accepted without a lint finding:** paths `/v1/..` (only `/../` is refused), `/./v1`, `//evil`, a path with U+202E; port `00443`; hosts `127.1`, `0x7f.1`, `2130706433`, `0177.0.0.1`, `999.999.999.999`, and an `xn--` name; a `declared_on` in the future.
- **Expected:** one spelling per endpoint ("an exact host:port").
- **Verified:** CLI. Nothing connects from these values today.
- **Fix:** refuse dot segments, empty segments, non-ASCII paths, leading-zero ports, and all-numeric or `0x` host labels that are not a canonical IPv4 address; report `xn--` and a future `declared_on` in lint.

## Questions answered

- (a) Yes: 1 to 5. No loosening was found from project flows alone in `fail-closed` mode.
- (b) Only U10-adv-10.
- (c) Only U10-adv-12. `waiver = []` in a project file is accepted and has no effect.
- (d) Yes: 6, 7, 9.
- (e) Yes: 8, 11. No panic or overflow was seen.

**Harness.** Random org and project pairs with up to 150 requests each, comparing `evaluate(org)` with `evaluate(resolved)`. Completed runs:

| Run | Accepted pairs | Requests | Loosening pairs |
|---|---|---|---|
| fail-closed, one part, all project changes | 640 of 2,500 | 96,000 | 0 |
| fail-closed, 1-3 parts, flows but no classification changes | 1,961 of 4,000 | 294,150 | 0 |
| transform, one part | 1,000 of 4,000 | 150,000 | 5 |
| mixed modes, 1-3 parts, no project flows | 1,222 of 2,500 | 183,300 | 0 |

Longer runs were stopped by a time limit, so they have hits but no totals: fail-closed with 1-3 parts gave two hits (U10-adv-2; and U10-adv-1 through a mode waiver to `transform`), observe/warn gave one (U10-adv-2). All harness results come from a build in a private target directory (the shared one can mix binaries). That copy caches glob matches in the engine for speed; the resolver is unmodified.

## Considered and rejected

- Waiver boundary: `until` is inclusive as specified; the day before `granted_on` and the day after `until` are denied.
- A project waiver, plain or with an escaped key name, is refused.
- Duplicate TOML keys, also through an escaped name; `schema_version` as a float or too large; 29 February in a common year; a date with time and offset: refused. Hexadecimal `0x2` for the version is valid TOML with one meaning.
- Upper case, trailing dot, wildcard, underscore, non-ASCII letters and IPv6 zone ids in hosts: refused.
- Deep nesting (500,000 brackets, 450,000 dotted keys): "recursion limit exceeded", at most 3.1 s.
- About 3,960 mutated policy and fixture pairs through `policy test`: only exit codes 0, 1 and 2.
- Observe mode allowing an unknown destination: documented (S-10).
- Fixture facts edited under the same case id hide a loosening, even with `any`: reproduced, but design 11 already says CI must take the fixtures from the base branch. Recording the fixture digest in the baseline would catch it.
- By reading only: overlapping bindings, limit changes, kill-switch fallback, label raises.

## Not checked

- Pinned waiver files, lint as a target, the `[crypto]` half, and any gateway use.
- The resolver's test module, and existing fuzz targets (not run).
- Mode scopes in the random harness (only the hand-written U10-adv-4).
- Debug-build overflow beyond the CLI runs above; the prebuilt CLI's profile was not confirmed, and is called debug from its speed and size.
- Exhaustive enumeration: the harness is random, so its zero counts are not evidence of absence.
- Fixes were not implemented or tested.
