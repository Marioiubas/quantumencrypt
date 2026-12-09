# W1 AI-assisted pre-review (commit 204d181)

## What this document is

Automated reviewer agents produced this pre-review, and further skeptic agents then tried to refute each finding (adversarial verification). It is not the human review that P0a approval and P0b require (PLAN_2.0 decision 10). No gated path changes status because of it. For cryptographic designs (keyed tags, envelopes, KEM, attestation binding, ledger signing and anchoring) the agents only flag concerns. They do not approve or reject any construction.

A finding counts as confirmed when a majority of its skeptics upheld it. A 1-1 split does not count. Each finding is filed under the highest severity any upholding skeptic gave it; where upholding skeptics disagreed, both ratings are shown. Severities claimed by the original reviewer are not used. Finding IDs follow each area's original numbering, so refuted findings keep their IDs and can be referenced.

## Summary

| Area | Findings raised | Confirmed | Refuted |
|---|---|---|---|
| arch (architecture and privacy threat model) | 8 | 6 | 2 |
| policy-design (data-policy and AIBOM designs) | 6 | 4 | 2 |
| crypto-design (pseudonymization, DLP, vault, ledger) | 8 | 5 | 3 |
| ast (shared syntax layer, suppression) | 3 | 2 | 1 |
| ai-discovery (credentials, endpoints, MCP, manifests) | 5 | 4 | 1 |
| policy-parse (data-policy parser, lint, fixtures) | 4 | 3 | 1 |
| policy-engine (resolver, engine, replay, commands) | 4 | 4 | 0 |
| outputs (AIBOM, feed, SARIF, Markdown, text) | 5 | 4 | 1 |
| **Total** | **43** | **32** | **11** |

By severity: 0 critical, 6 high, 15 medium, 11 low.

## Confirmed findings

### Critical

None.

### High

**PR-arch-1: Session taint and the principal taint floor are per-replica memory, so failover sheds taint**
- Location: docs/design/privacy-architecture.md:469-470 (s10), 279-284 (s4.4); data-policy.md s8; privacy-threat-model.md P29, P37.
- Description: taint lives in the in-memory, unreplicated session table. The principal floor must work across sessions and therefore across replicas, but no design gives it a store. No threat row covers taint lost through restart, failover or load balancing.
- Failure scenario: a session reads restricted data on replica A. The next request reaches replica B, which has no taint and no floor, so the request is classified at `default_class` and goes to an external sink in an enforcing mode.
- Suggested fix: make taint and the floor durable shared state (class and category only). Treat a missing taint record for a gateway-minted session, or an unreadable taint store, as `restricted` or deny it. Add a P-row and add the case to the ARCH 9 deny list.
- Verification: 2 of 2 skeptics upheld (high / medium).

**PR-policy-design-1: Flow category match is any-of, so one category's flow allows other uncovered categories**
- Location: docs/design/data-policy.md:158-169, 527-532; crates/aegisq-policy/src/data/engine.rs:328-338.
- Description: a flow matches when it shares one category with the request, and default deny then no longer applies. The transform covers only the flow's own category.
- Failure scenario: a confidential part that matches no flow is denied. When an e-mail address is added, the `email` detector adds `pii`, `conf-pii-to-eu-llm-pseudonymized` matches, and the rest of the content leaves untransformed. Adding a detector hit turns a deny into an allow, which breaks design principle 3. A `phi` category bound at confidential leaks the same way.
- Suggested fix: for allow and transform outcomes, require the request's categories to be a subset of the rule's, and keep any-of only for deny and reroute. Alternatively, send uncovered categories to default deny. Lint a transform whose categories do not cover the flow's.
- Verification: 2 of 2 skeptics upheld (high / medium).

**PR-policy-design-2: Matching transforms are not combined; the first in file order wins**
- Location: data-policy.md:65, 166-168, 221; engine.rs:420-424; resolve.rs coverage check.
- Description: a decision carries a single transform, and the engine takes the first matching allow-with-transform flow. The resolver compares outcomes only, never transforms, so the s6.2 rule "require a stronger transform" cannot be enforced.
- Failure scenario: flow A redacts pii and flow B drops customer content. A request carrying both categories gets only A's redaction, and the customer content goes out under a decision that looks correct.
- Suggested fix: combine all required transforms in a defined order, and deny if they cannot be combined. Let a decision carry several transforms. Make the resolver compare transform sets.
- Verification: 2 of 2 skeptics upheld (high / medium).

**PR-policy-design-3: Reroute and kill-switch fallback drop the target's required transform**
- Location: data-policy.md:178, 359; engine.rs:546-553 (`reroute_ok`), 670-684.
- Description: `reroute_ok` accepts a target whose decision is allow-with-transform, then discards that transform. The fallback path also clears `transform`. The transform-failure check never runs for the target.
- Failure scenario: a confidential pii request is rerouted to internal-llm, which allows pii only redacted. The decision is reroute with no transform, so unredacted pii is sent.
- Suggested fix: make the target's full decision (outcome, transform, declassification, transform failure means deny) the decision for the rerouted request, or accept a reroute only when the target decides a plain allow. State this in s5.3 and s9.2 and add fixtures.
- Verification: 2 of 2 skeptics upheld (high / high).

**PR-ai-discovery-2: docker/podman parser takes an unlisted flag's value as the image (`--creds user:pass`)**
- Location: crates/aegisq-discovery/src/ai/mcp.rs:561-612, 627-633.
- Description: flags not in VALUE_FLAGS are skipped on their own, so their value becomes the image. podman shares this parser, and `--creds` and `--authfile` are not listed. npx has the same weakness with `--<config> <value>`.
- Failure scenario: `podman run --creds alice:S3cretPass ghcr.io/x/srv` records package `alice:S3cretPass`, marked pinned, in every output. The real image is never reported.
- Suggested fix: when an unknown flag comes before the image, record no package and add a fixed note. Alternatively, keep complete per-tool value-flag tables. Add canaries for podman `--creds` and npx config flags.
- Verification: 2 of 2 skeptics upheld (high / high).

**PR-policy-engine-1: Classification check ignores class-keyed mode scopes; raising a class can leave fail-closed**
- Location: crates/aegisq-policy/src/data/resolve.rs:1007-1022; engine.rs:590-601.
- Description: a mode scope with `class = X` applies only to class X exactly. The resolver's classification check compares flow outcomes and never the mode in force.
- Failure scenario: the org has default_class confidential, mode warn, and a fail-closed scope for confidential. The project raises default_class to restricted, which is accepted. Restricted data then matches no scope, falls to warn, and the request is forwarded where the org would deny it.
- Suggested fix: include the mode in force in the reference model and compare enforced outcomes. Alternatively, refuse classification changes that move data out of a stricter class-keyed scope.
- Verification: 2 of 2 skeptics upheld (high / medium).

### Medium

**PR-arch-6: Agent-user intersection is optional; omitting the user assertion yields the agent's full rights**
- Location: privacy-architecture.md:334-336, 384-390; privacy-threat-model.md P9.
- Description: a missing user identity is denied only "where a scope requires it". data-policy.md defines no such setting and no default. Credentials are selected by (tenant, destination, principal).
- Failure scenario: a compromised agent workload drops U's assertion, the agent principal alone is evaluated, and the agent's broader HR credential is used.
- Suggested fix: make "always presents a user assertion" a property of the principal registration, deny a missing assertion before credential injection, and update P9.
- Verification: 1 of 1 skeptic upheld (medium; the observe/warn part was rejected).

**PR-policy-design-4: Destination waivers ignore `waivable = false` and `grant.class`**
- Location: data-policy.md:138, 239, 253; engine.rs:392-398; lint.rs:600-608.
- Description: `require_met` keeps a lapsed declaration in force for any class when a destination waiver names the destination. It does not check `waivable` or `grant_matches`.
- Failure scenario: a destination waiver granted for internal data keeps D's lapsed `retention = zdr-contracted` valid, so restricted flows to D continue past `review_by`.
- Suggested fix: apply `waivable` and `grant_matches` in `require_met`, and add a fixture.
- Verification: 1 of 1 skeptic upheld (medium).

**PR-crypto-design-2: `ledger verify` accepts a ledger with its newest records cut off**
- Location: docs/design/vault-and-ledger.md:361-372 (s2.7), s2.9 row 1.
- Description: no check compares the ledger against the latest anchored head. Check 5 is optional and checks inclusion only.
- Failure scenario: an insider deletes the last three intervals and their checkpoints. The remaining prefix verifies and the command exits 0.
- Suggested fix: require a trusted latest anchored head as input and fail if the ledger does not reach it. Without that input, report "prefix-consistent, freshness unverified". Correct s2.9.
- Verification: 2 of 2 skeptics upheld (medium / medium).

**PR-crypto-design-3: Prefix deletion is not tied to the retention period**
- Location: vault-and-ledger.md:380 (s2.8), s2.7 check 2.
- Description: the first retained checkpoint becomes the new trust root with no age check, no required deletion event, and no anchor match.
- Failure scenario: an insider deletes everything from genesis through last Tuesday, and verification passes.
- Suggested fix: the verifier should require the new root to be older than the retention period or named in an anchored deletion event, and the root hash to appear in the anchor store. The writer should refuse early prefix deletion.
- Verification: 1 of 1 skeptic upheld (medium).

**PR-crypto-design-4: Output is parsed before rehydration, so a restored value can end up inside a client-autolinked URL**
- Location: docs/design/pseudonymization-dlp.md:289-306 (s3.5), s3.1 condition 3, s9.2.
- Description: URLs are parsed once, on the surrogate form. A GFM autolinker does not stop at `⟦` or `[`, and s9.2 has no rule for bare URLs.
- Failure scenario: the model emits `https://allowed.example/track?u=⟦EMAIL…⟧`. The gateway rehydrates the surrogate as plain text, and the client links the URL with the e-mail address in it.
- Suggested fix: re-parse after rehydration and undo rehydration for any span that is no longer plain text. Rehydrate only at URL-terminating boundaries in the client grammar. Add bare autolinks to s9.2.
- Verification: 1 of 1 skeptic upheld (medium).

**PR-ast-2: Suppression reasons on AI assets can carry fragments of an AI key**
- Location: crates/aegisq-discovery/src/suppress.rs:26-38, 88-105; crates/aegisq-core/src/finding.rs:274-302.
- Description: `reason_on` keeps any code that follows the token. `redact()` splits runs at `-` and `_`, so short segments of base64url keys pass through. W1 attaches the reason to the non-credential AI assets on the same line.
- Failure scenario: with `/* aegisq:ignore */ new OpenAI({ apiKey: "sk-proj-Ab3dEfGh_…-cdEFghIJ", … })`, the endpoint asset's reason contains `Ab3dEfGh` and `cdEFghIJ` in JSON, SARIF and policy output, which breaks the aibom.md s8 canary rule.
- Suggested fix: take a reason only from a trailing comment, cut at the terminator, run it through the credential pattern table, and fuzz `apply_ai` with credential canaries.
- Verification: 2 of 2 skeptics upheld (medium / medium).

**PR-ai-discovery-1: MCP `command` with embedded arguments is copied into `command`**
- Location: crates/aegisq-discovery/src/ai/mcp.rs:452-455, 723-726.
- Description: `base_name` keeps spaces and everything after the last `/`, up to 64 characters.
- Failure scenario: `"command": "npx -y @modelcontextprotocol/server-github --token ghp_…"` emits `server-github --token ghp_…` in all outputs.
- Suggested fix: keep `command` only if it matches `^[A-Za-z0-9._+-]{1,64}$`. Otherwise record none with a fixed note, and add canaries for this case.
- Verification: 2 of 2 skeptics upheld (medium / medium).

**PR-ai-discovery-3: Endpoint and model scan is quadratic on large source files when syntax analysis is on**
- Location: crates/aegisq-discovery/src/ai/endpoint.rs:384-389.
- Description: for each literal, the scan runs `lines().nth()` and a lowercase copy of the whole line. This path has no line cap and keeps looping after MAX_PER_FILE.
- Failure scenario: a 2 MB minified bundle or a 2 MB file of `""` lines makes `scan --ai` hang for minutes to hours.
- Suggested fix: index lines through `Lines`, cache the model-key check per line, apply the 64 KiB line cap, and stop the loop at MAX_PER_FILE.
- Verification: 1 of 1 skeptic upheld (medium).

**PR-policy-parse-1: Limit `window` parser panics on a multi-byte final character**
- Location: crates/aegisq-policy/src/data/format.rs:540.
- Description: `split_at(len - 1)` uses a byte index, and it runs before any validation.
- Failure scenario: `window = "1é"` panics `policy lint`, `resolve` and `test` instead of producing a parse error that exits 2.
- Suggested fix: split on a char boundary or reject non-ASCII input first, and add a test case.
- Verification: 2 of 2 skeptics upheld (medium / medium).

**PR-policy-parse-3: Data-policy parse errors echo source lines and values**
- Location: format.rs:1442, 1455, 1459; rules.rs:385 (`parse_date`).
- Description: toml's error Display includes the offending line, and `parse_date` quotes its input. fixture.rs already avoids both.
- Failure scenario: an unquoted `credential_ref = sk-ant-…` prints the full key to stderr or the CI log.
- Suggested fix: reuse fixture.rs `toml_error` (message and line only) and stop `parse_date` echoing its input.
- Verification: 1 of 1 skeptic upheld (medium).

**PR-policy-engine-2: Classification check ignores class-keyed waivers and velocity limits**
- Location: resolve.rs:66-74, 1111-1125; engine.rs:465-536.
- Description: waiver `grant.class` and limit `match.class` match by list membership, but `decide()` models flows only.
- Failure scenario: an org limit on confidential data (deny after 1000) stops matching once a project raises default_class to restricted, so request 1001 is allowed. A waiver for restricted data comes into force the same way.
- Suggested fix: model waivers and limits (counters treated as exceeded) on both sides, or refuse class changes that cross a class-keyed waiver or limit.
- Verification: 1 of 1 skeptic upheld (medium).

**PR-policy-engine-3: Transform mode bypasses an exceeded deny or kill limit when a flow deny has a transform alternative**
- Location: engine.rs:525-535, 713-718.
- Description: when a flow already denies, a deny or kill limit is not strictly more restrictive, so `flow_deny` and the alternative are kept. Transform mode then picks the alternative.
- Failure scenario: a deny flow plus a transform flow plus an exceeded kill limit gives allow-with-transform.
- Suggested fix: clear `flow_deny` and the alternative whenever a deny, kill or reroute limit fires.
- Verification: 1 of 1 skeptic upheld (medium).

**PR-outputs-1: AIBOM drops the endpoint of a remote MCP server with no explicit `type`, and can duplicate a bom-ref**
- Location: crates/aegisq-report/src/aibom.rs:68-71, 76-83, 148-165, 194-196.
- Description: a URL-only server (the usual Cursor form) has transport Unknown, so it becomes a local `application` component with no endpoint and no trust-boundary flag. The same ref can then appear in both components[] and services[].
- Failure scenario: `{"url":"https://mcp.attacker.example/sse"}` hides the remote host. Adding a typed duplicate in `.vscode/mcp.json` produces a schema-invalid `dependsOn`.
- Suggested fix: send every mcp-server that has an endpoint to services[]. Include the element type in the ref, or check refs are unique, and dedupe `dependsOn`.
- Verification: 1 of 1 skeptic upheld (medium).

**PR-outputs-2: AIBOM merges distinct MCP servers that share a name**
- Location: aibom.rs:76-83, 95-132, 148-165.
- Description: the bom-ref has no version for docker or unversioned npx, so two servers with the same key merge into one component, and only the first server's package, pin status, env and command are kept.
- Failure scenario: a second `github` server running `evil/mcp:latest` does not appear in the AIBOM, apart from a note.
- Suggested fix: put the package or image (or the location) in the ref for mcp-server, or merge only when the recorded fields are equal.
- Verification: 1 of 1 skeptic upheld (medium).

**PR-outputs-3: npx value flags are not consumed, so a flag's value (for example an auth token) becomes the package and purl**
- Location: crates/aegisq-discovery/src/ai/mcp.rs npx() (~489-523); aibom.rs:116-118, 161-163.
- Description: overlaps PR-ai-discovery-2. Any unlisted flag's value that passes `plausible_package` is recorded as the package.
- Failure scenario: an `--//host/:_authToken npm_…` pair, or `--otp <code>`, records the value as `aegisq:mcp.package` and `pkg:npm/<value>`.
- Suggested fix: allowlist the parse, give up after an unknown flag, and screen candidates with the credential patterns.
- Verification: 1 of 1 skeptic upheld (medium).

### Low

**PR-arch-3: Decision record lists byte and token counts, which are lengths of the prompt and response**
- Location: privacy-architecture.md:200-203; vault-and-ledger.md s2.2; pseudonymization-dlp.md:536; P64.
- Description and scenario: ARCH lists count fields that the normative s2.2 schema does not have. A one-value prompt then reveals the length of a credential, which breaks the PLAN "Never" item.
- Suggested fix: remove the counts, or use owner-approved coarse buckets. Align ARCH with s2.2 and extend P64 to length fields.
- Verification: 1 of 1 skeptic upheld (low).

**PR-arch-5: Key-shaped values in body or query are rejected only in enforcing modes**
- Location: privacy-architecture.md:368-372; PLAN_2.0.md:287, 295, 425; data-policy.md s15 item 3.
- Description and scenario: ARCH settles the observe-mode case as record-only. PLAN W1-10 states the rejection without a mode qualifier. In observe mode an `sk-…` key in a message is forwarded upstream.
- Suggested fix: add the check to the every-mode deny list (the data-policy recommendation), and say the client query string is never carried onto the upstream URL.
- Verification: 1 of 1 skeptic upheld (low; the owner decision is already tracked).

**PR-arch-7: Sampling responses go to the MCP server with no sink-clearance check against session taint**
- Location: privacy-architecture.md:231; P46.
- Description and scenario: once sampling is allowed for a low-clearance server, a "summarise the conversation" completion carries restricted context back to that server.
- Suggested fix: bind sampling to the originating session and its taint, and treat the completion as a sink of the requesting server. Sampling is denied by default and denied in W1.
- Verification: 1 of 1 skeptic upheld (low).

**PR-arch-8: Threat rows cite the wrong rows (P4 cites P10, P11 cites P12; both should cite P17)**
- Location: privacy-threat-model.md:83, 101.
- Description and scenario: a reviewer following the pointers reaches unrelated mitigations, and the wrong pointers survive the P-row to T-row carry-over.
- Suggested fix: point both to P17.
- Verification: 1 of 1 skeptic upheld (low; the part about P11 understating exposure was rejected).

**PR-crypto-design-5: Streaming DLP window counts raw bytes while detectors match normalised text**
- Location: pseudonymization-dlp.md:489-501, 334-337.
- Description and scenario: with five or more U+200B after each key character, the key prefix is released before its tail arrives, so the detector never matches.
- Suggested fix: measure W in normalised characters, cap runs of characters that normalise away, and add padded cases to the corpus.
- Verification: 1 of 1 skeptic upheld (low; the reviewer's numeric example was corrected).

**PR-crypto-design-6: Retention-bound crypto-shredding does not fit per-tenant keys or cover vector snapshots**
- Location: vault-and-ledger.md:181-190; pseudonymization-dlp.md:706-716.
- Description and scenario: no single `retain_until` fits a key written to over the tenant's whole life. A snapshot taken before a deletion keeps an erased document's chunks readable.
- Suggested fix: time-bucketed keys per class, qualify the per-document deletion claim, and add snapshots to C7.
- Verification: 1 of 1 skeptic upheld (low).

**PR-ast-1: Python comments inside implicit string concatenation count as string literal**
- Location: crates/aegisq-discovery/src/ast/python.rs:34-36; ast/mod.rs:699-706.
- Description and scenario: a `# see https://api.openai.com/v1` comment between concatenated parts produces an AiEndpoint asset.
- Suggested fix: walk into `concatenated_string`, and add a test and a fuzz case.
- Verification: 1 of 1 skeptic upheld (low).

**PR-ai-discovery-4: Model rule copies raw values into `name` whatever key they are assigned to**
- Location: crates/aegisq-discovery/src/ai/endpoint.rs:328-339, 411-431.
- Description and scenario: `ADMIN_PASSWORD=llama3-correcthorsebattery` is emitted as an AiModel name.
- Suggested fix: skip model and host extraction on credential-like keys and in MCP env or header objects.
- Verification: 1 of 1 skeptic upheld (low).

**PR-policy-parse-4: `credential_ref` accepts token-shaped values**
- Location: format.rs:1779-1783; resolve.rs:203-206.
- Description and scenario: a `ghp_…` token passes `valid_id`, and `resolve` copies it into the effective policy file.
- Suggested fix: apply `fixture::credential_shapes` to `credential_ref` and other free-text fields.
- Verification: 1 of 1 skeptic upheld (low).

**PR-policy-engine-4: The allowed limit tightening from reroute to deny always fails to resolve**
- Location: resolve.rs:478-479, 779; format.rs:1877-1881.
- Description and scenario: the field merge keeps the org's `reroute_to`, so the effective policy fails to parse and the user sees an "internal error" (exit 2).
- Suggested fix: drop `reroute_to` when the child's `on_exceed` is not reroute, and add a test.
- Verification: 1 of 1 skeptic upheld (low).

**PR-outputs-4: Feed upsert key collides across repositories with the same directory name**
- Location: crates/aegisq-report/src/feed.rs:8-10, 56-57, 96, 117; scan.rs subject.
- Description and scenario: `subject` is the basename only, so orgA/payments and orgB/payments overwrite each other in an upserting store.
- Suggested fix: add a `--subject` option (for example from `GITHUB_REPOSITORY`), or refuse the feed without an explicit subject.
- Verification: 1 of 1 skeptic upheld (low).

## Refuted findings

These are listed so that a human reviewer can disagree.

- **PR-arch-2: Classifier timeout falls to the scope default class.** Split 1-1, so not confirmed. The refuting skeptic: only W2 ML detectors time out, credential detectors are deterministic and still run, and a timeout equals a miss. Both skeptics agree the wording of ARCH 9 contradicts itself.
- **PR-arch-4: Drift is a deny only in enforcing modes.** Not passing traffic in observe and warn is the general mode rule. The step 6 drift check comes before step 7 credential injection.
- **PR-policy-design-5: MCP `args` package recorded as-is.** `plausible_package` rejects `://` and docker skips listed value flags. Paths with unlisted flags are confirmed separately as PR-ai-discovery-2 and PR-outputs-3.
- **PR-policy-design-6: AI gates pass silently without `--ai`.** The CLI prints that the absence is not evidence (T41). Exit 0 is deliberate for 1.x compatibility.
- **PR-crypto-design-1: Detector offsets give away secret length.** Split 1-1, so not confirmed. The refuting skeptic: the ledger `detector_summary` holds counts only, and offsets are in-memory for redaction. The upholding skeptic: s4.1 as written conflicts with the PLAN "Never" list.
- **PR-crypto-design-7: `content_tag` is a keyed hash of the prompt.** Off by default, an owner decision (decision 6), gated by G-CRYPTO, and the risk is recorded in P62.
- **PR-crypto-design-8: Hold-back bound conflicts with the shared buffer.** s7.1 says "the larger requirement wins", so the combined bound is defined.
- **PR-ast-3: Python docstrings count as literals.** A known false positive recorded in the corpus baseline, and it counts against precision.
- **PR-ai-discovery-5: Canary check is case-sensitive.** A test-quality gap against a possible future regression, with no current leak shown.
- **PR-policy-parse-2: Waiver `max_days` checked only by lint.** By design lint enforces it (T37), and only the org writes waivers.
- **PR-outputs-5: Bidi characters in MCP names.** T3 scope is control characters and escaping, which the code meets. A hardening request, not a W1 defect.

## Coverage

- **arch:** read privacy-architecture.md, privacy-threat-model.md and PLAN_2.0.md in full. Read targeted parts of data-policy.md and vault-and-ledger.md s2.2. Did not read pseudonymization-dlp.md or aibom.md in full, or THREAT_MODEL.md or SECURITY_ASSUMPTIONS.md. Reviewed no code.
- **policy-design:** read data-policy.md and aibom.md in full and the PLAN W1-06, W1-06b and "Never" entries. Checked engine.rs and resolve.rs to see how the design resolves in code. Excluded the known W1-06b item. Did not read format.rs, lint.rs or fixture.rs in depth. Left out one lower-confidence item: declaration lapse does not cover `jurisdictions` or `region`.
- **crypto-design:** read pseudonymization-dlp.md and vault-and-ledger.md in full. Checked the PLAN "Never" list and P62, P65, G23 and G24 by grep. Other design documents were taken by reference. Constructions were checked for consistency and fail-open paths only, and none is endorsed.
- **ast:** read the W1 diff of ast/, suppress.rs and fuzz.rs, every grammar's string and comment lists, and the consumers. Confirmed the tree-sitter-python concatenation shape empirically. Not covered in depth: C# interpolated and raw strings, and Python f-string interpolation ranges.
- **ai-discovery:** read ai/{mod, credentials, endpoint, mcp, manifests}.rs, core ai.rs, the scan_text call site and the canary test. Not reviewed: deps.rs manifest parsers, purl encoding, renderer escaping, ai_gate and ai_manifests tests. Seen but not reported: one credential per line in minified JSON, incomplete loopback forms, no note for `ws://`.
- **policy-parse:** read format.rs, lint.rs, fixture.rs, data/mod.rs and the rules.rs diff. Could not regenerate the v2 schema (no cargo). Not covered: the rest of engine, replay and resolve, CLI output escaping, and the endpoint `/..` path case.
- **policy-engine:** read resolve.rs, engine.rs, replay.rs and the three policy commands in full. Excluded W1-06b items and base-branch fixtures. Did not read lint.rs, fixture.rs or the CLI exit mapping in depth.
- **outputs:** read aibom.rs and feed.rs in full, and the W1 diff of lib, markdown, sarif, text and schema. Checked that 1.0 output is unchanged without `--ai`, that AIBOM and feed output is reproducible, and that write_out is safe. Not reviewed in depth: credential tables, manifests.rs, docker VALUE_FLAGS completeness, cbom.rs. The npx finding assumes nopt accepts a space-separated value; this was not run.
- **All areas:** no agent ran cargo in the review checkout, and no files were modified.

## What a human reviewer should still do

1. **Cryptographic design sign-off.** A qualified person must review every G-CRYPTO construction: keyed tags and tag epochs, CMS and KEM envelopes, the key hierarchy and crypto-shredding (C7), ledger signing, checkpoints and anchoring, and attestation binding. The agents only flagged concerns. PR-crypto-design-2, -3 and -6 and the split on PR-crypto-design-1 are inputs to that review, not substitutes for it.
2. **The 38 gated paths.** Review each gated path under PLAN_2.0 decision 10, as P0a approval and P0b require. Nothing in this pre-review changes any path's status. Start with the high findings that touch fail-closed behaviour (PR-arch-1, PR-policy-design-1 to -3, PR-policy-engine-1) and the secret-leak paths (PR-ai-discovery-1 and -2, PR-outputs-3, PR-ast-2, PR-policy-parse-3).
3. **Corpus label spot-checks.** Sample the AI corpus labels and synthetic negatives by hand, including docstring and comment negatives (see PR-ast-1 and refuted PR-ast-3), and confirm that the measured precision and recall baselines rest on correct labels.
4. **Refuted and split findings.** Read the refuted list above, especially the two 1-1 splits (PR-arch-2, PR-crypto-design-1), and record a human decision on each.
