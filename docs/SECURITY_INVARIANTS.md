# Security invariants

Status: written by the implementing agent on 2026-12-20 (directive of 2026-12-20, deliverable 4). Not reviewed by anyone independent. This document lists the properties AegisQ must keep, and for each one how it is enforced today. It adds no gate and relaxes none: where it and a gate's own document differ, the gate's document stands.

## How to read the status column

Each invariant has the highest status its evidence supports, in this order. A higher status is never claimed without the evidence the next column names.

| Status | Meaning |
|---|---|
| **specified** | Written down. Nothing in code holds it yet, or nothing applies (the component does not exist). |
| **process** | Held by people and repository settings, not by code AegisQ can test from here. |
| **implemented** | Code holds it, but no test fails when it is broken. |
| **tested** | A named test fails when it is broken, on the inputs the test covers. A test is not a proof. |
| **independently reviewed** | A reviewer who did not write it has signed it off in docs/reviews/LEDGER.toml. **No invariant in this document has this status.** The ledger's one entry is a review of an earlier classification snapshot, not of an invariant. |
| **production-validated** | Observed to hold in production use. **None has this status**; there is no production deployment. |

"Bounded" in a row means the evidence covers a stated size or input class only. No formal proof of any invariant exists. The formal checks planned, and the bounded results that exist, are in [FORMAL_VERIFICATION_PLAN.md](FORMAL_VERIFICATION_PLAN.md).

## G. Governance and review

| Id | Invariant | Status | Enforcement and evidence | Not covered |
|---|---|---|---|---|
| G-1 | Agents never write review approvals, ledger entries, signer lists, sign-off documents, `verified_by` fields, labeller attestations or corpus labels. | process | Owner-only files are listed in [REVIEW_GATES.md](REVIEW_GATES.md). `cargo xtask review-gates` only reads the ledger (its module documentation; no write path exists in it). | An agent with write access to the repository could edit them; the owner's repository rules are what stops it, and they are not visible or testable from here. |
| G-2 | A change is never reviewed by its own author, and an AI review is never recorded or described as a human one (it counts since the owner's decision of 2026-12-23, [REVIEW_GATES.md](REVIEW_GATES.md#what-counts-as-a-review)). | process | A gated path counts as reviewed only through a ledger entry with its exact SHA-256 (`review-gates`), and only the owner writes the ledger. | Whether a ledger entry's reviewer is independent is not checked by code. The one entry names the owner as both reviewer and confirming owner (REVIEW_STATUS records this). |
| G-3 | Every change to a gated path is visible as review debt until a matching ledger entry exists. | tested (advisory) | `review-gates` hashes every gated path and warns on any without a matching entry; with `--release` each is an error (exit 1). Every change of this kind is also recorded in REVIEW_STATUS. | Normal CI stays green with warnings: the release environment, not CI, is the enforcing step. |
| G-4 | No release is published and no tag is pushed by an agent. | tested (workflow), process (environment) | `release_workflow.rs`: `signing_and_publishing_need_a_tag_push_and_the_release_environment`, `the_release_is_created_as_a_draft_and_never_published`. Tag pushes from this environment are refused. | The release environment's reviewers are configured outside the repository. |
| G-5 | No document or report claims certification, validation, compliance or a security guarantee AegisQ does not have. | tested | `wording.rs`: `readme_and_user_documents_make_no_claims`, `report_text_makes_no_claims`, with negations and disclaimers recognised (`negations_mentions_and_disclaimers_are_not_claims`). | Only the listed terms and documents; a claim in other words is not caught. |
| G-6 | Planned, implemented, tested, reviewed and validated stay distinct: nothing is marked approved without the approval. | tested (P0a packet) | `p0a_remediation.rs`: `every_matrix_entry_has_the_five_fields_and_is_not_approved`, `matrix_marks_nothing_approved`, `plan_lists_review_recommendations_as_proposed_defaults`; `user_docs.rs`: `packet_lists_every_gated_path_with_its_state`. | Other documents rely on the author; this one included. |

## H. Hard stops

| Id | Invariant | Status | Enforcement and evidence | Not covered |
|---|---|---|---|---|
| H-1 | No gateway or vault code before P0a and the item's own approval ([PLAN_2.0.md](PLAN_2.0.md)). | tested (tripwire) | `repo_hygiene.rs`: `no_gateway_or_vault_crate_before_p0a` fails if a workspace member is named for either. | Code under another name, or inside an existing crate. The tripwire makes the obvious case visible; review catches the rest. |
| H-2 | No new G-CRYPTO construction before its approval is recorded; no new cryptographic algorithm is invented. | process, tested for pinned files | The classification snapshot and `attest.rs` files are gated paths (G-3); `classification.txt` changes need a `REVIEW-NEEDED` commit line and a REVIEW_STATUS entry. | A new construction in an ungated file is caught by review only. |
| H-3 | The probe's record-only certificate verifier is structurally unavailable to anything but the probe; the gateway never inherits it (Noetform N-12). | tested | `repo_hygiene.rs`: `the_probes_record_only_verifier_stays_in_the_probe`: only `aegisq-cli`'s optional `probe` feature depends on `aegisq-probe` (`aegisq-bench` in its tests only), `RecordOnly` is private, and no other source file accepts a server certificate without validating it. Negative controls run 2026-12-20: making the type `pub`, or making `aegisq-probe` a normal dependency of `aegisq-bench`, each failed the test. `hostile_servers.rs`: `a_server_without_the_certificates_key_completes_no_handshake` (the verifier still checks handshake signatures; negative control run 2026-12-24 for TLS 1.2 and TLS 1.3). | A verifier written another way (a different type that skips validation). There is no gateway yet. |
| H-4 | No production cryptographic key, or credential that reaches one, is given to the general ComputeMesh worker pool (N-8). | specified | No AegisQ code distributes keys. Fuzzing on ComputeMesh is to be an isolated campaign with pinned binaries, synthetic inputs and no production credentials. | Nothing to test until such code exists. |
| H-5 | No production customer data before P0b. | process | No data path exists for it in AegisQ. | Deployment decisions are outside the repository. |

## D. Discovery evidence

| Id | Invariant | Status | Enforcement and evidence | Not covered |
|---|---|---|---|---|
| D-1 | An incomplete scan is never a pass: its evidence is `inconclusive`, `--fail-on` fails it, and `--allow-incomplete` changes the exit status only (N-13, AegisQ side). | tested | `incomplete_gate.rs`: `fail_on_implies_fail_on_incomplete`, `an_incomplete_scan_without_findings_fails_the_gate`, `allow_incomplete_changes_the_exit_status_only`, `every_output_format_carries_the_verdict_the_scope_and_the_gate`. | Consumers that read only the exit status of an `--allow-incomplete` run. |
| D-2 | Everything inside the declared scope that was not analysed is a coverage failure. | tested (bounded) | `every_failure_counter_makes_the_scan_incomplete` (each counter alone), the `da_1_*` to `da_8_*` tests, `hidden_content.rs`, `hidden_keys.rs`, and the 27 rows of [COMPLETENESS_MATRIX.md](COMPLETENESS_MATRIX.md). | Only the conditions in the matrix. Its open rows (unknown extensions and interpreters, other encodings, unsupported patterns, unentered directories) are known exceptions. |
| D-3 | Zero findings, a complete scan or a passing gate is never presented as security: reports say "complete for the declared scope", "not complete detection", and "in what was analysed". | tested | `incomplete_gate.rs` checks "in what was analysed" (`an_incomplete_scan_without_findings_fails_the_gate`) and "Not complete detection" (`runtime_selected_algorithms_are_uncertain_in_every_format`) in text output; the goldens pin every format; `wording.rs` for claims. | A reader's interpretation. |
| D-4 | An algorithm the scan could not resolve is unknown, never safe, and never dropped: a runtime selection is an uncertainty record in every format and beside a passing gate. | tested for the listed APIs | `c16_runtime_selected_algorithms_are_uncertainty_records`, `runtime_selected_algorithms_are_uncertain_in_every_format`, `source::dynamic` tests, `tests/literal_forms.rs`. | Selection APIs not on the list; Go and Rust; unresolved constants outside selection APIs and RSA key sizes (a curve through a variable); a literal name AegisQ does not know in a selection API that has no rule for it, such as `EVP_MD_fetch` (SEMANTIC_DISCOVERY_SPEC, section 4). Records do not fail the gate (owner decision, deferred to that specification). |
| D-5 | Hitting an analysis bound leaves a trace in the report. | partly tested | Traced: file size, parse budget, archive limits, long lines (DA-8), text given to a parser, rendered text per file, the caps on findings per file and per scan. | Silent today: the rendered-call cap (2000 bytes), wrapper and helper depth, a call wrapped at the dot over more than 16 lines without syntax analysis, imports not resolved ([SEMANTIC_DISCOVERY_SPEC.md](SEMANTIC_DISCOVERY_SPEC.md), section 4). |
| D-6 | Text in comments and documentation is never a finding; identifier rules match a string only when it is the whole literal. | tested | `source.rs` and `vocab.rs` tests, grammar tests, `syntax_cases*.rs`. | Without syntax analysis (`--no-syntax`, unsupported grammar, fallback), comments are recognised at the start of a line and as blocks that begin there; one after code on its line is matched. Where a grammar reports an error, text it calls a string or comment over several lines is matched too. |
| D-7 | Holdout and independent corpus sources are never used to tune rules, and the implementing agent never edits labels. | process | [tests/corpus/README.md](../tests/corpus/README.md); `corpus-eval` reports holdout apart from training. | Nothing technical stops an agent from reading a holdout source. |
| D-8 | Training figures are never presented as independent accuracy. | process | DISCOVERY_ACCURACY_REPORT reports training and holdout separately (holdout recall 5 of 44, 0.114). | |
| D-9 | A name with a part the classifier does not understand is `unknown`, never `quantum-resistant` or `hybrid-pq`. | tested | `classification_snapshot.rs`: `a_name_with_a_public_key_part_is_never_only_safe` and `a_name_read_back_is_never_safer`, over the lists in `crates/aegisq-core/tests/names/`. | Names in no list, and source literals that name nothing the classifier knows: they give no finding. |

## X. Data handling

| Id | Invariant | Status | Enforcement and evidence | Not covered |
|---|---|---|---|---|
| X-1 | No value of a private key is stored or shown. The header, or the outer DER structure (tags, version, algorithm OID), is read. | tested | `material.rs`: `u1_f8_der_is_recognised_under_any_name`, `private_key_header_only`, `private_key_evidence_is_the_header_and_nothing_else_on_its_line`; `untrusted_output.rs`: `no_piece_of_a_secret_is_in_any_output`. | |
| X-2 | Evidence excerpts are bounded, long secret-like runs are redacted, and control characters are removed. | tested | `aegisq-core` `finding.rs`: `redacts_long_secrets`, `strips_control_characters`; `untrusted_output.rs`: `no_piece_of_a_secret_is_in_any_output`, `a_hostile_name_changes_nothing_around_it`. | Redaction is a heuristic: a short secret is not recognised. |
| X-3 | A credential found by AI discovery reaches no output format, and an inline suppression never applies to one. | tested | `ai_secrets.rs`: `the_canary_reaches_no_output_format`, `inline_suppression_never_applies_to_a_credential`; `ai_unread.rs`: `names_paths_and_values_of_an_mcp_file_reach_no_output`; `credentials.rs`: `what_a_pattern_recognises_is_masked_in_every_output`. | The AI scope only (`experimental-ai`, unreviewed). Only keys with a known form. |
| X-4 | Terraform state, which can hold secrets in plain text, is not read unless asked. | tested | Coverage exclusion `terraform-state`; `include_tfstate_reads_key_specs_from_state` (kms_terraform.rs), `state_under_every_backup_name_needs_the_option` (hidden_keys.rs). | |
| X-5 | Symbolic links are never followed in the walk, configuration or output. | tested | `walk.rs`: `the_order_is_depth_first_by_name_and_links_are_not_followed`, `aq_08_a_directory_swapped_for_a_link_mid_walk_is_not_followed`; `fs_reads.rs`: `a_linked_aegisq_toml_in_the_tree_is_not_followed`; `reproducible.rs`: `output_never_follows_a_symlink`. | |
| X-6 | Report files are created readable by the owner only. | tested | `reproducible.rs`: `output_files_are_created_owner_only`. | Unix permissions only. |
| X-7 | No prompt, response or secret appears in a decision, log, ledger row, evidence envelope or error text (N-9). | specified for the components that would carry them; tested for AI discovery (X-3) | No prompt- or response-carrying component exists in AegisQ. Prompt-derived content tags stay disabled for the initial production profile. | Components that do not exist yet. |

## B. Build and supply chain

| Id | Invariant | Status | Enforcement and evidence | Not covered |
|---|---|---|---|---|
| B-1 | No `unsafe` Rust in any workspace crate. | tested | `repo_hygiene.rs`: `every_crate_root_forbids_unsafe_code`. | Dependencies, and tree-sitter's C runtime and grammars (bounded by size and time, can be turned off). |
| B-2 | Every cargo call in CI and verify uses `--locked`; every third-party action is pinned by commit SHA. | tested | `every_cargo_call_in_ci_and_verify_is_locked`, `every_third_party_action_is_pinned_by_commit_sha`. | |
| B-3 | A verification job fails when a mandatory tool or gate cannot run: a gate that did not run did not pass. | implemented, mirror tested | `cargo xtask verify` treats a missing tool as an error; `verify_mirrors_the_ci_gates` and `verify_sh_is_a_shim_for_cargo_xtask_verify` keep it in step with CI. | No test removes a tool to check the error. |
| B-4 | Validators and tooling never fetch over the network except through the one reviewed fetcher. | tested | `validators_never_fetch`, `xtask_fetches_only_through_fetch_rs`. | |
| B-5 | Reproducible runs give byte-identical output. | tested | `two_reproducible_runs_are_byte_identical`, the goldens. | |

## P. Data-policy engine (experimental, unreviewed, decides no real traffic)

The engine's invariants, I-1 to I-26, are stated with their evidence in [FORMAL_POLICY_SPEC.md](FORMAL_POLICY_SPEC.md), section 14. In summary:

- **Tested on example and generated inputs:** deny is never replaced by a less restrictive outcome (I-1, I-8); adding a detection never loosens a decision or drops a transform (I-3, I-4, I-23); credentials and the kill switch hold in every mode (I-5); failed transforms deny (I-6); waivers authorise nothing no rule addresses (I-17); conflicting reroutes deny (I-18); rule order changes nothing (I-19); a reroute keeps the original destination's protections (I-24); adding a part never loosens (I-22); an effective policy never decides more loosely than its org (I-10, by the org layer of S-11.6); a reroute goes only where a direct request would be accepted (I-25); no transform lowers the class `restricted` until the owner decides otherwise (I-26, `f43_no_transform_declassifies_restricted_data`).
- **Checked exhaustively within a small stated universe** (FORMAL_VERIFICATION_PLAN.md, E-1 to E-6, with negative controls): I-4, I-23, I-19, I-11 in `fail-closed`, part of I-15 and I-16, and a smoke check of I-14 hold in both bounds; I-3 and I-22 hold in both bounds since finding FP-6 was fixed on 2026-12-21 with the owner's option (a) (FORMAL_POLICY_SPEC section 15); before the fix they were violated in the full bound. E-7 to E-10 (2026-12-21, FORMAL_VERIFICATION_PLAN 3.2, with negative controls) add, for policies of one generated flow: modes that only loosen with `would_be` unchanged, I-17 for one waiver at a time, I-8 for one limit at a time with a missing counter treated as exceeded, and I-10 for projects of zero or one flow on requests of one and two parts. Since 2026-12-24 E-7 checks a stronger relation, and E-11 checks the org layer (FORMAL_VERIFICATION_PLAN 3.3). Outside the universe these are as tested above.
- **Mutation-tested:** `engine.rs` and `resolve.rs` against all `aegisq-policy` tests (MUTATION_TESTING.md, A-6); not repeated in full since the change of 2026-12-24. This measures what the tests can see, not whether any invariant holds.
- **Argued, not tested:** determinism (I-14) beyond the smoke check. The earlier argument for the resolver's multi-part restriction (I-10) was wrong (FP-9, FP-10); the invariant rests on the engine now.
- **Status:** tested, bounded by the generators' sizes and seeds. None of them is independently reviewed, and the engine is behind `experimental-data-policy`. Obligation-bearing requests stay denied until their obligations can be verified as fulfilled (N-3, N-4).

## N. Composition with Noetform components

N-1 to N-13, in [NOETFORM_INTEGRATION_SPEC.md](NOETFORM_INTEGRATION_SPEC.md), section 6: no component overrides a mandatory denial; a missing or unknown answer is a deny; obligations are the union; obligated outcomes execute only where they can be enforced; reroutes are decided afresh and keep their protections; relaxed modes never authorise; no data leaves before every check; no production keys to the general worker pool; no secrets in records; evidence is not authorisation; records claim no completeness; probe certificate behaviour never reaches a gateway; incomplete discovery is never a pass.

**Status: specified.** None is tested across components. The AegisQ-side parts that are tested appear above: H-3 (N-12), D-1 (N-13), and the engine's I-24 (N-5). Synthetic conformance fixtures (2026-12-21): the proposed contract `contracts.authority-composition/v0` in Marioiubas/intelligenceos (branch `contracts/restrictive-composition`, commit `81b60101b20a…`) has 19 fixtures for N-1 to N-6 and N-10. A reference composer reproduces them, and twelve flawed composers are each caught (NOETFORM_INTEGRATION_SPEC section 4, I-9). That checks the contract against itself, not any running component. AegisQ's answers in it are its engine's real output, kept equal by `crates/aegisq-cli/tests/noetform_contract.rs`.

## Changing this document

Adding an invariant or raising a status needs the evidence named in its row. Lowering a status, or removing an invariant, is a change to a security property and goes to the owner. An agent may correct a row to match the code, but never to make a status read higher than its evidence.
