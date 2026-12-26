# KR: Terraform reader, HCL parser patch, MCP configuration, AI endpoints (pin b6f67ba)

> **This is an AI review. No human reviewed anything recorded here.** Reviewer and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security. This is the report of one reviewer as it was given; the lead's decisions are in the report of the unit.

## Scope
| File | SHA-256 (start) | Read | Verdict |
|---|---|---|---|
| crates/aegisq-discovery/src/kms/terraform.rs | 20b43b06b448138e | all product code; of the tests only those changed | approve |
| crates/aegisq-discovery/src/kms/terraform/values.rs | baaf2d421c4bcf31 | in full | approve |
| vendor/hcl-edit/src/parser/expr.rs | bdb4c45b52812f4b | in full, but for the last few lines of func_namespace_components | approve |
| vendor/hcl-edit/src/parser/nesting.rs | 7b2209f9419db056 | in full | approve (see KR-3) |
| crates/aegisq-discovery/src/ai/mcp.rs | 63155062616f9a96 | all product code; of the tests only those changed | approve (KR-1 and KR-2 recommended) |
| crates/aegisq-discovery/src/ai/endpoint.rs (ungated) | 6cf71e9d1915851e | all product code; of the tests only those changed | approve |

Also read: aegisq-core/src/clock.rs in full; the approval logic of aegisq-policy/src/rules.rs (how `approved` is decided) and the
time guard in aegisq-discovery/src/lib.rs in part.

No high or medium finding, and no regression against 7691e3b in what was run.

## Checked, and how
- Built programs, new and old: default features for Terraform, `-all` for `scan --ai` and `policy check`.
- Terraform: conditionals, null branches, locals, for_each, functions, templates, dynamic blocks, lists in lists at every level of the JSON
  form, module calls, other resource types, state.
- About 7,500 mutated small files (.tf, .tf.json, .mcp.json; new only): no fault, no time-out.
- HCL: 68 forms of nested, broken input (new only, each under 0.1 s); long white space and comments behind deep nesting (2 MB, under 1 s);
  objects of keys just below the charge limit.
- Zip of 60 copies of the slowest HCL file: the archive's clock ends it at 25 s and the scan is incomplete.
- JSON templates of 2 MB of words (6 s); MCP files with nested groups, 30,000 groups, 150,000 members, 250 servers with 250 arguments (each under 0.3 s).
- 18 URL forms in an MCP `url`, and a policy gate over 14 server forms (12 of them also with old).

## Findings

### KR-1, low, older, list B: a bridge from PyPI in another spelling of its name is not seen as one
`ai/mcp.rs:2056` (`BRIDGES`), used at `:2711` with an exact comparison. PyPI treats `mcp_proxy`, `MCP-Proxy` and `mcp-proxy` as one package.
Input `.mcp.json`: `{"mcpServers":{"s":{"command":"uvx","args":["mcp_proxy==1.0.0","$URL"]}}}`, and a policy that approves `mcp_proxy`.
- Observed: one asset, pinned, no note on the bridge or the unread address. `scan --ai --fail-on-incomplete` 0, `policy check` 0.
- Expected: as with `mcp-proxy==1.0.0`: the bridge note, a second asset without package, `policy check` 1.
- Low because the owner must have approved that very spelling; a list with `mcp-proxy` does not approve `mcp_proxy`.
- Fix: for `pypi`, compare in lower case with runs of `-`, `_`, `.` as one `-`. An image of a bridge (`ghcr.io/…/mcp-proxy@sha256:…`) has no note either.

### KR-2, low, older (SA-1 repaired only the form with a space), list B: `--flag=${URL}` of a bridge is silent beside another address
`ai/mcp.rs:2147`, `argument_addresses`: `let of_flag = one || takes_value(flag);`. With `=` the variable counts only when no other address was read.
Input: `"command":"npx","args":["supergateway@1.0.0","--sse=${URL}","--cors=https://good.example"]`, policy approves `supergateway` and `good.example`.
- Observed: `policy check` 0. The address of `--cors` stands as the server's address; nothing says that the real one was not read.
- With `"--sse","${URL}"` instead: new 1, old 0. With `--sse=${URL}` alone: 1 in both.
- Fix: `let of_flag = takes_value(flag);`. Headers, ports and keys are already left out by the branch before it. Add the case to
  `an_address_of_a_bridge_that_is_not_read_is_never_silent`.

### KR-3, low, older, list B: the charge for object keys is still below their cost for keys of one-byte nodes
`vendor/hcl-edit/src/parser/nesting.rs:151`: 4 bytes per step, but `!`, `-`, `[` make a node per byte.
Input: `locals { m = { … } }` with 532 keys of the form `[!!!…a,!!!…a,…,N]` (55 `!` each, 8 times), 252 KB.
- Observed: accepted; 6 s on a quiet machine, 16 s on a busy one (old: 14 s, busy). The parser does not look at the clock.
- Bounded: the counter holds for the whole file, so a file costs seconds, not minutes, and the clock of an archive ends the rest.
  A tree of many such files takes time in proportion to their size.
- Fix, if wanted: 1 byte per step for expressions that are no text or name.

### KR-4, low, older, list B: other resource types in state are not counted
`kms/terraform.rs:1281`, `scan_state`: `let Some((rtype, allowed)) = allowed_attrs(&r.rtype.0) else { continue };`
Input: format 4 state with an `aws_acm_certificate` whose `key_algorithm` is `RSA_1024`, with `--include-tfstate --fail-on-incomplete`.
- Observed: exit 0, no finding, no warning. The same argument in a `.tf` file counts as not analysed (exit 1), and the module's header says so without an exception for state.
- Fix: count it, or say in the header and the documentation that this holds for configuration only.

### KR-5, low, older, list B: a bridge that starts a command passes on its own name alone
Input: `npx supergateway@1.0.0 --stdio "npx -y evil"`, or `npx -y @smithery/cli@1.0.0 run @evil/x`, with the bridge approved.
- Observed: the asset has the note that the pin says nothing about the server behind it, but `policy check` gives 0.
  An address that is not read gives an asset that nothing approves; a command or package that is not read gives none.
- Fix: the same second asset, or a sentence in the policy documentation that approving a bridge approves whatever it starts.

### KR-6, info, older, list B: endpoint rules outside MCP
- `URL_RE` in `ai/endpoint.rs` stops at a backslash, so `"https://api.openai.com\\@evil.example/v1"` in source or configuration is still
  reported as `api.openai.com`, though `normalise` now refuses that form.
- `"https:\/\/api.openai.com\/v1"` (slashes escaped, as PHP writes JSON) is not seen.

### KR-7, info, older, list B: small gaps
- `version_template = { algorithm = "RSA_SIGN_PKCS1_2048_SHA256" }` (an attribute where the provider has a block) is reported as the default
  AES-256-GCM, medium, scan complete. As far as I know Terraform refuses such a file; not checked with Terraform.
- An argument with two addresses (`https://good.example/a,https://evil.example/b`) gives the first alone.
- `PROGRAMDATA` in `env` leaves the package pinned without a note, although pip has a configuration there on Windows (from memory, not checked).

## Suspicious, and refuted
- Counter undone by backtracking: the parser's state is not part of the checkpoint, and nothing resets the counter. Each key is charged before `contains_key`.
- Real files refused by the new charge: names and quoted keys cost what they did. Only keys that are expressions cost more
  (about 1,400 keys of 60 characters in one object), and the refusal gives a warning and an incomplete scan.
- Text of an expression in a report: `possible` gives only names that a provider has. `"tigerlily"` in a condition did not get out.
  A literal `key_spec = "tigerlily"` is shown, as documented.
- `iterator = vt` in a dynamic block: the value is not found, but the key counts as not analysed.
- Module calls in lists in lists: counted in new, missed in old.
- Host confusion: backslash, tab, line end, ideographic full stop, `%00`, IPv6 zone, one slash, leading space all give "not recorded";
  userinfo and several `@` give the host after the last one; user name, password, path and query did not reach the asset.
- `HOME` or `cwd` set beside a pinned package gives a note only: documented in SECURITY_ASSUMPTIONS.md.
- `amp.mcpServers` in settings.json is not listed, but the scan says so.

## Not checked
The unchanged tests; the per-user files (`scan_user`) with a built program; the other parser files of hcl-edit; Terraform, npm, uv and the
bridges themselves (none was run, so what they do is from their documentation as the code cites it, or from memory); long fuzzing.
