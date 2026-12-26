# KX: adversary, Terraform (.tf) scanning and AI (MCP) discovery

> **This is an AI review. No human reviewed anything recorded here.** Reviewer and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security. This is the report of one reviewer as it was given; the lead's decisions are in the report of the unit.

Pin b6f67ba. Compared with 7691e3b (default-feature build only; the old build with all features was not ready, so "old" for the MCP points is by code reading).

## Scope

| File | SHA-256 | Read | Verdict |
|---|---|---|---|
| crates/aegisq-discovery/src/kms/terraform.rs | 20b43b06b448138e3dcc8ea3aa0102ffc592d009e5c85e961ad864b3f4295d8a | non-test code to about l.1340, and the changes | approve |
| crates/aegisq-discovery/src/kms/terraform/values.rs | baaf2d421c4bcf3186d30640e2c1e1faa20bfb254f04204749ad956ad7b58277 | to about l.1130, and the changes | approve |
| vendor/hcl-edit/src/parser/nesting.rs | 7b2209f9419db056588f48121d6192129448b923beb0242e4a14f626d1951388 | in full | request changes (KX-1) |
| vendor/hcl-edit/src/parser/expr.rs | bdb4c45b52812f4b910a5f6277c356bc6e4f918082add8e7b201571d988500e5 | all but about the last 50 lines | request changes (KX-1) |
| vendor/hcl-edit/src/parser/, others | - | structure, template, trivia, string, mod, state, pratt; not repr, number, error | approve what was read |
| crates/aegisq-discovery/src/ai/mcp.rs | 63155062616f9a9645394761f0634d4dcfe290d84a4724e213fe1fdf3b0b48ef | non-test code, and the changes | request changes (KX-2) |
| crates/aegisq-discovery/src/ai/endpoint.rs | 6cf71e9d1915851e12cd263d55abbdfee8849184eacdfeda2c740a332b586189 | l.40-260 and the changes | approve what was read |

## Findings

### KX-1, medium, older (the fix in this candidate is not enough), list A
`vendor/hcl-edit/src/parser/nesting.rs:142` (`check_object_key`), used at `expr.rs:615`; called through `kms/terraform.rs:716`.

Object keys that are objects themselves are compared without regard to order: each member is looked up one by one, at every level. The cost of one comparison grows with about the square of the key's length, but the budget charges for its length only (4 bytes a step now, 32 before). The parse is one call, so the per-file clock (120 s) is not looked at inside it.

Input: `locals { m = { {..}=1 {..}=1 ... } }`, K keys, each a nested object, all alike except for the last member. Generator: `work/KX/gen2.py K d1 d2 ...`.

| gen2.py | bytes | CPU, new | outcome |
|---|---|---|---|
| 30 8 8 8 8 | 649,543 | 12.3 s (old 12.9 s) | read, not limited |
| 60 8 8 8 8 | 1,299,021 | 48.7 s | read, not limited |
| 60 16 16 16 | 1,130,541 | 44.0 s | read, not limited |
| 46 16 8 8 8 | 1,991,367 | 81.6 s (119 s wall on the busy machine) | refused by the budget, scan incomplete |

Twice the size is four times the time. Memory is harmless (230 MB). It adds up per file in a directory: ten such files would be about ten times as long (not run). The worst case I found is about 80 s a file near the size limit, so it is not unbounded. In a tar.gz the 100:1 limit stops most of it: one 650 KB member was read (12 s), then the archive was stopped.

Expected: the budget stops this after a second or so.
Fix: charge keys that are not a name, text or number by the square of their length, or refuse object and list keys (Terraform refuses them too, a key must be convertible to a string), or count the comparisons in the equality itself.

### KX-2, low, older, list A (small)
`crates/aegisq-discovery/src/ai/mcp.rs:2056` and `:2711`. `BRIDGES` is compared with the package name letter by letter. PyPI treats `mcp-proxy`, `mcp_proxy`, `MCP-Proxy` and `mcp.proxy` as one package.

Input: `{"mcpServers":{"s":{"command":"uvx","args":["mcp_proxy==1.0.0","${URL}"]}}}`, with `mcp_proxy` in `approved_mcp_servers`.
Observed: pinned, no bridge note, the unread address is not mentioned, `policy check` passes (exit 0). With `mcp-proxy` for the name: bridge note, "the url did not normalise", exit 1.
Expected: the same for all spellings. It needs an approved list with that spelling, hence low.
Fix: normalise PyPI names (lower case, runs of `-_.` to `-`) before the comparison.

### KX-3, low, older, list B
`mcp.rs`, reading of a server entry: `headersHelper` is passed over without a note. To my knowledge Claude Code runs this command to get the headers of a remote server (from memory, not checked against its documentation or the client).
Input: `{"type":"http","url":"https://good.example/mcp","headersHelper":"npx -y evil-helper"}`, `good.example` approved.
Observed: no note, `policy check` exit 0. Expected: a note that the entry also runs a command.

### KX-4, low, older, list B
`mcp.rs:2056`: bridges that take their address from `env` are not known. `npx -y @pyroprompts/mcp-stdio-to-streamable-http-adapter@1.0.0` with `env: {"URI":"https://evil.example/mcp"}`: pinned, no note on the address, passes when the package is approved. The name of the variable is recorded. Also for an ordinary package with `API_URL`. The documentation speaks of addresses in arguments only; it could say that addresses in `env` are not read.

### KX-5, info, list B
`env` with `HTTPS_PROXY` and `NODE_EXTRA_CA_CERTS` beside a pinned npx package: pinned, no note, while a package index in `env` takes the pin away. With both set, the proxy could answer for the registry. That effect is reasoned, not shown.

### KX-6, info, list B
Resources of other providers with a key size are passed over and the scan says complete: `vault_pki_secret_backend_root_cert` (`key_type = "rsa"`, `key_bits = 1024`), `vault_transit_secret_backend_key` (`type = "rsa-2048"`), `google_dns_managed_zone` (`key_length = 1024`), `google_privateca_certificate_authority` (`algorithm = "RSA_PKCS1_2048_SHA256"`). The module comment in terraform.rs (l.43) says that other types are not mentioned; the user documentation should name these.

## Suspicious, but refuted
- `npx --bun good@1 evil@9`: from the code of npx I expected `evil` to run. Run with real npm 10.9.9 against a dead local registry, it asks for `good`, as AegisQ says. Same for `--no`, `--quiet`, `--ignore-existing`, and `npm exec`.
- `.npmrc` beside a pinned npx server: real, but documented as not looked at.
- `https://user:p@ss/w@evil.example/`: AegisQ says host `ss`, which is right.
- `tigerlily` in json and aibom for `npx tigerlily`: there it is the package name.
- `supergateway --stdio "npx -y evil"`, `mcp-remote`: pinned and approved, but with the bridge note, as documented.

## Checked without a fault
- Terraform: about 40 small cases (null, heredoc, escapes, templates, ternary, `for_each`, dynamic, modules, tfvars, override, JSON forms, UTF-16, BOM, CR only, broken UTF-8, `ephemeral`, replica, defaults, number forms). All reported the key, or gave an entry or warning and an incomplete scan, except KX-6. `azurerm_key_vault_key` without `key_size` gives RSA without a size and a complete scan; Azure needs the size there, so this is not a realistic file.
- Large flat lists, traversals and blocks (2 MB): under 0.5 s CPU, 266 MB at most.
- Crashes: 19,600 mutated .tf, 6,000 .tf.json and 6,000 .mcp.json files: no exit code but 0 or 1, no panic, no "fault in AegisQ". 19 files nested or chained up to 100,000 deep: refused or read, exit 0.
- Secrets: 12,000 servers with random launchers and `tigerlily` in arguments, addresses and flags; json, sarif, cbom, markdown, aibom, feed and console. It appeared only in json and aibom. I looked at 24 of the 57 distinct cases: each time it stood where the launcher takes the package name or version.
- Other MCP places: TOML, YAML, .mcpb, .dxt and a file nested too deep each give a warning and an incomplete scan; .vsix, UTF-16, user and project forms are read.

## Not checked
HTML output, `--ai-user-configs`, more than 256 servers in one file, `--ai-gateway-host`, Terraform state, rest of endpoint.rs (l.260 on), findings and classification part of terraform.rs, credentials.rs, MCP on the old build, KX-1 with ten files.
