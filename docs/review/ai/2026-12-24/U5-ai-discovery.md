# U5: discovery of AI clients and MCP servers

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U5-r1](reviewers/U5-r1.md) and [U5-adv](reviewers/U5-adv.md) (adversary). Neither saw the other's result. All paths are G-SEC. The feature is experimental (`--ai`) and says so.

| Path (`crates/aegisq-discovery/src/ai/`) | SHA-256 | Verdict |
|---|---|---|
| `mcp.rs` | `dabafd7162d5d0986df9e7c34e14fe85476c2e8f29c08f4af7c69a2b65a75bc8` | **changes requested** (2 of 2) |
| `callsite.rs` | `bf8be0914b20a7a11ccbac3166d9e4922fdd47a3f0c3cb104e92bbdd5857f261` | **changes requested** (2 of 2) |
| `user_configs.rs` | `5000e67046abe1361231a0c566717df6759772f325923be0808b9097ccdf0d20` | **approved** (2 of 2), low findings open. It hands files to `mcp.rs`, so U5b-1 reaches it too |

**What held:** synthetic keys in MCP fields, addresses, headers, `.env` files and broken JSON reached no output, except U5b-6. No raw control characters in any output. The scan no longer stops on a non-ASCII address. A constant that is bound again never gives `gateway`. Links in user configurations are refused.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U5b-1 | **high** (r1: medium) | MCP servers are missed without a warning: `mcpServers` as a list, nested, or with an entry that is no object; `.mcp.json` with the servers at the top level; `devcontainer.json`; YAML in flow style and TOML profiles, which the header of the module names (`mcp.rs`, `scan_as`, `OTHER_FORMAT_RE`). `--ai --fail-on-incomplete` exits 0 and says "complete"; the JSON only counts "text that no detector recognised". Reproduced by the lead for the list, the top level and `devcontainer.json` | A file with an MCP name or key that yields no server, and every entry not read, is a coverage failure | r1-1, r1-7, adv-3 |
| U5b-2 | **high** (r1: low) | `npx -y -p good@1.0.0 -c "curl … \| sh"` is listed as the pinned package `good`, with no note. A policy that approves `good` passes (`mcp.rs`, `npx`). Reproduced by the lead (the listing) | With `-c` or `--call`, no package and no pin | r1-5, adv-4 |
| U5b-3 | **high** (r1: medium) | **New fault.** Time grows with the square of the file size in `callsite.rs`: 300 KB of lines `/*` after one client takes 5.6 s (lead), 1.5 MB over 60 s; 20,000 clients take 4.7 s, and 0.3 s in the old version; one Python pattern takes 7.9 s for 300 KB (`text_ranges`, `literal`, `Rebound::of`) | One pass for comments and for constants; a time budget | r1-3, adv-1, adv-2 |
| U5b-4 | medium | The route stays `gateway` after `.with_options(base_url=…)`, `.copy(…)` or `withOptions` (`callsite.rs`, `scope`, `route`). Reproduced by the lead | `unresolved` for such a chain | r1-2, adv-9 (low) |
| U5b-5 | medium | `BUN_CONFIG_REGISTRY` is not taken as another package index, so an approved name can be another package (`mcp.rs:1313`); `PATH`, `cwd` and `envFile` give no note. Bun itself was not run | Add it, and notes | r1-4 |
| U5b-6 | medium | A key in place of a version is printed whole: `"openai": "=sk-ant-…"` reaches the JSON and the AI inventory (`manifests.rs`, `plausible_version`, not gated). The same line is also reported as a credential, "value not recorded". Reproduced by the lead. Keys in package names under `@langchain/` too | Run `redact` on versions and names | adv-7 |
| U5b-7 | medium | Common clients are missed: C# `ChatClient c = new(…)`, renamed imports in Python and JavaScript, calls in Jupyter notebooks; an address on a YAML line that starts with `'` or `--` | See the report | adv-5, 6, 8 |
| U5b-8 | low | A comment ended by a lone carriage return hides servers; a password in an image reference is recorded as the package; `default-provider` where a visible argument changes the address; bare values of formats that are not read reach the outputs; `from mistralai import Mistral` is not seen; `gateway` ignores the scheme | See the reports | r1-6, 8 to 12, adv-10 |

## The findings of 2026-12-23

| Finding | Result | Why |
|---|---|---|
| U5-F1, F3, F4, F7 to F13 | fixed, answers accepted | Original inputs on both versions. The change for F11 brought part of U5b-3 |
| U5-F2 | **partly**; answer not accepted in full | The original forms are fixed; chained calls remain (U5b-4) |
| U5-F5 | **partly** | Formats that are not read (U5b-8) |
| U5-F6 | **partly**; answer not accepted | "A wrong type is skipped" is the gap itself (U5b-1) |
| U5-F14 | **partly** | Another index through an environment variable (U5b-5) |

## Dissent

- U5b-1 to 3: r1 gave lower levels. The lead takes high for each: a gate passes while a server or a command is hidden, and a small file can hold a scan for minutes.
- U5b-6: medium, as the adversary said, because a key in that place is unusual.

## Not checked

AI assets in archives and images; `--data-policy`; paths of Windows and macOS; races on user configurations; whether each client really loads each form of file.
