# U5: AI discovery (`--ai`, experimental, off by default)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2`, compared with `98982a7`. Reports of the reviewers, with inputs, lines and fixes for every finding: [U45X](reviewers/U45X.md), [U5A](reviewers/U5A.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `d660581240b39fd8e3383eda7502994b91a180905e72888329f9515b01bcecb7` | **changes requested** | on U5A-3: U45X says low | U5A-2, U5A-3 medium; U5A-4, U5A-7, U5A-8, U45X-7 low |
| `crates/aegisq-discovery/src/ai/callsite.rs` | `49cf80e57c7b9b94402e734b65ff2a37ff4bf7d1d3f5534c3b9e302b3931e936` | **changes requested** | none | U5A-1, U45X-3 medium; U5A-5, U5A-6 low |

## Read and checked

All code of `mcp.rs` and `callsite.rs` outside their tests. `user_configs.rs` is unchanged and carried over.

## Findings

All are older. The lead ran all four of medium severity.

| ID | Severity | Place | What | Fix |
|---|---|---|---|---|
| U5A-1 | medium | `ai/callsite.rs:1407` | `new OpenAI({baseURL:#""});` repeated: 260 KB take 4.5 s, 520 KB 14.3 s | go on after the text that was read |
| U5A-2 | medium | `ai/mcp.rs:231`, `:242` | a comment after `"mcp":` in `opencode.jsonc` hides all servers without a warning | skip comments before the value |
| U5A-3 | medium | `ai/mcp.rs:1841`, `:2223` | `npx mcp-remote@0.1.0 https://…` is shown as a pinned local package; the remote address is lost | a note, or the address, for known bridges and for a URL after the package |
| U45X-3 | medium | `ai/callsite.rs:237` | `OpenAI(openai_api_base="http://…")` of langchain is `default-provider`, "no base URL in the call" | `unresolved` when the class is of another module, or an argument names a base, URL, endpoint or host |
| U5A-4 to U5A-8, U45X-7 | low | both files | `uvx python`, `c["baseURL"]=`, `await import`, more places and forms of MCP settings | see the reports |
| U5A-9 | info | `docs/SECURITY_ASSUMPTIONS.md` | the list of launchers is out of date | |

## Dissent

U45X-8 is U5A-3, and U45X calls it low. **Decision: medium**, because "pinned" is what a reader looks at.

## Not checked

The names of arguments in the libraries were taken from memory. `--ai-user-configs`. Go, Java, C# and Rust calls were read, not run.
