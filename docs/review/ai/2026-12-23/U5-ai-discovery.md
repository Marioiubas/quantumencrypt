# U5: AI discovery (`experimental-ai`)

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U5-r1](reviewers/U5-r1.md) (reviewer), [U5-adv](reviewers/U5-adv.md) (adversary). Neither saw the other's result.

| Path | SHA-256 | Gate | Verdict |
|---|---|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `ea0c13bacbc7e3b1859b93a32321662e9e7c8ec504af8090b4095046df55e1b5` | G-SEC | **changes requested** (2 of 2) |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | `4b0105de37a17cb17d1c61dda635fc5af5a8166312370e2ffd1eb430e94fcaee` | G-SEC | **changes requested** (2 of 2) |
| `crates/aegisq-discovery/src/ai/callsite.rs` | `9b20bffb0687ff97a5b45eaf98a69788ea59294bf9a7cc8d2a1b2d626c7f2b43` | G-SEC | **changes requested** (2 of 2) |

What held: secrets in `env` and header values, URL userinfo, path and query, arguments and unknown fields did not reach any output while the configuration parsed. Static symbolic links, FIFOs, devices and sparse files at the per-user locations were not read. Deep nesting did not crash.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U5-F1 | **high** | One non-ASCII character in a base URL ends the scan: `OpenAI(base_url="https://é.fr")` panics on a character boundary (`callsite.rs:780`), exit 101, no report for the whole tree. Reproduced by the lead | Compare bytes or use `char_indices`; guard the AI rules per file and record a coverage failure | r1-1, adv-1 |
| U5-F2 | **high** (r1: medium) | A client that does not use the approved gateway is reported `gateway` (`callsite.rs:754-859`). About ten forms: `"https://gw" ".evil.test"` (reproduced by the lead), `\x2e` escapes, a conditional expression, a later spread or second `baseURL`, a marker inside a string, comment or nested call, a rebound constant. T43 is false | Read markers only at the call's own argument depth and in code; accept a literal only before `,`, a closing bracket or the end; anything else is `unresolved` | r1-2, adv-2 |
| U5-F3 | **high** | An API key is copied whole into the JSON evidence and the CBOM when a cryptography finding is on the same line. `redact` (`aegisq-core/src/finding.rs:274`) masks only runs of 24 or more characters, and `-` and `_` end a run, so base64url keys pass. Reproduced by the lead, also **without** `--ai`, so the default build's scan is affected. X-3 is false. Same cause as in the U1 report | Count `-` and `_` as key characters; apply the credential patterns to every excerpt first | adv-3 |
| U5-F4 | medium | A credential in an `env`, header or server **name**, or as a URL host, is printed (`mcp.rs:1094,1133,1134`) | Keep only well-formed names; drop any that match a credential pattern | r1-3, adv-4 |
| U5-F5 | medium | When a file yields no server (byte order mark, only `httpUrl`), its `env`, header and argument values are read as model names or hosts and reach every output (`mod.rs:60`) | Never read bare values in a file that is an MCP configuration | adv-5 |
| U5-F6 | medium | Servers are missed with coverage `complete` and exit 0: duplicate `mcpServers`, `"mcp": true`, a byte order mark, `httpUrl`. For `settings.json` there is no warning either | A tolerant reader for the root; an unread MCP file is a coverage failure | r1-6, adv-6 |
| U5-F7 | medium (r1: low) | Scanning the home directory itself loses the `projects` servers of `~/.claude.json` (`user_configs.rs:248`) | Read it with its own layout there too | r1-9, adv-7 |
| U5-F8 | medium (r1: low) | Wrong or false `pinned` packages: `npx -p good@1.0.0 -p evil` is `good`, pinned; npm aliases and local paths get a registry purl; ranges and git URLs give no package and no note | Pinned only for one registry name with one exact version; a note otherwise | r1-7, adv-8 |
| U5-F9 | medium | A package given as a local path puts the home path and user name in the report. T44 is false (`mcp.rs:643,1126`) | Refuse paths as packages | r1-4 |
| U5-F10 | medium | Line lookup is quadratic: 661 to 830 KB cost 12 to 23 s (`mcp.rs:964`) | One pass for line numbers; cap credential assets per file | r1-5, adv-9 |
| U5-F11 | medium | Clients are dropped silently: a second client on a line, any past 1,000 in a file, calls on lines over 64 KiB (`callsite.rs:938,956,1079`) | Report each, or record a coverage failure | adv-10, r1-2 |
| U5-F12 | low | `default-provider` is reported where a positional argument may carry the base URL | `unresolved` | r1-8 |
| U5-F13 | low | The parent-directory swap race read a file outside the home directory in 1 of 62 scans. T44 already lists it as residual risk | None required | adv-11 |
| U5-F14 | low | `url` with `serverUrl` reports only the last; `/tmp/evil/npx` is taken for npm's `npx` | Report both; recognise a launcher only by bare name | adv-12 |

## Dissent

On F2, F7 and F8 the adversary rated one step higher. The lead takes the higher rating: each gives a wrong answer that a policy gate then approves. The feature is experimental and off by default, which limits who is affected today, except for F3.

## Not checked

Archives and images as input to AI discovery, `diff` and `--data-policy` on its results, macOS and Windows, and any fix. The adversary did not read the unit tests of `mcp.rs` and `callsite.rs`. How some clients behave (Gemini CLI's `httpUrl`, some SDKs) comes from knowledge.
