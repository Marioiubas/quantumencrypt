# U5: AI discovery

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `7691e3bca1432dcc9927b1383cd8ef44b5518165d9bbf3425926f5df711ed456`, compared with `328392d`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [SA](reviewers/SA.md), [XS](reviewers/XS.md), [V](reviewers/V.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `c1f55cdbfba7e683793ca77b8f36913e2d36756607f0e6c243a9f845c23327aa` | **changes requested** | none | SA-1, XS-3 medium; XS-5, XS-6, V-6 low; V-9 info |
| `crates/aegisq-discovery/src/ai/callsite.rs` | `3964487a8b67e4059d9ad436ec43b13234d2c261add149cc1285c20fc17c6de2` | approved | none | SA-3 low |

`ai/user_configs.rs` is unchanged and was approved earlier. `ai/endpoint.rs` is not gated.

## Read and checked

SA read the changes and what they touch; XS tried about 250 server configurations, 75 routes, 95,600 random files on a build with overflow checks, and secrets in about 19 places. No panic, no secret in any output. Where the two versions differ, the new one is always the stricter. The old time faults (X3-1, U45A-1, U45A-7) are gone.

## Findings of this unit

All were repeated by the lead with the built program: the scan is "complete" and `policy check` exits with 0.

### SA-1, medium, older: an address that was not read still passes the gate
`ai/mcp.rs` (`argument_addresses`, `server_assets`). `uvx mcp-proxy==1.0.0 ${input:url}` is stopped now, but not `uvx mcp-proxy==1.0.0 --transport=streamablehttp ${input:url}`, nor `--port=3334 ${URL}`, `--pass-environment ${input:url}`, or a bridge that is the second `-p` package. `docs/POLICY.md` says that such an address "is never approved". Rest of U45A-2 and U45A-3.
**Fix:** an argument with `=` has its value already; a value that is nothing but a variable counts unless the flag is known to take one; ask for the bridge among all packages.

### XS-2, medium, older: `https://approved\@other/` passes the list of hosts
`ai/endpoint.rs:69` (`normalise`), ungated. AegisQ reads the host as `approved`. Python's `urlsplit` goes to `other` (repeated by the lead); browsers and Node go to `approved`. `callsite.rs` already refuses such an address.
**Fix:** `None` when a backslash stands before the first `/`, `?` or `#`.

### XS-3, medium, older: `PREFIX` and `XDG_CONFIG_DIRS` change the registry without a sign
`ai/mcp.rs:2304`. The package stays `pinned`, `npm` or `pypi`, without a note. XS showed with the real `npx` and `uvx` and a local server that both variables move the configuration that names the registry. With `NPM_CONFIG_REGISTRY` in their place the gate stops (the lead's control).
**Fix:** treat them as variables that leave the package without a registry, or at least give them the note that `HOME` has.

### Low, list B

SA-3 (letters of another form, `hashlib.ｍd5`), XS-5, XS-6, V-6 (`context_servers` in YAML is silent, although the header of `mcp.rs` calls it a certain key: correct the text or add the key), V-9.

## Dissent

V calls U45A-2 fixed after about 30 forms; SA found the ones above. **Decision: partly.**

## Not checked

`--ai-user-configs`; routes in Go, Java, C# and Rust by example.
