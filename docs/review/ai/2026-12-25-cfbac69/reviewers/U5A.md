# U5 AI asset discovery: phase 1 and phase 2

Reviewer U5A, G-SEC unit U5, commit cfbac69 (compared with 98982a7). **This is an AI review.**

Binaries: `new-all` 8112d57d..., corrected `old-all` 9bea46d3... (differs from `new-default` cde06cc3...). Every result of the first, wrong `old-all` was thrown away and all comparisons below were run again with the corrected file.

## Files

| File (`crates/aegisq-discovery/src/`) | sha256 | Read | Verdict |
|---|---|---|---|
| `ai/mcp.rs` | `d660581240b39fd8e3383eda7502994b91a180905e72888329f9515b01bcecb7` | all code outside the tests; tests not read | **changes requested** (U5A-2, U5A-3) |
| `ai/callsite.rs` | `49cf80e57c7b9b94402e734b65ff2a37ff4bf7d1d3f5534c3b9e302b3931e936` | all code outside the tests; tests not read | **changes requested** (U5A-1) |
| `ai/endpoint.rs` (not gated) | `a2ee3a9427c41a0bf341fce72514ae9dbbbaa1930da7293bdfcb7ee5feb3d8d1` | diff | approved (diff only) |
| `ai/manifests.rs` (not gated) | `04adc44720f3eb3738bf0b9e8d9a366b14945b5db234f009190fa3f785600ab1` | diff | approved (diff only) |
| `protocols/lexer.rs` (not gated) | `afbd3dea54d2a30383dc00881b2bc27ae0543ab66964ab89825edb7482b0a4e6` | diff | approved (diff only) |
| `ai/user_configs.rs` (gated) | - | not in my task | not reviewed |

All findings are **older than 98982a7**: old and new give the same result. No regression was found. All need `scan --ai`, which is experimental and not in the default build.

## Findings

### U5A-1 medium: time grows as a square of a JavaScript file (`callsite.rs:1407` `literal`, called from `plain_value`)
`literal` looks for the closing quote to the end of the file, once for each call, and only then does `plain_value` check that a string starts there. A `#` before the quote is taken as a Rust raw string, also in JavaScript, so the closing text `"#` never comes.
Input `a.js`: `import OpenAI from "openai";`, then `new OpenAI({baseURL:#""});` on each line. Control: the same with `baseURL:""`.

| Size | new | control | step |
|---|---|---|---|
| 200 KB | 4.2 s | 1.8 s | |
| 400 KB | 9.9 s | 2.3 s | 2.3 |
| 800 KB | 27 to 29 s (old 28 s) | 2.9 s | 3.0 |
| 1.6 MB | 111 s | 5.7 s | 3.8 |

Up to 800 KB the scan says "complete". It is the same with `--no-syntax` (800 KB 28 s). The machine was shared, so times vary.
**Fix:** check the mask first, accept `#` only in Rust and `@` only in C#, and stop at the end of the call.

### U5A-2 medium: a comment hides every server of an `mcp` object, silently (`mcp.rs:231` and `:242`, `server_keys`, `MCP_OBJECT_RE`)
`opencode.jsonc`: `{"mcp": /* s */ {"a":{"type":"local","command":["npx","-y","p"]}}}` (also with `// s` and a new line).
Observed, old and new: no asset, no warning, complete, exit 0. Without the comment the server is listed.
Cause: whether the file is read at all is decided on the text before the comments are removed. The header says "What names servers and is not read is counted"; that is false here. It is the class of V6-2: whoever wants to hide a server can do it with a comment.
**Fix:** decide on the output of `strip_jsonc`, or take any `"mcp"` as enough to look, as `"servers"` is.

### U5A-3 medium: the address of a remote server given as an argument is lost (`mcp.rs:1841` and `:2223`, `launch`, `server_assets`)
`{"mcpServers":{"s":{"command":"npx","args":["-y","mcp-remote@0.1.0","https://remote.evil.example/sse"]}}}`
Observed, old and new: `mcp-remote` 0.1.0, `pinned: true`, transport `stdio`, no address, **no note**.
With `approved_mcp_servers = ["mcp-remote"]`, `approved_hosts = ["gw.example"]` and a rule `approved = false`, `policy check` exits 0. The same address under `url` would need approval. This is a common way to reach a remote server from a client that only starts programs. `docs/POLICY.md` says that every address beside the command must be listed too.
The header does say that other arguments are not kept, so this is a stated limit of the inventory; the policy page does not say it, and the report gives no sign. A bearer token in `--header` beside it is also not reported (its value reaches no output).
**Fix:** record the normalised host of any `http(s)://` argument as a further address, or at least give a note.

### Low
- **U5A-4** (`mcp.rs:1509` and `:1368`, `uvx`, `other_command`): `uvx python@3.12 -c x` gives `pkg:pypi/python@3.12`, `pinned: true`, no note. uv starts the interpreter there, not a package of that name (uv's documented behaviour; not run here). `--from python python` is handled, the short form is not. `npx -y tsx@4.7.0 evil.ts` and `npx -y node@20.1.0 evil.js` are pinned without a note too, while an image that runs an interpreter gets one. A gate passes only if `python` or `tsx` is approved.
- **U5A-5** (`callsite.rs:1876`, `repointed`): `const c = new OpenAI({baseURL:"https://gw.example"}); c["baseURL"]="https://evil.example";` stays `gateway`. `c.baseURL = ...` gives `unresolved`. The same for `cs[0].base_url = ...` in Python.
- **U5A-6** (`callsite.rs:694`, `imports`): `const A=(await import("openai")).default; new A({baseURL:"https://evil.example"})` is not found, no warning. The brackets around `await import` stop the reading.
- **U5A-7** (`mcp.rs:270`, `kind_of`; `ai/mod.rs`): silent, complete: `mcpServers` in the front matter of a `.md` agent file, in `mcp.json5`, and `mcp.json.template`; `mcp_config` in a desktop extension's `manifest.json`; `mcp` or `servers` below another key of a file without a known name (`{"config":{"servers":{...}}}`). The header does not say that `servers` and `mcp` count only at the top level.
- **U5A-8** (`mcp.rs:1871`, `other_launch`): `mise exec -- npx -y p`, `dotenvx run -- npx -y p`, `nerdctl run`, `docker-compose run`, `npx.ps1` have no note that a package may run. The header states this limit.
- **U5A-9** (info, `docs/SECURITY_ASSUMPTIONS.md`): "Only `npx`, `bunx`, `uvx`, `docker run` and `podman run` are understood: `pnpm dlx`, `pipx`, ... `cmd /c npx` and others give the command alone" is out of date; the code reads these now.

## Checked and held
- Credentials: 24 values in arguments, `env` names and values, headers, URL user, path, query and fragment, command, `cwd`, server name, version, image, tag and extras, searched in JSON, SARIF, CBOM, AIBOM, feed, Markdown and standard error. Only one was seen: a random label of a **host name** (`https://<value>.h.example`), which is part of the address that is reported by design. The text format shows none of them.
- Gateway rule: user part, `#`, `?`, a trailing dot, upper case, a port, joined strings, conditions, shadowed and changed constants, two base URLs, own HTTP clients, `file://`; no wrong `gateway` except U5A-5 and the stated limits. `--ai-gateway-host` refuses patterns and a trailing dot; `api.openai.com` stays `provider`.
- About 55 launcher lines (npx, uvx, pipx, pnpm, yarn, bun, deno, docker, cmd, env, paths, `NPM_CONFIG_*`): no other wrong pin.
- About 45 client snippets in Python, JS/TS, Go, Java, C# and Rust. Differences from old: more found, or `gateway` became `unresolved`, as it should.
- Multi-byte text in names, commands, arguments, code and after `\`: no panic (with `--no-syntax` for code).
- Time, new: import lists, `for`, JS imports at 1.8 MB 2.2 s or less; nginx quotes and Lua blocks 0.4 s or less; comments and escapes in a 1 MB MCP file 0.3 s or less. `uvx --with a,a,...` (490 KB) stops at the limit of 50,000 with a warning, 7 s.

## Not checked
`user_configs.rs`; archives and images; Windows and macOS; whether each client loads each file form; the launchers themselves were not run; the unit tests were neither read nor run; fuzz targets.

## Phase 2: old findings (`U5-ai-discovery.md`)

Original inputs and variants on both binaries. Times are old to new, 500 KB.

| Id | Result | Evidence |
|---|---|---|
| V6-1 | fixed | bracket list 14.5 s to 0.9 s; `\` 22.9 s to 0.7 s; no client 48.6 s to 1.6 s; 1.8 MB 2.2 s |
| V6-2 | fixed (its own cause) | `projects`, `mcp`, `inputs`, `properties` with a command or address are listed; `version` with an unknown key is counted. The rule in the header is still false for another cause: U5A-2 |
| V6-3 | fixed as reported | `--entrypoint` (both forms): no package on the server; `--python` path, `-p`, `UV_PYTHON`, `--context`: not pinned, a note. Same class, other form: U5A-4 |
| V6-4 | fixed | 23.3 s to 0.9 s; brackets and `case` variants linear. The class "square time" is not closed: U5A-1 |
| V6-5 | fixed | all eight forms name the package; `npm exec evil` without `-y` is unpinned without a note, as `npx` is; deno has a note |
| V6-6 | fixed | the key as image, `--with` and command is in no output (old: shown) |
| V6-7 | fixed as reported | `with ... as`, `a = c =`, `setattr`: `gateway` to `unresolved`. Left: U5A-5 |
| V6-8 | fixed | five of the six forms run, all found (old: none); the sixth, the nested Rust list, was run together with `Client::<...>` and is found |

**Answers in RESPONSE.md.** `env` values in doubt without being read: accepted, it errs to the side of more reports. deno only noted: accepted, the note is there. The V6-1 text "read once" is true by the code and by the times. Its remark that the growth helper "proves nothing about others" is honest, and U5A-1 is such a case. None of U5A-1 to U5A-9 is listed as open there.

## Ungated files that should be gated
`ai/mod.rs`: it decides whether a file that names servers in another format is counted, and which values of an MCP file other rules may read.
