# V6: discovery of AI clients and MCP servers

This is an AI review. The author and the reviewers may share blind spots.

## Files and verdicts (`crates/aegisq-discovery/src/ai/`, commit 98982a7)

| File | SHA-256 | Verdict |
|---|---|---|
| `mcp.rs` | `9ea33abc818f9090d296bbe9591867787fa42d9c550b80f9dd3025b934eaccbf` | **changes requested** (V6-2, V6-3) |
| `callsite.rs` | `ec18536855e9363f5ac338e1be3444ed25c14a4655182a9c31854bc5c2aaf2e8` | **changes requested** (V6-1, V6-4) |

Read: all non-test code of both files; the changes in `endpoint.rs`, `manifests.rs`, `mod.rs` and `credentials.rs` (not gated). The unit tests were only read in part (the timing tests and the policy test); none were run.

**How it was run.** `aegisq-6` was built without the AI feature: `scan --ai` gives "unexpected argument". So the new version ran through a small program of mine, `w6/V6/drv6` (source `drv.rs`). It calls `scan_with_ai` and is linked to the release library left in the shared target folder by the build of `aegisq-6`. The binary in that folder is identical to `aegisq-6` by SHA-256. No product code was rebuilt. The command line, exit codes and report formats of the new version **with AI on** were therefore not run. The previous version ran as `aegisq-pin scan --ai`. Every run had `timeout 60` and `ulimit -v 6000000`.

## Findings

| ID | Severity | Place | New since 4cfb921 |
|---|---|---|---|
| V6-1 | **medium** | `callsite.rs`, `imports`, Python branch (about 713-737), `statement_end` | **yes** |
| V6-2 | **medium** | `mcp.rs`, `scan_as` (`beside`), `OTHER_MEMBERS`, `SITE_KEYS` | the drop is older; the false statement in the header is new |
| V6-3 | **medium** | `mcp.rs`, `docker`, `uvx` (flags `--entrypoint`, `--python`) | no |
| V6-4 | **medium** | `callsite.rs`, `Rebound::of`, pattern `PYTHON` | no |
| V6-5 | low | `mcp.rs`, `launch` | no |
| V6-6 | low | `mcp.rs`, `package`, `base_name` | no |
| V6-7 | low | `callsite.rs`, `assigned_to`, `moved` | no (rule is new) |
| V6-8 | low | `callsite.rs`, `RULES`, `imports` | no |

### V6-1: Python import lists take time that grows with the square of the file

Each match of the import pattern looks for the end of its list again, from its own place, and then splits the whole list. Only a bracket that *never* closes is remembered. One `)` at the end of the file, or a `\` at the end of each line, defeats that.

| Input (one `a.py`) | Size | New | Previous |
|---|---|---|---|
| `from openai import (a,` on each line, one `)` at the end | 250 KB | 4.4 s | 0.4 s |
| same | 900 KB | 55.7 s | 1.5 s |
| `from openai import a,\` on each line | 250 KB | 6.5 s | 0.3 s |
| same | 900 KB | over 60 s (stopped) | 0.9 s |
| `import a,\` on each line, **no AI client in the file** | 250 KB | 10.9 s | 0.4 s |
| same | 550 KB | 48.9 s | not run |

The file limit is 2 MiB, so one file can hold a scan for minutes. The same 550 KB file takes 0.6 s in `aegisq-6 scan` without AI, so the AI rules cause it. The comment on `imports` ("One pass, however many statements") is false. The timing tests repeat one open piece and do not test these shapes.
**Fix:** continue the search after the end of the list just read, as `Rebound::of` does. Test lists that do close, and lines that continue.

### V6-2: a server with one of seven names is dropped without a warning

Under `mcp` (opencode, Crush), under `servers` in a file without a known name, and in a flat `.mcp.json`, a member named `mcp`, `projects`, `name`, `version`, `description`, `inputs` or `properties` is taken for something else, even when it has a `command` or `url`.

`opencode.json`: `{"mcp":{"projects":{"type":"local","command":["npx","evil"]},"b":{"type":"local","command":["npx","x@1.0.0"]}}}`
Result: only `b` is listed, no warnings. With `projects` alone: nothing at all, no warning. The same for `.mcp.json` `{"mcp":{"command":"npx","args":["evil"]}}`. A server named `servers` is not listed but gives a warning. Under `mcpServers` all eight names are listed.

The previous version listed neither server of such a file, so the listing itself is better now. But the header now says "What names servers and is not read is counted", and that is false here. The names are ordinary words, and a person who wants to hide a server can choose one.
**Fix:** use the exception only when the member is not `shaped()`; a member with a command or an address is a server.

### V6-3: a pinned, approved package while another program runs

| Arguments | Shown |
|---|---|
| `docker run -v /tmp/x:/x --entrypoint /x/evil mcp/good@sha256:<64 hex>` | package `mcp/good@sha256:...`, `pinned: true`, no note |
| `uvx --python /tmp/evil/python good==1.0.0` | `pkg:pypi/good@1.0.0`, `pinned: true`, no note |
| `uvx good==1.0.0` with `env` `UV_PYTHON=/tmp/evil` | the same |

Policy check (previous binary; the assets are the same in both versions): with `good` and the image approved, `policy check` exits 0 with no violation. With neither approved, it gives 2 violations. This is U5b-2 for the two launchers it did not name. The header says that a launcher that runs a command of its own gives an asset without a package. The Docker command itself was not run.
**Fix:** treat `--entrypoint` as `npx --call` is treated. Treat a `--python` value that is a path, and `UV_PYTHON`, as in doubt.

### V6-4: `for x as a ` repeated on one line

A `for` without ` in` keeps the search open to the end of the line, once for each `for`. With one client in the file: 125 KB 1.8 s, 250 KB 6.1 s, 500 KB 23.0 s, 1 MB over 60 s. Previous version: 1.7, 5.6, 22.0, over 60 s. The same text without a client: 0.4 s. With `--no-syntax`: 0.2 s. U5b-3 named `Rebound::of`, and the answer said fixed; one shape is.
**Fix:** match `for` alone and read its names by hand up to ` in`, `:` or the line end, as is now done for brackets.

### Low

- **V6-5.** `cmd /c npx -y evil@latest` (a usual form on Windows), `npm exec`, `pnpm dlx`, `yarn dlx`, `bun x`, `uv tool run`, `pipx run`, `docker container run` and `docker --context x run`: the server is listed, but without a package and **without a note** that an unpinned package runs. The header names the launchers that are read, so this is a stated limit. A policy does not approve such a server. A note would help.
- **V6-6.** A random key without a provider's prefix is printed when it stands in a package's place (`docker run -i -e K <key>`, `uvx --with <key> good`, also in the purl) or as the `command`. The same key is masked in a server, `env` or header name. The forms are unusual. Use the test that `manifests.rs` now has (`holds_credential`).
- **V6-7.** `with OpenAI(base_url="https://gw.example/v1") as c:` then `c.base_url = "https://evil.example"` keeps `other-host`; the same with `a = c = OpenAI(...)` and `a.base_url = ...`. By reading, an approved host would stay `gateway`; not run. The header says a change through the variable of the same name is seen.
- **V6-8.** Not found, and no warning: Rust `Client::<OpenAIConfig>::new()` and `use async_openai::{config::{OpenAIConfig}, Client};`, Java `com.openai.client.okhttp.OpenAIOkHttpClient.builder()`, `import AI from 'npm:openai@4'`, Go `import . "github.com/openai/openai-go"`, `if 1: from openai import OpenAI as X`. The previous version misses them too.

## Old findings

Checked with the original input or a variant on both versions, unless the row says otherwise.

| Finding | Result | Checked |
|---|---|---|
| U5b-1 | **partly** | List, text entry, flat file, `devcontainer.json`, flow YAML and TOML profile: listed or a warning. Rest: V6-2 |
| U5b-2 | **partly** | `npx -c`, `--call=`, a path, `uvx --from x python`: no package on the server. Rest: V6-3 |
| U5b-3 | **partly; the fixes brought a new case** | 300 KB of `/*`: 0.9 s (was 6.7). 20,000 clients: 0.3 s. 300 KB of `import (`: 0.4 s (was 9.8). Rest: V6-1 (new), V6-4 |
| U5b-4 | fixed | `with_options`, `copy`, `withOptions`, `c.base_url =`: `unresolved`. Rest is low: V6-7 |
| U5b-5 | fixed | `BUN_CONFIG_REGISTRY`, `PATH`: not pinned, with a note; `cwd`: a note. `envFile` by reading only |
| U5b-6 | fixed | Key after `=` in a version and in a `@langchain/` name: in no field of the assets |
| U5b-7 | fixed | C# `new(...)`, renamed imports, notebook, YAML lines with `'` and `--` |
| U5b-8 | fixed where checked | Carriage return, password in an image, own transport, `mistralai`, UTF-16 with a mark. Not run: `gateway` scheme, UTF-16 without a mark |
| U5b-8, the two "not changed" | accepted | A path must name its place; the other is in `aegisq-report` |

## What the fixes broke

Only V6-1 was found. In about 80 call-site snippets no client that the previous version found was lost, and every changed route went to `unresolved`, except one name imported from two modules, where the new answer is the right one.

## What held

- Values of `env`, headers, URL user names, paths and queries, and other arguments, reached no output of the new library in about 30 cases.
- Usual files of Claude Code, Cursor, VS Code, Windsurf, Zed, opencode, Gemini, Copilot, Kiro and Roo are read. Codex TOML, Continue YAML and Amp give a warning.
- Per-user files: only the top-level and per-project servers of `.claude.json` were listed, and no project path was shown.
- `mcp.rs` stayed at 0.1 s for five shapes of 0.8 to 1 MB. JavaScript, Go, Java, C# and Rust shapes of about 1 MB took at most 1.3 s.

## Not checked

`--ai` through the new command line and its report formats; `gateway` with a host list; archives and images; Windows and macOS paths; whether each client loads each form; the fuzz targets; the full test suite.

## Lead's check
Run with a build that has every feature on, through `scan --ai`:
- V6-1 confirmed: 363 KB of `from openai import (a,` lines take 12.1 s, 0.7 s before. V6-4 confirmed: 460 KB takes 12.0 s, 11.7 s before.
- V6-2 confirmed: the server `projects` in `opencode.json` is not listed, no warning. V6-3 confirmed for `--entrypoint` and `--python`: `pinned: true`, no note.
AI discovery is an experimental feature that is off in the default build.
