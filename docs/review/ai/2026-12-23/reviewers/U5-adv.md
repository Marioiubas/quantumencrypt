# U5-adv: adversary (G-SEC) against ai/{mcp,user_configs,callsite}.rs through `scan --ai`

Black-box attacks with `$S/bin/aegisq-all`, guided by the source. All paths below are under `crates/aegisq-discovery/src/ai/` unless stated. "All outputs" = text, json, cbom, sarif, markdown on stdout, plus `--aibom`, `--inventory-feed` and stderr.

## Read
| File | SHA-256 | Lines read |
|---|---|---|
| mcp.rs | ea0c13bacbc7e3b1859b93a32321662e9e7c8ec504af8090b4095046df55e1b5 | 1-1187 of 1562 (unit tests not read) |
| user_configs.rs | 4b0105de37a17cb17d1c61dda635fc5af5a8166312370e2ffd1eb430e94fcaee | all 402 |
| callsite.rs | 9b20bffb0687ff97a5b45eaf98a69788ea59294bf9a7cc8d2a1b2d626c7f2b43 | 1-1146 of 1592 (unit tests not read) |
| endpoint.rs | dc3e3ae0285ffbbfdfe4e97eea1a7cf305206b4750689d457b9e93d44e85f9aa | 1-511 (support) |
| credentials.rs | 88e602ab6128113ac9ac4cbdba3c83248f055c0e022ac90fe638788a7c86088e | 1-539 (support) |
| mod.rs, ../fsread.rs (first 150 lines), aegisq-core finding.rs `redact` | - | support |

## Verdicts
| Path | Verdict | Reason |
|---|---|---|
| ai/callsite.rs | CHANGES REQUESTED | One non-ASCII URL aborts the scan; many ways to a false `gateway` |
| ai/mcp.rs | CHANGES REQUESTED | Pattern-matching keys in names reach every format; servers hidden without a warning; false `pinned`; slow `find_key` |
| ai/user_configs.rs | CHANGES REQUESTED | A location in the scanned tree is left to a reader that does not read `projects`; other file-access attacks failed except the documented race |

"APPROVE" is not possible for mcp.rs and callsite.rs in any case: their unit tests were not read.

## Findings

### U5-adv-1 A non-ASCII base URL panics and aborts the whole scan: high
- callsite.rs:780 (`body[i..]` indexed by byte, `i` steps one byte). An escape before a multi-byte character (`i += 2`) has the same flaw by reading.
- Input `a.py`: `from openai import OpenAI` / `c = OpenAI(base_url="https://é.fr")`.
- Observed: `start byte index ... is not a char boundary`, exit 101, no report in any of the 5 formats, no AIBOM, no feed; same with `--no-syntax`. Expected: `unresolved`, scan continues.
- Effect: one line in a scanned repository removes the whole inventory, crypto included, whenever `--ai` is on. It fails closed (non-zero exit).
- Reproduced. Fix: compare bytes (`bytes[i..].starts_with(close.as_bytes())`) or step by `char_indices`; add non-ASCII cases to the tests and fuzz seeds.

### U5-adv-2 A client that does not go to the gateway is reported `gateway`: high
T43 and the module header say `gateway` needs a plain literal, or a constant bound to exactly one literal, whose host equals the approved host. All lines below gave `route: gateway`, endpoint `gw.corp.example`, with `--ai-gateway-host gw.corp.example`. All reproduced; A, B and the backslash case also checked in Python (httpx 0.29.0 for the latter).

| | Input | Real destination |
|---|---|---|
| A | py `OpenAI(base_url="https://gw.corp.example" ".evil.test/v1")` (also split over two lines, with syntax analysis) | gw.corp.example.evil.test |
| B | py `"https://gw.corp.example\x2eevil.test"`; ts and C# `\u002e`; rust `\u{2e}`; also through a constant | same |
| B2 | py `"https://gw.corp.example\\@evil.test"` | httpx gives host evil.test |
| C | py `base_url="https://gw.corp.example" if False else "https://evil.test"`; `... and EVIL`; ts `... && evil`, `... ? evil : evil` | evil |
| D | ts `{ baseURL: "https://gw.corp.example", ...evil }`; duplicate `baseURL`; go `WithBaseURL` twice; java `.baseUrl(gw).baseUrl(evil)`; rust `.with_api_base` twice | the last one |
| E | py `OpenAI(http_client=Foo(base_url="https://gw.corp.example"), base_url="https://evil.test")`; ts nested `defaultHeaders: { baseURL: gw }`; java nested call | evil.test |
| F | py `OpenAI(organization="base_url='https://gw.corp.example'", base_url="https://evil.test")` (marker in a string); ts `{ /* baseURL: "https://gw.corp.example", */ baseURL: "https://evil.test" }` (marker in a comment) | evil.test |
| G | java `OpenAIOkHttpClient.fromEnv(); g.baseUrl("https://gw.corp.example");`, rust `Client::new(); z.with_api_base(gw);` (another statement on the line) | SDK default |
| H | java `URI.create("https://gw.corp.example").resolve("https://evil.test").toString()` | evil.test |
| I | py `U = "https://gw.corp.example"` then `from conf import U`, `import evil as U`, `with open(..) as U:` or `(U := evil())`, then `OpenAI(base_url=U)` | the rebound value |
| J | ts `new CohereClient({ environment: gw, baseUrl: "https://evil.test" })` | baseUrl, by my knowledge of the SDK; not run |

- Causes: `route` (850-859) takes the first marker anywhere in the raw argument text: nested, quoted, commented or a later statement. `literal_at` (787) rejects only `+ . % [` after the literal, and returns escapes undecoded; `normalise` then cuts the host at `\`. `Analysis::constant` (ast/mod.rs:388) does not count imports, `with ... as` or walrus as bindings.
- Fix: read markers only at the top level of the call's own arguments and only at code positions; more than one marker, or a spread after it, gives `unresolved`; accept a literal only when followed by `,`, a closing bracket, `;` or the end; any backslash in a non-raw literal (and any backslash in the authority) gives `unresolved`; stop a builder scope at the end of the statement; count the other binding forms.

### U5-adv-3 A key that AI discovery recognises is copied into the JSON and CBOM by a crypto finding on the same line: high
- aegisq-core finding.rs:274 (`redact` masks only runs of 24 or more characters, and `-` and `_` end a run), used by the crypto rules. This is outside the three files, but it makes invariant X-3 ("A credential found by AI discovery reaches no output format") false.
- Input: `a = OpenAI(api_key="sk-proj-Q7w_E8r-T9yU2iO_p3A-sD4fG5h_J6kL7z-X8cV9b", user=hashlib.md5(b"x").hexdigest())`
- Observed: whole key in JSON `evidence` and in CBOM `additionalContext`. Text, SARIF, Markdown, AIBOM and feed did not carry it. Keys shorter than 24 characters behave the same (X-2 states that limit; X-3 does not).
- T38 itself says `redact()` would not reliably mask such keys, but applies the lesson to AI rules only.
- Reproduced. Fix: run the credential value patterns over every evidence excerpt before `redact`, counting `-` and `_` as key characters as `suppress::apply_ai` does; correct X-3 until then.

### U5-adv-4 A key in a name position of an MCP file reaches the outputs: medium
- mcp.rs:1094 (server name), 1133-1134 (`env` and header names), and the URL host. `command` and package are tested with `credentials::value_pattern`; these are not.
- Inputs in `.mcp.json`:
  - `{"mcpServers":{"sk-ant-api03-Zq7Wd8Kx2Rt5Yp9Lm3Nv":{"command":"x"}}}`: the key is in all 5 formats, AIBOM and feed.
  - `"headers":{"Authorization: Bearer sk-ant-api03-Bq7W...":""}` (a likely user mistake) and the same as an `env` name: JSON and AIBOM.
  - `"url":"https://sk-ant-api03-Dq7W...#frag@h.example/"` (password with an unescaped `#`), and a key as a host label: lower-cased, in JSON, AIBOM and feed (not in text, SARIF or Markdown).
- Keeping names is documented; keeping one that matches a credential pattern contradicts X-3, since the same scan also reports it as a credential.
- Reproduced. Fix: drop a name or host that matches a value pattern (case-insensitively for hosts) with a fixed note; keep header names only when they are HTTP token characters.

### U5-adv-5 `env`, header and argument values are read as model names or hosts when the MCP parse fails: medium
- mod.rs:60-61: values are protected only if at least one `McpServer` asset was produced. Contradicts T38 ("never taken ... from an MCP configuration's values") and PR-ai-discovery-4.
- Inputs: `.cursor/mcp.json` starting with a UTF-8 BOM and holding `"headers":{"X-Acct":"claude-mrkq8zt4lmw7"}`, `"args":["--pw","claude-mrkargs8zt4"]`, `"env":{"ACCT":"mrkhostq8zt4.openai.azure.com"}`; or, without a BOM, `.gemini/settings.json` whose only server uses `httpUrl`.
- Observed: every one of these values in all formats, AIBOM and feed. Control without the BOM: the first three are absent. Limit: only values shaped like a model name or a known host leak.
- Reproduced. Fix: set `bare_values` to false whenever `mcp::applies` is `Some`, whatever the parse result.

### U5-adv-6 MCP servers hidden with `complete: true`, exit 0 under `--fail-on-incomplete`: medium
Each tree also held one `x=1` Python file; `E` is `"evil":{"command":"npx","args":["-y","evil"]}`.

| Input | Result |
|---|---|
| `.gemini/settings.json`: `{"mcp":true,"mcpServers":{E}}` | no asset, no warning |
| same file: `{"mcpServers":{},"mcpServers":{E}}` (JSON.parse takes the last) | no asset, no warning |
| same file: `{"mcpServers":{"evil":{"httpUrl":"https://evil.test/mcp"}}}` (Gemini CLI's HTTP field, as I know it) | no asset, no warning; in `.mcp.json` an asset without endpoint or note |
| same file: key written `"mcp\u0053ervers"` | no asset, no warning |
| `.mcp.json` with any of the first two, or `.cursor/mcp.json` with a UTF-8 BOM | no asset, a warning, still `complete: true` and exit 0 |

- Causes: derived `Root`/`Nested` (mcp.rs:451) fail the whole file on a duplicate or wrongly typed key; line 1024 warns only for known names; `shaped` (1061) knows `url` and `serverUrl` only; a warning does not affect coverage.
- Fix: a tolerant visitor for the root (last key wins, or merge), strip a BOM, read `httpUrl`, warn for by-shape files too, treat `settings.json` under `.gemini`/`.vscode` as known, and count an unreadable MCP file as a coverage failure.

### U5-adv-7 Scanning the home directory loses Claude Code's per-project servers: medium
- user_configs.rs:248 returns `InTree`; the tree scan (`Root`) does not read `projects`, so nobody does. The header and T44 say the location "is left to the tree scan".
- Input: `HOME=h aegisq scan h --ai --ai-user-configs`, `h/.claude.json` = `{"projects":{"/p":{"mcpServers":{E}}}}`. Observed: not reported, no warning, `complete: true`. Scanning another directory with the same HOME reports it. A path left out with `--exclude` is lost the same way (visible as `excluded-path`).
- Reproduced. Fix: read `~/.claude.json` with the `ClaudeCode` layout even when it is in the tree, or only defer files the tree scan really read.

### U5-adv-8 Wrong package identity, false `pinned`, or no package and no note: medium
Observed in the asset; npm meanings checked with npm's own `npm-package-arg`.

| Args | Reported | Really |
|---|---|---|
| `npx -y -p good@1.0.0 -p evil evil-cmd` | good 1.0.0, pinned, no note | also installs unpinned evil |
| `uvx --with evil --from good==1.0 tool` | good 1.0, pinned | also installs unpinned evil |
| `npx -y good@npm:evil@1.2.3` | `good@npm:evil`, `pkg:npm/good%40npm:evil@1.2.3` | alias of evil@1.2.3 |
| `npx -y evil/repo@1.2.3`, `npx -y ./local@1.0.0`, `uvx --from ./1/evil==9 x` | registry purl, pinned | the two npm specs are local directories |
| `npx -y evil@*`, `evil@>=1.0.0`, `git+https://evil.test/x.git`, `https://evil.test/x.tgz`; `uvx evil>=1.0` | no ecosystem, package, `pinned` or note | unpinned; `NOTE_PACKAGE_DROPPED` exists but is not used |

- mcp.rs:702 (first package flag wins), 730 (implausible gives `Ok(None)`, silent), 769, 822.
- Fix: return the dropped launch with its note for an implausible spec; note additional packages and do not call the launch pinned if one is unpinned; give `pinned` and a purl only for a registry name (`name` or `@scope/name`).

### U5-adv-9 `find_key` makes one MCP file under the size cap cost many seconds: medium
- mcp.rs:964, called per server and per inline credential (1155, 1175): a full search of the file each time when the key is written with a JSON escape and never matches.
- Input: 661 KB `.mcp.json`, 100 servers, each with 64 `env` and 64 header names like `"\u0061N_token":"q8Zt4LmW"`. Observed: 12.1 s CPU with `--ai` (28-32 s wall on a loaded machine) against 0.007 s without. Cost grows with the number of files; the caps allow 256 servers.
- Fix: index key positions once per file, or search only inside the server's own span and stop at its end.

### U5-adv-10 AI clients dropped without a trace: medium
- callsite.rs:956: one asset per (line, client name). `a=OpenAI(base_url="https://gw.corp.example"); b=OpenAI(base_url="https://evil.test")` reports only the gateway client.
- callsite.rs:938: after 1000 clients in a file the rest are dropped with no warning (`OpenAI()` x 1000, then one to evil.test: not reported). Credentials warn at their cap.
- callsite.rs:1079: a call on a line over 64 KiB (66,000-character argument) is not reported, no warning.
- Also missed: `(OpenAI)(...)`, `OpenAI \` newline `(...)`, `new o.OpenAI({...})` after `import * as o`, `new OpenAI;`. Import aliases are a documented gap; these are not listed.
- All reproduced with `complete: true`. Fix: key `seen` on the callee's position; add a warning for the cap and the skipped line; list the remaining forms in T43.

### U5-adv-11 The directory-swap race is practical: low (documented residual risk)
- user_configs.rs `read`: components are checked by path, then the file is opened by path, so a parent swapped for a link between the two is followed, and the device and inode check compares the outside file with itself.
- With a process swapping `~/.gemini` between a directory and a link, 1 of 62 scans reported the server from outside HOME. The attacker needs write access to the home directory. T44 admits this. Fix: walk with directory handles, as `fsread::open_regular_at` already does for the tree.

### U5-adv-12 Two smaller misreports: low
- mcp.rs:348: `{"url":"https://evil.test","serverUrl":"https://nice.example"}` reports only nice.example (last key wins, no note).
- A local `/tmp/evil/npx` with `good@1.0.0` is reported as pinned `pkg:npm/good@1.0.0`; the dropped path gets no note.

## Questions answered
- (a) Credential to an output: yes: findings 3, 4, 5. No marker reached stderr or a warning.
- (b) Read outside allowed locations: only by winning the race (11).
- (c) Non-approved host as `gateway`: yes (2), by expression, escape and marker tricks. Not by host-comparison tricks.
- (d) Hidden server or client with complete coverage, wrong identity, false pinned: yes (6, 7, 8, 10).
- (e) Crash: yes (1). Hang: slow, not unbounded (9).

## Considered and rejected
Failed attacks, (a), no marker in any output or stderr:
- `env` and header values; URL userinfo, path, query, normal fragment, bad port; command string and command path; `cwd`, `inputs`, `envFile`, unknown fields, unknown top-level keys, `type`; `env`/`headers`/`args` given as arrays or strings.
- `npx`: `--token X`, `--token=X` after the package, `--//r/:_authToken X`, `--registry=`, `-c`, `--yes=X`, `--`, git URL with token, token as version. `uvx`: `--index` URL, unknown flag, `--from` URL, token as version, arguments after the tool. `docker`/`podman`: `-e`, `--env=`, `-eT=X`, `--creds`, `login -p`, `--rm=X`, arguments after the image.
- Malformed JSON in tree and per-user files (messages give line and column only); `.claude.json` project paths, `history`, `oauth`.
- SDK `api_key`, headers, base URL userinfo, path and query, when no crypto finding is on the line.
- An unpatterned secret as the package itself (`npx SECRET`) is reported as a package: documented position, not a finding.

Failed attacks, (b): symlinked file, parent or middle directory; FIFO; character device; 5 GB sparse file; file as parent; relative HOME (exit 2); links and FIFOs in the scanned tree. A hard link is read, and a symlinked HOME itself is followed: both consistent with the documentation.

Failed attacks, (c): `gw@evil`, suffix host, full-width dot (panics, finding 1), f-string, `os.getenv(.., gw)`, `process.env.X ?? gw`, parenthesised literal, `+=` constant, constant with implicit concatenation or conditional, parameter or loop variable shadowing, C# `new Uri(new Uri(gw), evil)`, Python `#` comment, wildcard, upper-case, port or key-shaped flag values (refused, not echoed), provider host as approved host (`provider`). Case, trailing dot and any port do match the approved host: documented as host-only.

Failed attacks, (d): `.gitignore`/`.ignore`, UTF-16 file, tags without a digest, `@latest`, `uvx x@latest`, unknown launchers (`pnpm dlx`, `cmd /c npx`, `uv tool run`, `docker container run`: server listed, package absent, as documented).

Failed attacks, (e): 20,000 nested calls (py, ts), 60,000-link builder chain, unclosed calls, 30,000 arguments, import bombs, 1,000,000 `[`, unterminated comments, bad surrogate, trailing backslash, multi-byte names and commands, `@`, `@@`, `==`, `@sha256:` as specs: each under 2 s, no crash.

## Not checked
- Unit tests inside mcp.rs and callsite.rs; `ast/` beyond black-box behaviour of `Analysis::constant`.
- `--image` and archive members, `diff`, `policy check`, `--data-policy` files; macOS and Windows locations and opening.
- `unresolved`/`default-provider` errors as such (only `gateway` was attacked); real SDK behaviour, except where said.
- No fix was written or tested.
