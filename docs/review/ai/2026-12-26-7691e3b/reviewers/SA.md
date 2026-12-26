# Review SA: AI discovery; source rules and scan driver (pin 7691e3b, compared with 328392d)

## 1. Role and what was read

I am an AI reviewer. The author of the code and I may be the same family of model, so this is not evidence of independence in that sense. I did not read earlier reviews, other reviewers' folders or commit messages (the unit package that the brief names lists commit titles; I saw those and used none).

| File | SHA-256 | Read |
|---|---|---|
| crates/aegisq-discovery/src/ai/mcp.rs (gated) | c1f55cdbfba7e683793ca77b8f36913e2d36756607f0e6c243a9f845c23327aa | all changes; launchers, addresses, `scan_as`, `server_assets` in full; key index, group search, visitors and tests not |
| crates/aegisq-discovery/src/ai/callsite.rs (gated) | 3964487a8b67e4059d9ad436ec43b13234d2c261add149cc1285c20fc17c6de2 | all changes in full with their callers; rule tables, rebinding and import code only through tests |
| crates/aegisq-discovery/src/ai/endpoint.rs | 397ec293df79cf5217739a7c4c0ecc979c3de89052ff0efa6147507e593b9b94 | all changes, `normalise`; host table not |
| crates/aegisq-discovery/src/ai/mod.rs | 1344debfcaaca8a6532bf699b818987bda2adae95f83509787361236ffadc56f | all changes |
| crates/aegisq-discovery/src/lib.rs | 61ae1cb1809a87f6f1bb924bd390b5ef876be797411585ab9770fb410b51af86 | all changes, the scan driver and guards in full |
| crates/aegisq-discovery/src/source.rs | 432fd59846a4563e98609cbc161d3e1c1e043437a1e9f4166becd467bfb852b2 | all changes, `scan_source_full`; rule tables not |
| crates/aegisq-discovery/src/source/lexical.rs | a0b7566bcbe33f05db0c7bc4c675beeb5a0b4807e10912457382d0a4bddf39bc | all changes, joining of lines in full; `tight`, `normalise`, `Comments` not |
| crates/aegisq-discovery/src/source/imports.rs | e9876894033d492e7b652738bbe51bb6b0db10c053877eef22224c9c46af71f0 | in full, without the tests |
| crates/aegisq-discovery/src/source/dynamic.rs | 2ed6d772791f11bf465f02ca70b6d08a0ff5e2945d7bb9ac44ab6359fac4c3f1 | the change (a tick, one argument) |
| crates/aegisq-core/src/clock.rs | cac7a037bd8a2981b659b092a451efcda518e97c0de7a6cf4481912c56b62f0d | in full |

## 2. Findings

### SA-1, medium, older, list A: a bridge's unread address still passes the gate behind `--flag=value`, a flag without a value, or a second `-p`

`ai/mcp.rs`, `argument_addresses` (`before`, `no_address`) and `server_assets` (`let bridge = l.package…`).

docs/POLICY.md says that an address that could not be read "is never approved", and the module says that after a bridge a variable that may stand for one gives an asset without package or address. Beside a file `zz.py` (`x = 1`, so that something is analysed), `mcp.json`:

```json
{"mcpServers":{"s":{"command":"uvx","args":["mcp-proxy==1.0.0","--transport=streamablehttp","${input:url}"]}}}
```

Rule file: `approved_mcp_servers = ["mcp-proxy","mcp-remote","good"]`, one rule `match = { asset = ["mcp-server"], approved = false }`.
`aegisq scan DIR --ai --json r.json; aegisq policy check --policy pol.toml r.json`

Observed, pin and old: scan complete, one asset (`mcp-proxy` 1.0.0, pinned), no note about the address, `policy check` exits 0. The same for:

- `uvx mcp-proxy==1.0.0 --pass-environment ${input:url}`
- `npx mcp-remote@1.0.0 --port=3334 ${URL}` and `… --header=X:1 $URL`
- `npx -p good@1.0.0 -p mcp-remote@1.0.0 mcp-remote $URL`

With `args` `["mcp-proxy==1.0.0","${input:url}"]` or `--port 8080 ${input:url}` the pin adds the second asset and the check exits 1 (old: 0). So the new rule works for the plain form only.

Cause: (a) the flag of an argument is the whole argument before it, so `--transport=streamablehttp` ("port" is in "transport"), `--port=3334` and `--pass-environment` ("env") count as flags whose value follows. (b) Whether a server is a bridge is asked of the first package only, not of the others in `l.more`.

Suggested fix: an argument with `=` has its value already, so the next one is a positional. For a flag whose name matches by a word only, let a value that is nothing but a variable count unless the flag is known to take a value. Ask for the bridge among all packages. In the same place: an argument of a bridge that is not a string (`["mcp-remote@1.0.0", {"url": "https://evil.example"}]`) passes too; clients should refuse such a file, so that part alone would be low.

List A because a gate passes where the documentation says that it never does, and the cause is in a rule this pin added. It is outside the 1.0 contract and has no bearing on what the fuzz targets run; whoever decides to move it to B must correct POLICY.md and the module text.

### SA-2, low, new since 328392d, list B: a Python alias written in two Unicode forms is lost and the scan says complete

`source/imports.rs`, `identifier`, `add_name`, `add_alias`, `has_other_form`.

```python
from hashlib import md5 as café     # é is U+00E9
café(b'x')                          # e followed by U+0301
```

Python (NFKC) runs MD5. Pin: no finding, complete. Old: no finding, but incomplete ("not every imported name was followed"). The same with Hangul letters against syllables and with U+F900 against U+8C48, with and without syntax analysis. When both are written alike the name is now found, which is the gain of the change.

Cause: names outside ASCII are followed now, by their bytes. `has_other_form` only covers characters with an ASCII form. Fix: normalise both sides (NFKC) for Python, or keep counting a file in which a non-ASCII alias has no use and other non-ASCII names occur. B: it needs one file with two forms of one name.

### SA-3, low, older, list B: letters of another form in a use, not in an import, are read as other names

`source/imports.rs` (text "a name that Python reads as another one: the file counts as not fully analysed"), `ai/callsite.rs`.

- `import hashlib` / `hashlib.ｍd5(b'x')` (U+FF4D): no finding, complete.
- `OpenAI(ｂase_url='https://evil.example')` (U+FF42): reported with route `default-provider`, complete. Python passes `base_url`, so this route is not true. A key with a backslash escape is already treated as unresolved.

Pin and old alike. Only someone who hides a call writes this, and the AI rules say that they cannot prevent bypass. Write it down, or let such a character in a Python name count the file (and make the route unresolved).

### SA-4, low, older, list B, not in my files: the password of `mysqli_connect` is shown

Cause in `core/src/untrusted.rs`; for the reviewer of that unit. `mysqli_connect('h','u','tigerlilyhorse77'), hash(` on the line before `'md5', $x)` (PHP) gives evidence with the password, in pin and old. The joining of lines does not cause it; `'password' => …`, `setPassword(…)` and the like were masked in all cases (section 3).

### SA-5, info, list B

- When the clock runs out in the reading of an archive itself, what was found in members that had been read is dropped with it. It is counted and the warning names the archive. Nothing realistic came near 120 seconds.
- `clock::extend` has no caller outside its tests.

## 3. What was tried and held

- **Clock and state.** A copy of the pin in which the N-th `tick` ends the clock (`inject.patch`, `inj.py`), over a tree with two Python files, a notebook, an MCP file, a zip with a zip in it and a tar.gz, for every one of its 230 ticks. Each time exactly one file or member was given up, `skipped_unreadable` rose by one, the scan was incomplete, one warning named the right path, and every other file and member kept all findings and AI assets. AI rules that were stopped lost only the AI assets. No tick ran without a clock.
- **Joining of lines.** 85 rounds in eight languages without syntax analysis, calls wrapped at random after brackets, commas and dots, with comments, blank lines and long lines, inside a call of up to more than 100 lines: no call missed (`fz.py`). Old missed one in 10 rounds.
- **Real source.** 6,000 files of installed Python, Go, Ruby, JavaScript, C and other libraries: the same findings and warnings in pin and old, with syntax (7,006) and without (7,228) (`corp.py`).
- **Secrets in joined excerpts.** 36,000 generated files, about 72,000 findings over both programs, secrets beside weak calls at the cut points, also where a text is joined again in the middle of a call: no secret in a report except SA-4 (`sec.py`).
- **Names in every script** in JavaScript, Go, Kotlin, C#, Rust and Python aliases are followed.
- **Time.** 17 shapes for source rules and 20 for the AI rules, each at two sizes up to 1 MB: none grows faster than linearly and none took 4 s. The long YAML line that took old 15 s takes 0.1 s.
- **Budget for nested calls.** Every shape that reached it still listed each call, the last ones `unresolved`, gave a warning and made the scan incomplete; old said complete.
- **Routes.** 3,000 generated constructor calls: 22 differ from old, those I looked at all from `default-provider` to `unresolved` behind a gap of 300 spaces. No new resolved route.
- **MCP.** `env` as list or text, over-long or too many arguments, an address as a list, over-long, with one slash or a tab, `--registry` after the package, `cmd /c`: none is approved or pinned any more. Credentials in arguments, `env`, headers, addresses, paths and server names reached no output (one test word that I had used as the *name* of a variable was shown, as documented).
- **Checked build.** 6,000 files of random pieces, with and without syntax: no fault (`ck.py`).

Not checked: `experimental-helpers`, per-user configurations, container images, a real run of 120 seconds, the grammar rule tables, TOML and YAML servers on one line (a documented limit).

## 4. Verdict

| File | Verdict |
|---|---|
| ai/mcp.rs (gated) | **changes requested** (SA-1) |
| ai/callsite.rs (gated) | **approve** (SA-3 is list B) |
| ai/endpoint.rs | no fault found |
| ai/mod.rs | no fault found |
| lib.rs | no fault found (SA-5 is a remark) |
| source.rs | no fault found |
| source/lexical.rs | no fault found |
| source/imports.rs | SA-2, SA-3 (low, list B) |
| source/dynamic.rs | no fault found |
| core/src/clock.rs | no fault found (SA-5 is a remark) |
