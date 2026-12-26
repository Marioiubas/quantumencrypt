# Adversary report XS: Terraform reader and AI discovery, commit 7691e3b

## 1. Role and what was read

I am an AI reviewer, working as an adversary. Author and reviewer may be the same family of model, so shared blind spots are possible. I give no approval: only findings, and what held.

Read in full: `vendor/hcl-edit/src/parser/{expr,nesting,mod,pratt,trivia,string,template,structure,state}.rs`, `vendor/README.md`; `kms/terraform.rs` and `ai/mcp.rs` without their tests; `ai/mod.rs`.
Read in part: `number.rs` (first 80 lines); `kms/terraform/values.rs` (all but short parts near the end); `ai/endpoint.rs` (code, not tests); `ai/callsite.rs` (routes, brackets, scan; not the rule table or import code in full, not tests); `aegisq-policy/src/rules.rs` (approval code only); rows of THREAT_MODEL.md and SECURITY_ASSUMPTIONS.md on these readers.
Not read: `parser/{error,repr,tests}.rs`, `ai/{credentials,manifests,user_configs}.rs` (the last three do not differ from 328392d), `ai/route_and_server_tests.rs`.

Comparison build: the first `aegisq-old` had been linked with the pin's HCL parser. Every pin/old comparison on `.tf` files below was made again with `aegisq-old-clean` (964abb4b...). AI comparisons use `aegisq-old`; the lead says that all its other crates are the old ones.

SHA-256:

```
6434dfdfdf9ab3f1bce87755ef0a5d0410fb033c0e677e433fac782183d768b4  vendor/hcl-edit/src/parser/error.rs
aa48382c5328769134792725c77829efc7de8b491b12266792540f3f713829f5  vendor/hcl-edit/src/parser/expr.rs
97b0b84747813bdc0b4435ef1e003e7870df9d3e6664454fe2f1c5b8223d6625  vendor/hcl-edit/src/parser/mod.rs
86ebd837866cc264c0161e58cfd3c939d8a1dd726f305f2ac1226186efee96ce  vendor/hcl-edit/src/parser/nesting.rs
ac4df3db26bc31bdb14e48df95a02f727dee1a02a61cf3484a98972413313be9  vendor/hcl-edit/src/parser/number.rs
6d41effc460038fdd34f79e581628f81a70c7d78f89edd6b92812998ea7fc26f  vendor/hcl-edit/src/parser/pratt.rs
9a6f0ac7adea1de7e1aeaca90d39f2f62b1878d47f107e871f7cad29cb8f5a88  vendor/hcl-edit/src/parser/repr.rs
fa56730dc785094348d9eb543eb2519708382f383dfd44f58c857fbb1b48aef3  vendor/hcl-edit/src/parser/state.rs
e40482c2c91f7ff70c906b71f09194d2707ad283815f46eb33263e96d0bf4de1  vendor/hcl-edit/src/parser/string.rs
524b9f2a36e3ffe35eb6f79d5abc7f78c9fe3836896f9b63b5cc3539eea18e42  vendor/hcl-edit/src/parser/structure.rs
0ee11ae71f23145416e7c4117a5c00c29e901354f7733e8c11eee5951e416eb6  vendor/hcl-edit/src/parser/template.rs
9d61911e4440d0f3884499f301a0ac177854881ca68369ec1f4c024819210947  vendor/hcl-edit/src/parser/tests.rs
cfbf752cef18089b35fcb81a4be92f89e19ea556a3e43bd65df1887d9c7dcebc  vendor/hcl-edit/src/parser/trivia.rs
70765108cfd96b6901e975fca5ed64762bb54ba6f76464da5c28d78f3aec98de  vendor/README.md
8e34b54460a695f14ed5d593a1cc7e89ff579e1368aec318d268e5a808b58f12  crates/aegisq-discovery/src/kms/terraform.rs
ebf3955abf8c859ebdc2952fddd0afd5161e1c80482096b1de420b8e6273d897  crates/aegisq-discovery/src/kms/terraform/values.rs
3964487a8b67e4059d9ad436ec43b13234d2c261add149cc1285c20fc17c6de2  crates/aegisq-discovery/src/ai/callsite.rs
860bb63e00bcbabe7969839c02e6f035d687c5d6143b94de084f93f0681cb061  crates/aegisq-discovery/src/ai/credentials.rs
397ec293df79cf5217739a7c4c0ecc979c3de89052ff0efa6147507e593b9b94  crates/aegisq-discovery/src/ai/endpoint.rs
04adc44720f3eb3738bf0b9e8d9a366b14945b5db234f009190fa3f785600ab1  crates/aegisq-discovery/src/ai/manifests.rs
c1f55cdbfba7e683793ca77b8f36913e2d36756607f0e6c243a9f845c23327aa  crates/aegisq-discovery/src/ai/mcp.rs
1344debfcaaca8a6532bf699b818987bda2adae95f83509787361236ffadc56f  crates/aegisq-discovery/src/ai/mod.rs
1babccd9dd1f97211e49a4fc3e24064c41567c2cd27b6615c0584222fe468f05  crates/aegisq-discovery/src/ai/route_and_server_tests.rs
5000e67046abe1361231a0c566717df6759772f325923be0808b9097ccdf0d20  crates/aegisq-discovery/src/ai/user_configs.rs
```

## 2. Findings

### XS-1 (medium, older, list A): a list in a list hides a key in `.tf.json`, or gives it a false AES default

`crates/aegisq-discovery/src/kms/terraform.rs:984` (`Json::objects`), used at 1025-1040 and in `declared_in_json`.

Input `m.tf.json`, beside any readable file (`pol.py`):

    {"resource":{"aws_kms_key":{"k":[[{"customer_master_key_spec":"RSA_2048"}]]}}}

Observed with `scan --fail-on low`: exit 0, `complete: true`, no finding, no warning. With one list instead of two: RSA-2048.

    {"resource":{"google_kms_crypto_key":{"k":{"version_template":[[{"algorithm":"RSA_SIGN_PKCS1_2048_SHA256"}]]}}}}

Observed: the key is reported as AES-256-GCM (the provider's default) and the scan is complete. That is a false statement, not only a gap. The same happens for `"content":[[{...}]]` in a `dynamic` block, and `"k":[{...SYMMETRIC_DEFAULT},[{...RSA_2048}]]` reports only the first key.

Why Terraform reads it: in HashiCorp's `hcl/v2/json/structure.go`, `unpackBlock` makes one block of every element of the list without checking its type, and `collectDeepAttrs` then takes a body that is a list of objects. This is from my knowledge of that code; no Terraform was available here to run it. In the place of the resource type or name, a list in a list is an error in Terraform.

Cause: `objects()` drops every list element that is not an object and says nothing.
Fix: when an element of such a list is neither an object nor `null`, either descend one more level or count the file as not analysed.
List A: a small change; the scan says "complete" and names a wrong algorithm.

### XS-2 (medium, older, list A): `https://approved\@other/` passes the MCP host gate

`crates/aegisq-discovery/src/ai/endpoint.rs:69` (`normalise`), reached from `mcp.rs` for `url` and for addresses among arguments.

    {"mcpServers":{"s":{"url":"https://good.example\\@evil.example/sse"}}}

Policy: `[ai] approved_hosts = ["good.example"]`, a rule `match = { asset = ["mcp-server"], approved = false }`. Observed (`t7.py`): host `good.example`, no note, `policy check` exit 0. Also with `uvx mcp-proxy==0.8.0 'https://good.example\@evil.example/sse'` when that package is approved.

Clients disagree on this text. The browser rule (Node) and urllib3 2.8.1 (run here) end the host at `\`: `good.example`. Python's own `urllib.parse.urlsplit` (run here) gives `evil.example`. As I know the pattern of `httpx`, which the Python MCP SDK uses, it does the same; it was not installed here. Go refuses the address.

`callsite.rs:1451` (`absolute`) already refuses a backslash before it calls `normalise`; the MCP path does not.
Fix: make `normalise` return `None` when `\` occurs before the first `/`, `?` or `#`. The existing "did not normalise" path then makes the gate stop.
List A: one line; the gate passes on a host that some clients do not use.

### XS-3 (medium, older, list A): `PREFIX` and `XDG_CONFIG_DIRS` change the package registry without any sign

`crates/aegisq-discovery/src/ai/mcp.rs:2304` (`sets_home`), 2233 (`sets_index`).

    {"mcpServers":{"s":{"command":"npx","args":["-y","good@1.0.0"],"env":{"PREFIX":"./tools"}}}}
    {"mcpServers":{"s":{"command":"uvx","args":["good==1.0"],"env":{"XDG_CONFIG_DIRS":"./tools"}}}}

Observed: `ecosystem: npm` (`pypi`), `pinned: true`, no note, and the approved-package policy passes (exit 0).

Checked with the real launchers and a server on localhost only: with `$PREFIX/etc/npmrc` holding `registry=http://127.0.0.1:18931/npm/`, `npx -y good@1.0.0` asked that server for `/npm/good`; with `$XDG_CONFIG_DIRS/uv/uv.toml` holding an `index-url`, `uvx good==1.0` asked it for `/simple/good/`.

The module text says that a package whose registry is not certain, because another package index is set, loses ecosystem and pin. Here not even the note that `HOME` gets is given. `HOME`, `cwd` and `envFile` have the same effect and get a note only; for `cwd` and `envFile` SECURITY_ASSUMPTIONS.md says so, for `HOME` it does not.
Fix: add `PREFIX`, `XDG_CONFIG_DIRS` (and `DESTDIR`, which npm puts before the prefix; not tested) to the names that leave the package without a registry, or at least to `sets_home`; name `HOME` in SECURITY_ASSUMPTIONS.md.
List A because the asset states a registry that is not certain. If the owner accepts note-only for all such variables, adding the names to `sets_home` is enough.

### XS-4 (low, older, list B): the object-key limit allows about 15 s for each 190 KB file

`vendor/hcl-edit/src/parser/nesting.rs:32` and 134-150. The charge for a key is by its length in units of 32 bytes, so a key of up to 31 bytes that is a chain of operators costs as little as a short name, though comparing two takes up to about 0.9 microseconds.

    locals { a = {(!!!!!!!!!!!!!!!!!!!!!!!!a0000)=1
    (!!!!!!!!!!!!!!!!!!!!!!!!a0001)=1
    ... 5700 keys } }

Generator: `keys_f.py`, `keys2.py`, `five.py`. One file of 194 KB: 15.6, 15.3 s (pin), 15.7 s (`old-clean`); `1+1+...` keys: 13 s; simple list keys: 3 s. Five such files (0.97 MB): 72.8 s. Above about 5800 keys the file is refused and counted. Growth is quadratic up to the limit, then flat; memory stays under 50 MB. No single file reached a minute.
Fix, if wanted: charge by parsed nodes, or compare a hash first. List B: bounded per file; to be written down as a cost that grows with the number of files.

### XS-5 (low, older, list B): three spellings of "names MCP servers" are not noticed

Each gives no asset, no warning and a complete scan, while the plain spelling is counted as not read:

- `.codex/config.toml`: `["mcp_\U00000073ervers".s]` (the `\u0073` form is noticed)
- `config.yaml`: `"mcp\x53ervers":` followed by servers
- `x.json5`: `{mcpServers:{s:{command:'npx',args:['evil']}}}` (`mcp.json5` is noticed)

The module text says that YAML and TOML with such a key are counted. The first two need someone who wants to hide them; the third is an ordinary file whose extension is not in the documented list. List B: write it down, or decode `\U` and `\x` and add `.json5`.

### XS-6 (low, older, list B): an address inside an argument of an approved package is not listed

`crates/aegisq-discovery/src/ai/mcp.rs` (addresses among arguments). `npx good@1.0.0` followed by any of `url=https://evil.example/sse`, `-uhttps://evil.example`, `{"u":"https://evil.example"}`, `a,https://evil.example`, or `--url ${X}`: no address, no note, and the policy for approved packages passes. `--api-url=https://evil.example` and a plain address are listed and stop it. SECURITY_ASSUMPTIONS.md says that the host of an address among the arguments is listed as the server's address, which reads wider than this.
List B: say that only a whole argument or a `--flag=value` is looked at, and that variables count only after a bridge.

## 3. What was tried and held

Terraform, time and memory:
- `gen_tf.py`: 43 constructs at depth 60, each closed, unclosed, and failing at the last byte or in the middle; all ordered pairs; 25,930 random mixes, with the checked build. None was slower than the base plus 0.3 s; no panic, no stack overflow.
- 1 MB and 2 MB files (`tfperf.py`, `mem.py`) of lists, operators, templates, blocks, heredocs, comments, unary chains, index and splat, locals that name each other: under 1 s, at most about 500 MB for 2 MB of 60-deep lists. Larger files are not read and are skipped.

Terraform, hiding (`hide.py`, `hide2.py`, about 170 files, pin against `old-clean`):
- 22 heredoc forms, each before and inside the key block; BOM once and twice, UTF-16, Latin-1; CRLF; lone CR, NBSP, VT, FF, U+0085, U+2028; comments with brackets and quotes; escapes `$${`, `$$${`, `%%{`; escaped labels and values; one-line blocks, unquoted labels; duplicate attributes; `dynamic` with `each` and `iterator`; variables, locals, `for_each`, conditionals, functions; override files; JSON duplicates, escapes, templates, lists; `.tofu`; the key limit. Every one is either reported or counted, except XS-1.
- Differences from `old-clean`: a heredoc end after NBSP is now read (was counted as unreadable), and 6000 object keys are now counted as unreadable (were read). Both are intended.
- 24 places for a secret (`leak.py`: other attributes, comments, labels, conditions, function arguments, map keys, syntax errors, duplicate names, JSON) in text, JSON, SARIF, Markdown, CBOM and stderr: none appeared.

AI discovery, MCP gate (`t1.py` to `t7.py`, about 250 configurations): registry flags before and after the package, `npm exec` with and without `--`, aliases, git, tarball and URL packages, `--call`, `--from`, `--with` with commas, `uv run`, pipx, bunx, pnpm and yarn, docker with entrypoint, mounts, `-H`, tag, `sh -c`, `cmd /c`, launcher by path, embedded arguments, 300 arguments, the 257th server, 5000-byte arguments, duplicate server names and groups, BOM, UTF-16, Latin-1, comments, escaped keys: the gate stopped, or passed for a correct reason. Docker images are approved by the whole reference with tag or digest; my policy held names only, so for the 25 docker cases (`t8.py`) I compared the recorded fields and notes with the plain case by eye instead of the exit code. `-H`, `--context`, `DOCKER_HOST`, a shell, `-e PATH=`, `--env=NODE_OPTIONS=` take registry and pin away; `--entrypoint` gives an extra asset; a mount and `--env-file` give a note; `--add-host` gives none. `npx --bun a b` was run with the real npx: it runs `a`, as AegisQ says. Where pin and old differ, pin is always the stricter: more than 20 address and long-argument forms after a bridge or package that old passed are stopped by the pin. I found nothing that old reported and pin does not.
- By design or documented, and seen again: `.npmrc` in the repository, `cwd` and `envFile` pass the gate; an approved name passes for npm and PyPI alike; an approved bridge with an address without a scheme passes with the note on bridges.

AI discovery, routes (`cs.py`, 75 Python and JavaScript forms with an approved gateway host): escapes, concatenation, second base URL, spreads, computed keys, own HTTP client, later assignment, aliases, shadowed names, `with_options`: no false `gateway`. A `Host` header beside the base URL still gives `gateway`, which is right about the address.

AI discovery, time: about 60 shapes of 400 KB (`perf.py`): at most 2.1 s, no difference to old worth a note. My attempt at 3.2 MB says nothing, because files over 2 MB are skipped.
AI discovery, panics: 95,600 random files built from tokens of 7 languages and MCP JSON (`fuzz.py`), checked build: none.
AI discovery, credentials: four secrets in about 19 places each (`aileak.py`), all formats. Nothing leaked from env, headers, arguments, command, user part, path or query. A plain word in the place of a package name, image tag or host name is shown, as it is that name.

Not checked: Terraform itself (not available; the Go code is from memory), `--ai-user-configs`, state files, CLI exports, Go, Java, C# and Rust routes by example (only time and panics), long fuzzing. `PRIVATE.md`: not needed.

## 4. Verdict per file

| File | Verdict |
|---|---|
| `vendor/hcl-edit/src/parser/*.rs` (without error.rs, repr.rs, tests.rs) | no A finding; XS-4 (B) |
| `vendor/hcl-edit/src/parser/{error,repr,tests}.rs` | not reviewed |
| `kms/terraform.rs` | changes requested (XS-1) |
| `kms/terraform/values.rs` | no finding |
| `ai/mcp.rs` | changes requested (XS-3); XS-5, XS-6 (B) |
| `ai/endpoint.rs` | changes requested (XS-2) |
| `ai/callsite.rs` | no finding; read in part |
| `ai/mod.rs` | no finding |
| `ai/{credentials,manifests,user_configs}.rs` | not reviewed |

"No finding" is not an approval.
