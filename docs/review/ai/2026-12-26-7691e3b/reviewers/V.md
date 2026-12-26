# Report V: were the findings of 2026-12-26-328392d fixed?

## 1. Role and what was read

I am an AI reviewer. Reviewer and author may be the same family of model. My task was to test the author's answer to the last review, not to read the whole code again. "Old" is 328392d, "pin" is 7691e3b.

**A correction to the old program.** `aegisq-old` was built with the pin's HCL parser. I repeated every comparison on `.tf` files with `aegisq-old-clean`. All `.tf` results below are from that build. Results on other file types are from `aegisq-old`; the `.tf.json` cases of X3-4 and V-1 were run with the clean build as well.

SHA-256 of the files in the pin, and how far I read them:

| File | SHA-256 | Read |
|---|---|---|
| core/src/untrusted.rs | 7b16637894bfbd57ac7270fa9e153d45d5ac169d1dc0e5d6b9d74450e3147329 | whole diff, header, parts |
| core/src/clock.rs | cac7a037bd8a2981b659b092a451efcda518e97c0de7a6cf4481912c56b62f0d | whole |
| core/src/algorithm/names.rs | 768aca4579067e28bb7299e81209f458200baf436bf1643f036f78756bb55c4b | whole diff |
| discovery/src/lib.rs | 61ae1cb1809a87f6f1bb924bd390b5ef876be797411585ab9770fb410b51af86 | clock and guard only |
| discovery/src/source.rs | 432fd59846a4563e98609cbc161d3e1c1e043437a1e9f4166becd467bfb852b2 | whole diff |
| discovery/src/source/lexical.rs | a0b7566bcbe33f05db0c7bc4c675beeb5a0b4807e10912457382d0a4bddf39bc | whole diff |
| discovery/src/source/dynamic.rs | 2ed6d772791f11bf465f02ca70b6d08a0ff5e2945d7bb9ac44ab6359fac4c3f1 | whole diff |
| discovery/src/source/imports.rs | e9876894033d492e7b652738bbe51bb6b0db10c053877eef22224c9c46af71f0 | whole diff |
| discovery/src/binary/elf_pe.rs | 3338f7b6720f778ce0890029b82ebd64237da2262e6c1a8f8b42d257dba0af86 | whole diff |
| discovery/src/binary/oci.rs | f90dcde705cb3c5c0726ea5ad796f11df03086cbab2d974b1e873f0e39e61a6b | whole diff |
| discovery/src/binary/names.rs | fac6f4a8e3b469b2e68e843b9f9d95672b991f5da26e381d9d861504b7149d2e | to about line 420 |
| discovery/src/binary/archive.rs | c12fad3b26d2929a04252e27dc0868a4ee7fe1fe93fb28699dffbafa0224d1fd | whole diff (comments only) |
| discovery/src/binary/limits.rs | ceaade839699272628806ca451732ca27fe09155ad7add9d5a99ac5c9634db85 | whole diff |
| discovery/src/kms/terraform.rs | 8e34b54460a695f14ed5d593a1cc7e89ff579e1368aec318d268e5a808b58f12 | diff, first 6,000 bytes |
| discovery/src/kms/terraform/values.rs | ebf3955abf8c859ebdc2952fddd0afd5161e1c80482096b1de420b8e6273d897 | parts; unchanged since old |
| discovery/src/ai/mcp.rs | c1f55cdbfba7e683793ca77b8f36913e2d36756607f0e6c243a9f845c23327aa | whole diff |
| discovery/src/ai/callsite.rs | 3964487a8b67e4059d9ad436ec43b13234d2c261add149cc1285c20fc17c6de2 | whole diff |
| discovery/src/ai/endpoint.rs | 397ec293df79cf5217739a7c4c0ecc979c3de89052ff0efa6147507e593b9b94 | whole diff |
| policy/src/beside.rs | 034b32160465486e68016c34397ea9ff03262022fb73c88075e958b652e5d65a | whole diff |
| report/src/cbom_in.rs | 6f3504f6f7ad5bf1eb9f18af19fe7540324cc224df6bc3c2273b0acaee4e29d9 | whole diff |
| report/src/diff.rs | 5d4c23e207d84276ac8f9a5eb3c15de708a513536d867e89c3bc4585c8e46f34 | whole diff |
| report/src/attest.rs | 23bc865529323aa8e353a50013c425ceff74e89122a3580902d27d5b06e794c5 | whole diff |
| probe/src/tls.rs | ff6f21cac66f9d6db685167eb059518191652e369f92867f2e7d051f232e2606 | diff, first 6,000 bytes |
| probe/src/legacy.rs | 6c0a764280566750a21c019909db9f51702b7f94b4bed4ecede7ae510bf21819 | whole diff |
| probe/src/lib.rs | 294f40fc406fa6e2ccf8e96d2a3cf0f2fdaa34421f72a3801bcdab50cfc761ca | whole diff |
| vendor/hcl-edit/src/parser/expr.rs | aa48382c5328769134792725c77829efc7de8b491b12266792540f3f713829f5 | not read; run only |

All regression tests that RESPONSE.md names exist in the files it says. I did not run them.

## 2. Findings

### V-1, high, older, list A: a zip of 57 KB holds a scan for over a minute (rest of U45A-5)

`discovery/src/kms/terraform/values.rs:752`, `Names::kept`; unchanged since old.

- **Input:** `main.tf.json`: `{"locals":{` then `"a":"${local.a}"` repeated to 2 MB, then `},"resource":{"aws_kms_key":{"k":{"key_spec":"${local.a}"}}}}`. In the archive each member also holds 22,000 random bytes as base64, so that it stays under the ratio limit of 100:1. Scripts: `tf5.py`, `tf4.py`.

| Input | old | pin |
|---|---|---|
| one file, 1,990,064 bytes | 32.6 s CPU (clean build) | 37.5 s CPU |
| zip with 2 such members, **57,086 bytes** | 69.9 s CPU (clean build) | **71.7 s CPU** |
| zip with 3 such members, 85,618 bytes | not run | 112.5 s |

The machine had free cores for the first two rows; time on the clock was the same as CPU time. The third was measured under other load.

- **Cause:** `nodes.iter().all(|n| n.text())` runs over all definitions of the name on every question, before anything is paid for. The next line pays 1. With n definitions that each name themselves this is n squared: 0.5 MB 1.1 s, 1 MB 8.8 s, 2 MB 32.8 s. Three stops with a debugger at 6, 9 and 12 seconds were all in `kept`. It is the class "a budget counts steps, not work" once more.
- **The clock does not help.** RESPONSE.md says of U45A-5 "the clock below is the bound". There is no `clock::tick()` in `kms/`, so nothing in the Terraform reader looks at the clock. Each member also has 120 seconds of its own. By the limits (512 MiB per scan) a larger archive multiplies this further; that is calculated, not run.
- **Also in HCL:** 990 KB of `locals { a="${local.a}" }` blocks take 7.7 s in the pin.
- **Fix:** find out once per name whether all its definitions are text, or pay for `nodes.len()` before looking; ask `open` first. Then a `tick()` in `Work::pay`, so that the clock covers this reader. Test: this input at two sizes with `assert_linear`.
- **Why list A:** a small file holds a scan for more than a minute, and a fuzz target that reaches the Terraform reader could meet it (not tried). The last review had it as low and B, with one file and 28 seconds. The archive, the missing price and the clock that does not apply are new facts.

### V-2, medium, older, list A: a command's secret in escaped quotes is still shown (rest of X1-1)

`core/src/untrusted.rs:2052` (`quoted_value`) and `:1706` (`command_values`): a quote is looked for at the value's first byte, and there stands a backslash.

- **Input** `a.py`: `os.system("curl -u \"a:tigerlily\" h"); h = hashlib.md5(x)`. **Observed:** `tigerlily` in the evidence, old and pin.
- The same in Java (`"curl -u \"admin:tigerlily\" https://h/" + DigestUtils.md5Hex(x)`), JavaScript and PHP, and for `mysql -p\"x\"`, `sshpass -p \"x\"`, `openssl enc -k \"x\"`, `-su \"x\"`, `--user=\"x\"`.
- **Refutation tried:** without the inner quotes, and for `-H \"..\"`, `--password=\"..\"` and `openssl passwd \"..\"`, it is masked. A finding must be on the same line.
- RESPONSE.md says the options are read "as the commands read them: ... attached values, quotes". The header lists no such exception.
- **Fix:** accept `\"` and `\'` as an opening quote, and end at the same escaped quote. It is the last part of a finding that was in list A.

### V-3, low, older, list B: functions with a secret name that are still not masked (rest of U1A-1)

`core/src/untrusted.rs:1305` (`named_getter`): the last word of the name must be a known word, and only what is returned directly counts.

- `function getPasswordAsync() { return crypto.createHash("md5").update("tigerlily").digest(); }` is shown in both; `getPassword` is masked in the pin. The same for `GetPasswordAsync` in C#, `getPasswordSync`, `fetchApiKeyAsync`, `getSecretKeySpec`.
- `func getPassword() []byte { h := md5.Sum([]byte("tigerlily")); return h[:] }` (Go; also JavaScript).
- `const getPassword = x => crypto.createHash("md5").update("tigerlily")`; also `({a}) =>` and `(a = {}) =>`.
- **Fix:** take `Async` and `Sync` off the end; name the rest in the header, whose rule 3 has no such exception.

### V-4, low, older, list B: a curve given by OID with a prefix passes the NIST pack (rest of X4-5)

`core/src/algorithm/names.rs:660` (`curve_alone`), `policy/src/beside.rs:71` (`as_in_a_name`).

`ECDSA` with `curve` = `1.2.840.10045.3.1.1` (P-192): old exit 0, pin 1. With `urn:oid:1.2.840.10045.3.1.1` or `OID.1.2.840.10045.3.1.1`: exit **0** in both. `docs/POLICY.md` says of the fields "An OID may be written with `urn:oid:`, `oid:` or `OID.` before it. The OID of a curve counts as ECDSA with that curve". **Fix:** take the prefix off in both functions, as `recognised.rs` does.

### V-5, low, older, list B: a smaller SHA-3 is called "improved" (rest of X4-4)

`report/src/diff.rs:731` (`strength`). CBOM component `SHA-3` with `parameterSetIdentifier` 512 changed to 256: `diff --fail-on-new low` exits 0, change "improved", old and pin. The same for 384 to 256 and for 512 removed. Cause: `SHA-3` alone is read as SHA3-256, and 512 beside it makes the status unknown. RESPONSE.md says `diff` "compares strength now, for every family it knows".

### V-6, low, older, list B: `context_servers` in YAML is silent

`discovery/src/ai/mcp.rs`. `c.yaml` with `context_servers:` / `  a:` / `    command: npx`, beside an `a.py`: no asset, `complete: true`, old and pin, in block form and on one line. `mcpServers`, `mcp_servers` and, in block form, `mcp` make the scan incomplete. The header calls `context_servers` one of the certain keys and says that "YAML and TOML with such a key" is counted; the limit it names covers `mcp` and `servers` on one line only. **Fix:** add the key, or name it.

### V-7, low, list B: texts that are still wrong

RESPONSE.md says the limits of list B are "not hidden by a claim that is false". That is not so for these:

- **CB-2:** POLICY.md: a report "whose summary counts other numbers of findings than it lists gets a warning". Run in the pin: an unchanged report with one `aegisq:ignore` gets the warning; the same report without its RSA-1024 finding gets none, and `diff --fail-on-new low` exits 0.
- **CA-4, X4-8:** `docs/design/signing.md` step 8 says a repeated key is refused. `[1, 1e999, {"b":1,"b":2}]`, and the lines `1` and `{"b":1,"b":2}`, verify with exit 0 in the pin.
- **THREAT_MODEL T2 (new text):** "the comment of `untrusted.rs` lists the other forms". It does not list arrays in C (U1A-4), a literal that goes on after a backslash (U1B-3), or V-2 and V-3.
- **THREAT_MODEL T13 (new text, U6A-3):** "about nine" connections for `tls`, and one more per version for a server with TLS 1.0 or 1.1 only. Measured: an ordinary server with one certificate gets 10 with one modern version and **11** with TLS 1.2 and 1.3. T34 and ALLOWLIST.md have it right.
- **The clock** for U45A-5: see V-1.

### V-8, low, older, list B: other forms of X1-3, X1-4 and X1-5 that are shown

- X1-3: `match password {"x" => ..}` in Rust, `switch`/`case`, `["x"].includes(password)`, `Set.of("x").contains(password)`, `in_array($password, ["x"])`, `expect(password).toMatch("x")`.
- X1-4: `PWD = {x};` with spaces; `CONNECT TO a IDENTIFIED BY x USING 'y'`.
- X1-5: comment lines with an empty line between them, and a block comment over two lines.

### V-9, info, older, list B

- Python: a name imported in composed and used in decomposed Unicode form (`größe`) is silent and complete, although U2A-3 says that a name Python reads as another makes the scan incomplete.
- MCP: an approved `supergateway --stdio "npx -y evil"` passes the gate, with a note only. The fix of U45A-2 is about addresses, so this is beside it.

## 3. The old findings

"Run" means the original input was run with old and pin. Forms are examples of what I tried.

| Old ID | Original run: old, pin | Other forms tried | Result |
|---|---|---|---|
| U3A-1 | yes: 39 s, 0.05 s | verdef, 32 bit, big-endian, 60 MB, 200 ELFs in a zip, DT_NEEDED | **fixed** |
| X3-1 | yes: 34.8 s, 0.54 s | Go, 7 shapes and languages, 20 to 60 times the size | **fixed** |
| U45A-1 | yes: over 40 s, 1.7 s | 100 files | **fixed** |
| U3B-1 | yes: 21 s, 0.6 s | hard links, 60,000 links, links to layers, plain tar, three images in a zip | **fixed** |
| X2-1 | yes: over 60 s, 0.03 s | zeros, zip, text, gzip, real layer, OCI layout, many manifests | **fixed** |
| U45A-7 | yes: 7 to 10 s, 0.2 s at most | JSON, TOML, env, properties, rb, php, ini, xml | **fixed** |
| U2A-1 | yes: silent, found | 5 more | **fixed** |
| U2A-2 | yes: silent, found | nested calls, other languages | **fixed**; the rest (own arguments over 16 lines) is described truly |
| U89A-1 = X4-3 | yes: exit 0, 1 | PS256, DH and EC keys, certificates, waivers | **fixed** |
| X4-2 | yes: 0, 1 | 15 spellings with 8 sizes | **fixed** |
| X4-5 | yes: 0, 1 | OIDs of DH, DSA, curves; ElGamal | **partly**, V-4 |
| X4-4 = U89A-3 | yes: 0, 1 | all pairs of curves, key sizes, SLH-DSA, ML-KEM, SHA-2 | **partly**, V-5 (SHA-3 only) |
| U45A-2 | yes: gate 0, 1 | about 30 spellings and launchers | **fixed** |
| U1A-1 = U1B-2 = X1-2 | yes, 12: shown, masked | other languages, names, bodies | **partly**, V-3 |
| X1-1 = U1A-3 = U1B-1 | yes, 14: shown, masked | other options, quotes, languages | **partly**, V-2 |
| U9B-1, -2, -3 | yes: waived, exit 1 | 15 more; 5 right waivers still hold | **fixed** |
| CA-2 | yes: resistant, unknown | 4 spellings | **fixed** |
| U89A-2 | yes: worsened, right | 15 version spellings | **fixed** |
| U3B-3 | not shown in old (release build only) | 844 changed ELFs with the checked build of the pin: no fault | **fixed**, by the pin alone |
| L-1 | the fuzz input was not run | 4 invisible characters before random text: masked in both | cause accepted from the code; the old fault was **not shown** by me |
| X3-5 | yes: pinned, not pinned | 100 names, 300 arguments, 20 KB argument | **fixed** |
| CA-1 | yes, 2,000 lines: 3.7 s, 0.12 s | 30,000 lines: over 30 s, 1.1 s; native, CBOM, SARIF lines | **fixed** |
| U3B-2 = U3A-5 | yes, 1,000 layers and 220 links: over 40 s, 1.6 s | links last, long file name, other separators | **fixed** |
| U2A-3 | yes | other scripts | **fixed**; rest V-9 |
| U45A-3 | yes: gate 0, 1 | `mcp-proxy`, `uvx --with`, `uv tool run --index` | **fixed** |
| X1-3 | yes, 10 | six more forms | **partly**, V-8 |
| X1-4 | yes; `INSERT` open, as said | two more forms | **partly**, V-8 |
| X1-5 | yes, 2 | two more forms | **partly**, V-8 |
| X1-6 = U2A-4 | yes | other languages | **fixed** |
| X3-4 | yes, clean build: note, no note | `.tf.json`, ECDSA, label without quotes; a resource keeps the note | **fixed** |
| U3A-4 | yes: complete, incomplete | GNU header, link name, second member, image | **fixed** |
| U6A-1 | yes: ECDSA only and complete; RSA-1024 found | TLS 1.1, both versions, certificates swapped, one certificate | **fixed** |
| U6A-2 | yes: exit 0, 1 | 11 other answers; TLS 1.0, 1.1 and 1.3 | **fixed**; alerts 40 and 71 still count as "none", as stated |
| U1A-2 | yes, 2 | 4 more | **fixed** |
| White space of several bytes | yes | U+3000 and others | **fixed** |
| PE libraries | yes: over 20 s, 0.03 s | PE32, delay load, long function names | **fixed** |
| Long library name | yes: 13 s, 0.05 s | - | **fixed** |
| U3B-4 (text) | - | read only | **answer accepted** |
| U3B-9 (text) | yes | PGP with and without `Version:`, CRL with 32 and 64 characters: as the text says | **answer accepted** |
| U45A-4 (text) | yes | `context_servers` | **partly**, V-6 |
| U6A-3 (text) | connections counted | - | **partly**, V-7 |
| The clock | code read | - | true for the loops that tick; **not accepted** for Terraform, V-1 |
| U4-F1 to F3 (outside my lists) | clean build: over 10 s from 365 to 525 bytes for 3 of the 5 shapes in the author's test; 0.00 s | 60,000 object keys: 31.8 s, 0.08 s; heredoc delimiters: key hidden in old, found in pin | **fixed** for these inputs; parser not read |

### The items under "Open" in RESPONSE.md

- **True, run in the pin:** U1A-4, U1B-3, `INSERT` (documented; my one input was masked), X1-7, X1-8, X1-9, X1-10, X1-11, one part of U2A-5, X3-2, X3-3, U3A-2 (`DT_AUXILIARY`), CA-3 = CB-1 = X4-6, X4-7, X4-9, own arguments over 16 lines.
- **Better than said:** the input of U1B-4 is masked in the pin. My input for U1A-5 (YAML flow style) gives an incomplete scan.
- **Not true as written:** U45A-5 (the clock is not the bound, and the time is 33 to 38 s here), and "not hidden by a claim that is false" (V-7).
- **Rest of U3B-6:** my `.comment` section was counted as not analysed, so I did not reproduce the silent case. The text errs on the safe side at most.
- **Not run:** U1B-6, U45A-6, U3A-3, U3B-5, U89A-4, X4-10, EXT-F3, and what an earlier answer listed as open.
- **True by reading:** no adversary for the probe, mutation run not repeated, which files are gated.

## 4. Not checked

Findings that no old report names, beyond their neighbourhood; the regression tests as such; the vendored parser's code; images from a registry; real Windows files; the data policy; memory use; the claims on cost and on 6,500 generated files.

## 5. Verdict per gated file

No gated files were assigned to me by name. These verdicts cover only the changes made for the old findings, not the whole files.

| File | Verdict |
|---|---|
| kms/terraform/values.rs | **changes requested** (V-1) |
| core/src/untrusted.rs | **changes requested** (V-2) |
| elf_pe.rs, oci.rs, archive.rs, callsite.rs, cbom_in.rs, probe tls.rs, legacy.rs and lib.rs | changes for the old findings approved |
| mcp.rs, beside.rs, diff.rs | changes approved; V-4, V-5 and V-6 are list B |
| binary/names.rs, kms/terraform.rs | results held; read in part, so **not reviewed** as files |
| vendor/hcl-edit/src/parser/expr.rs | **not reviewed**; results held |
| all others | not reviewed |
