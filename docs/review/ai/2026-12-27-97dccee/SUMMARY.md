# Independent AI review of the fifteenth candidate (97dccee): summary

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `97dccee2a2c90303b4ee8993548f062bebf993a1e3f2fd49a5ef43bdd372f68e`, implementation digest `6ead7a8ca937003a1c32f2f0484af62c39e96b8ed4f1118f0521b428b0f6d9d1`, 215 files, compared with `22909f2` ("old") and `b6f67ba` ("base").
- **Result:** of 59 gated paths, **0 are approved now**, **57 were approved earlier and are unchanged** (hash compared, not read again), and **2 have changes requested**: `mcp.rs` and `cbom_in.rs`. None is "not reviewed". `source/lexical.rs`, which has no gate, needs a change too.
- **What the last review reported is fixed** for its original inputs. A-2 is fixed in part: two other spellings of the same key still pass.
- **The second reading does what it was made for.** No call that old found is lost, in some 125,000 files of three reviewers.
- **It brought in three inputs whose time grows with the square of their size.** One of them runs past the limit of 120 seconds a file and still ends with "complete".
- **No proposed ledger entry:** no path that was reviewed now is approved.

## Is the fuzz campaign worth starting now? No

Two gated files and `lexical.rs` need a change, and any change resets the hours. The three faults of time would also show up in a long campaign.

## List A: needs a change of code before the campaign

| Finding | Severity | Age | Where | What | Fix | Report |
|---|---|---|---|---|---|---|
| T-1 = A1 = P1 | medium | **new** | `discovery/src/source/lexical.rs:1048` (no gate) | `/**/ ` many times on one line of C or PHP: 2 MB take 35 s, old 0.05 s | swap two tests | [U3](U3-source-lines.md) |
| T-2 = A2 = P2 = V-3 | high | **new** | `lexical.rs:732` | `%q(` many times in Ruby: 700 KB take 97 s, old 0.1 s; "complete", past the clock | remember what does not close; `tick` | [U3](U3-source-lines.md) |
| T-3 = P3 | high | **new** in what reaches it | `lexical.rs:673` | `$@` many times in C#: 1 MB does not end in 60 s, old 1 s | skip the run | [U3](U3-source-lines.md) |
| S-1 = A3 = V-1 | medium | older | `lexical.rs:1062` | `#region src/*.cs and lib/*.cs` or `#define X // src/*.cs` hides the code up to the next `*/`, "complete" | blank every sign, for every directive | [U3](U3-source-lines.md) |
| M-1 | medium | older | `discovery/src/ai/mcp.rs:1425` | `npx -y --bun good@1.0.0 --package=./evilb x` runs `evilb`; approved and **pinned** | npx's own list of switches | [U5](U5-ai-discovery.md) |
| M-2 | medium | older | `mcp.rs:1763` | `uvx --python 99999 good@1.0.0` runs an interpreter from the directory `99999`; approved and **pinned** | versions of Python only | [U5](U5-ai-discovery.md) |
| M-3 = A7 | medium | older | `mcp.rs:1738` | `pipx run good@1.2.3` can run the directory `1.2.3`; approved and **pinned** | `requirement` in place of `pypi_spec` | [U5](U5-ai-discovery.md) |
| C-1 = A9 = X C1 | medium | older | `report/src/cbom_in.rs:911` | a key `server-ML-KEM-512`, or `ML-KEM-512` with an unknown OID, passes `cnsa-2.0` once it refers to a library | keep the name as `unknown` whenever it names an algorithm | [U8](U8-reports.md) |

### List A2: small, and best done in the same candidate

- **S-2, low:** a Java text block that begins with an open `/*`. **S-3, low:** Ruby `#{Digest::MD5.hexdigest(x)}` at the start of a line of a heredoc. **S-4, low:** a continued line of C in a file with CRLF. All older.
- **`docs/SECURITY_ASSUMPTIONS.md:60`** says that a call is missed only in invalid code or over some 30 lines of comments. That is not so.

These are on list B if no change is made there.

## List B: known limits, to be written down

- **Source:** rare literals before a wrapped call in Ruby, C++, Kotlin and JavaScript, `#ifdef` in a call, Python with a backslash after the dot, nested comments in Groovy; lines of strings that start with `//` are now reported. [U3](U3-source-lines.md)
- **MCP:** a copy in `node_modules`; `pipx run good` and a file of that name. [U5](U5-ai-discovery.md)
- **CBOMs:** an extra `unknown` finding beside a hybrid. Documented. [U8](U8-reports.md)
- What earlier reviews and RESPONSE.md list as open stays open.

## What the causes have in common

1. **A search to the end of the line for each sign.** T-1, T-2 and T-3 are one mistake. The author's timing test repeats 13 pieces of text; `%q(`, `$@` and closed comments are not among them. A test that repeats every sign the reader knows, on one line, in every language, would have found all three. The clock should be looked at in `texts`, so that the next one ends as "not analysed".
2. **Flags of launchers from memory.** M-1, M-2 and M-3 are to flags what the last review said of versions: take the list of the launcher itself, and refuse the rest.
3. **A condition for leaving out a finding that can hide nothing** (C-1), for the third time in this function.

For the owner: `lexical.rs` has no gate and has now had findings of list A in four reviews in a row. The lead would gate it, and `code.rs` with it.

## Old findings

"Fixed" is for the inputs of [the lead](reviewers/V.md) and the reviewers, not a proof.

| Finding of the last review | Result |
|---|---|
| X-1, X-2, A-4, A-5, A-6 | **fixed**, other spellings too |
| X-5, X-6, X-9 | **fixed** |
| A-1 = X-3, X-4 | **fixed**; M-1 to M-3 have the same effect by other ways |
| A-2 = X-7 | **partly**: C-1 |
| A-3 | **fixed** for all references that lead to no algorithm |
| A-7, Kotlin raw string and Ruby `/'/` | **fixed** as reported; `/[#]/` in Ruby is left (list B) |
| A-7, `uvx evil.tgz` | **fixed** |
| Found by the author: `/*` in `#region` | **partly**: S-1 |
| Found by the author: Ruby `%q(it's)` | **fixed**; the fix brought T-2 |

### Answers in place of a change

| Finding | Result |
|---|---|
| X-10 | **answer accepted**: `docs/POLICY.md` says it |
| X-8, a key `ECDH` beside ECDSA, RX-5 | **answer accepted**: `docs/SECURITY_ASSUMPTIONS.md:101` says all three |
| Comments without syntax analysis, `node_modules` | listed as open by the author. **Accepted**; the second is in no document for users (A8) |

Statements of the author that do not hold, or not as widely as they are written:
- "Time: 50 kinds of file … none takes more than in proportion": T-1, T-2, T-3.
- A key's safe own name "is a second finding", so "rules on the name see it": not in the cases of C-1.

## Dissent

X calls M-1 high; the lead medium. A and X call T-1 high; the lead medium, because it ends within 40 seconds at the largest size. X puts S-2 on list A; the lead on A2. A did not see T-3, M-1, M-2 and S-2, X not S-1 and M-3: no one reviewer found all.

## Reviewers

| Role | Files | Report |
|---|---|---|
| A | all of this review | [A](reviewers/A.md) |
| X, adversary | the same | [X](reviewers/X.md) |
| V, lead | pin, old findings, repetition, own search | [V](reviewers/V.md) |

All are AI sessions; A and X were started by the lead and worked without each other's reports or the author's answer. The lead repeated every finding of lists A and A2 but for M-3 with `--spec` in the real pipx, and the larger sizes of T-1 and T-3.

## Limits of this review

- Reviewers and author are AI models, possibly of the same family. Three AI reviewers are not three independent opinions.
- 57 paths were compared by hash only.
- Not read: `lexical.rs` 135-580 beyond its changes, and the unchanged tests of `mcp.rs`.
- No suggested fix was built. The test suite, `scripts/verify.sh`, long fuzzing, Windows and macOS were not run, nor yarn, docker and podman.
- The held-out and independent corpus was not opened.
- Five of the eight findings of list A are older and were not seen by earlier reviews of the same files. This one will have missed some too.

## Every gated path

| Path | Gate | SHA-256 | Verdict | Reviewers | Open findings | Report |
|---|---|---|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | G-CRYPTO | `a51a108bf968b5895adda05c6907284d072759e9605bbda062a463cf2f16b151` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C1](../2026-12-26-328392d/C1-classification.md) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | G-CRYPTO | `0b5a41c9d0afbaf1b2490427b8cd63b3aa7fc6cda804f03cd20a57f0b425aebf` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C1](../2026-12-26-328392d/C1-classification.md) |
| `crates/aegisq-core/src/one_reading.rs` | G-CRYPTO | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/document.rs` | G-CRYPTO | `4994776634d7a424366900b54a8555fa70bbd0729ef72903d6c2f74e46a9edfe` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U9](../2026-12-26-328392d/U9-policy-rules.md) |
| `crates/aegisq-discovery/src/material.rs` | G-SEC | `f78597efed241b0a81d6e8dd5cd3c52fe54076841a6c0609059f61bdebc78fd0` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-discovery/src/material/shapes.rs` | G-SEC | `522e4ca86796ab20e0e544b2016d305ae013575aa27a0150ffac58d8073d4154` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-core/src/untrusted.rs` | G-SEC | `b202ba30c131f713d2f0fc044d7d15d0003c9ee0addeceb22dfb9a02e60e505b` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-27-51814f5/U1-material.md) |
| `crates/aegisq-discovery/src/ast/mod.rs` | G-SEC | `76648ccd3a96fd1c7b11a9e9b16b17b49df858e89a539d105c81a2ca6b4f1416` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/process.rs` | G-SEC | `2947d0f7107269c0782c41c6a089586deacb4acddceebcc3a237bb29652d1abf` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/python.rs` | G-SEC | `7ec487810af9d5aafd52246503e7965b6923e3a79d63b8869e7291afdab55aeb` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/java.rs` | G-SEC | `95c853987e064e45dad4abd0bc7ece576183a31970889d27f839594dd4a0ed3c` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/go.rs` | G-SEC | `0b74d01c0453650593ef0a7e289b4daa3e145836381c0a32e700a4297fa4f4dd` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/typescript.rs` | G-SEC | `fad70cd34821262edac53e69d67ea7d8ceb13bc1bf1960c480efd270812a1f60` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/csharp.rs` | G-SEC | `0ca585336489d0564acc9f48c23f3927943255c66181e798899d22b04ceb93a7` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2, U3](../2026-12-26-b6f67ba/U2-U3-archives-sources.md) |
| `crates/aegisq-discovery/src/ast/rust.rs` | G-SEC | `62ed77c5984a10dff3e5cecdb50736372efc812fff1f374f1f0c0215b2357f4b` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2, U3](../2026-12-26-b6f67ba/U2-U3-archives-sources.md) |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | G-SEC | `c8088f99dcc46ae1357fa176a25be6355a067ef7dfe679587102275676775ef8` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | G-SEC | `3338f7b6720f778ce0890029b82ebd64237da2262e6c1a8f8b42d257dba0af86` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U3](../2026-12-26-7691e3b/U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/archive.rs` | G-SEC | `c12fad3b26d2929a04252e27dc0868a4ee7fe1fe93fb28699dffbafa0224d1fd` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U3](../2026-12-26-7691e3b/U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/names.rs` | G-SEC | `fac6f4a8e3b469b2e68e843b9f9d95672b991f5da26e381d9d861504b7149d2e` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U3](../2026-12-26-7691e3b/U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/jar.rs` | G-SEC | `f934e5668ae6043433c15f122529aa6e05fd6a0876cc6ca3097572c62c318f64` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2, U3](../2026-12-26-b6f67ba/U2-U3-archives-sources.md) |
| `crates/aegisq-discovery/src/binary/oci.rs` | G-SEC | `a2394dc48e3fd6fe4a0b7500a14635159e937120f1491c7197060f3ccfa8f137` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2, U3](../2026-12-26-b6f67ba/U2-U3-archives-sources.md) |
| `crates/aegisq-discovery/src/kms/terraform.rs` | G-SEC | `3381b9195f319e39a895d25c896d53b6098f6b32e7c034d02d99fcac30006a46` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-27-51814f5/U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | G-SEC | `baaf2d421c4bcf3186d30640e2c1e1faa20bfb254f04204749ad956ad7b58277` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-b6f67ba/U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | G-SEC | `652a252eb073a72f13a66f28e37b67de66959cfead17f05663d1ca2aa7a9b651` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-328392d/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/expr.rs` | G-SEC | `bdb4c45b52812f4b910a5f6277c356bc6e4f918082add8e7b201571d988500e5` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-b6f67ba/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/template.rs` | G-SEC | `0ee11ae71f23145416e7c4117a5c00c29e901354f7733e8c11eee5951e416eb6` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-7691e3b/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/nesting.rs` | G-SEC | `da1bd3a49a442e1a09cde360f846f48c237954916858acb2dc89dcc46b5e0fad` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-27-51814f5/U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/ai/mcp.rs` | G-SEC | `8f90ee6fd7c202b1550b6bceac77704760cd016a59b02007f972a098f8e42cb9` | **changes requested** | A; adversary X; V | list A: M-1, M-2, M-3 medium. List B: A8, X M3 low | [U5](U5-ai-discovery.md) |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | G-SEC | `5000e67046abe1361231a0c566717df6759772f325923be0808b9097ccdf0d20` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-discovery/src/ai/callsite.rs` | G-SEC | `3964487a8b67e4059d9ad436ec43b13234d2c261add149cc1285c20fc17c6de2` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U5](../2026-12-26-7691e3b/U5-ai-discovery.md) |
| `crates/aegisq-probe/src/allow.rs` | G-SEC | `064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/lib.rs` | G-SEC | `294f40fc406fa6e2ccf8e96d2a3cf0f2fdaa34421f72a3801bcdab50cfc761ca` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U6](../2026-12-26-7691e3b/U6-probe.md) |
| `crates/aegisq-probe/src/tls.rs` | G-SEC | `ff6f21cac66f9d6db685167eb059518191652e369f92867f2e7d051f232e2606` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U6](../2026-12-26-7691e3b/U6-probe.md) |
| `crates/aegisq-probe/src/ssh.rs` | G-SEC | `8bf57ef2bcf4e44a57a5792a840e82350cc9db14baaa3271e4af46fa4ed790f4` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U6](../2026-12-26-328392d/U6-probe.md) |
| `crates/aegisq-probe/src/legacy.rs` | G-SEC | `6c0a764280566750a21c019909db9f51702b7f94b4bed4ecede7ae510bf21819` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U6](../2026-12-26-7691e3b/U6-probe.md) |
| `crates/aegisq-probe/src/tls12.rs` | G-SEC | `e0115714d9b402308f1e52ae0b33ad96dab14365aaec00b95051c9636a055e7b` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U6](../2026-12-26-328392d/U6-probe.md) |
| `crates/aegisq-probe/src/mask.rs` | G-SEC | `4b1ddd470e81654e3a925e5b863ae42ad24b8ac1864ba038b66eaab844883570` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-probe/src/socks.rs` | G-SEC | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/mod.rs` | G-SEC | `3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/smtp.rs` | G-SEC | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/ldap.rs` | G-SEC | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/postgres.rs` | G-SEC | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-bench/src/acvp.rs` | G-SEC | `c2174ed05a9d6d343ad814af9d3798c895dfe00756d126eb9df7d210b8d2041f` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-report/src/diff.rs` | G-SEC | `522a5d1a7aeb3e50e0f9d32e8d508c0a2b0da1a656eb21e03eea79a4af2e6047` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U7](../2026-12-27-51814f5/U7-reports.md) |
| `crates/aegisq-report/src/json_in.rs` | G-SEC | `4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-bench/src/providers/external.rs` | G-SEC | `8346096cca2ff5c249d9bd2e67f84d7f1b3c290e7bd6e6ca3c924efff1943f9b` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-report/src/cbom_in.rs` | G-SEC | `ab1ce4731d48943a7c85e3d58d702cfe3f50cdfdbd0facb84ecb6eb4f4747172` | **changes requested** | A; adversary X; V | list A: C-1 medium | [U8](U8-reports.md) |
| `crates/aegisq-policy/src/rules.rs` | G-SEC | `681f15b9226be041a2028ec2a770fdcdc759c92ec0b5a77dbfc521697c81650e` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U9](../2026-12-26-328392d/U9-policy-rules.md) |
| `crates/aegisq-policy/src/beside.rs` | G-SEC | `3d2613f1f9b66096c187ef67a205791707c46b0a0d941e0061eb3d12b9d5ed82` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U9](../2026-12-27-51814f5/U9-policy-rules.md) |
| `crates/aegisq-core/src/recognised.rs` | G-SEC | `09a9bac2c8bd41c9f8ed4d7b8194bc4b2d5506f65a220d68470b550ead65a1fa` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-policy/src/evidence.rs` | G-SEC | `d5490b45c64f08f439aa8f0f793d2efb4ca136b75ccf53cbebfe4426999492db` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U9](../2026-12-26-b6f67ba/U9-policy-rules.md) |
| `crates/aegisq-policy/src/data/format.rs` | G-SEC | `b9dcdb21e1a1b007d9d660554da639f22e2602564ba83309ef8d4ac568ba5665` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U10](../2026-12-26-328392d/U10-data-policy.md) |
| `crates/aegisq-policy/src/data/resolve.rs` | G-SEC | `66eec7c42f203d16fafcb1af5e8238425c93dc3ea7712ea46c0c2a0c57d37323` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/data/engine.rs` | G-SEC | `b79e916f03c89eca68ed111731cc4911831a8a0e0e798468cea7e03bef3fc3fb` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U10](../2026-12-26-328392d/U10-data-policy.md) |
| `crates/aegisq-policy/src/data/flowset.rs` | G-SEC | `2e5d6e05d74aef7390aeef7ed895ecfb9fe6c29c147c2705c61f6c8b4723aa6d` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/data/fixture.rs` | G-SEC | `8a242195baeec2a62947441cbcccd02c92a8738950558f4475e9b8e13929d977` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-policy/src/data/replay.rs` | G-SEC | `e5dfcd5595a43c22eb93ffd2e66b51e9a11a85f3963ff5b84ccabece57cd67ea` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U10](../2026-12-26-328392d/U10-data-policy.md) |
| `crates/aegisq-report/src/attest.rs` | G-CRYPTO | `23bc865529323aa8e353a50013c425ceff74e89122a3580902d27d5b06e794c5` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C2](../2026-12-26-7691e3b/C2-attest.md) |
| `crates/aegisq-cli/src/cmd/attest.rs` | G-CRYPTO | `8fdec676b5636364886494a29b07b3e1820b5403443bc5dd7ec56d3d607fb764` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C2](../2026-12-26-328392d/C2-attest.md) |

Without a gate, reviewed all the same: `crates/aegisq-discovery/src/source/lexical.rs`, `6b983f62cfdf19d814a52f446691084e21ef6032df77ab2b3b2031e5a11fb64e`, changes requested ([U3](U3-source-lines.md))
