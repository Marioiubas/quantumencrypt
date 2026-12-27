# Independent AI review of the fourteenth candidate (22909f2): summary

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `22909f2eacc2af5237e9392199fb362bd864a867c3d18e63b1f296ffcb9c21b9`, implementation digest `eb8fab60c50c174ebb4001ee765ae991a9e44ce00f89cb27f900d8d030815d7d`, 214 files, compared with `51814f5` ("old") and `6edadcd` ("older").
- **Result:** of 59 gated paths, **0 are approved now**, **57 were approved earlier and are unchanged** (hash compared, not read again), and **2 have changes requested**: `cbom_in.rs` and `mcp.rs`. None is "not reviewed". `source/lexical.rs`, which has no gate, needs a change too.
- **The fixes work for what they name:** every original input of list A of the last review now gives the right answer.
- **Six findings of medium severity are on list A.** One, X-1, was brought in by a fix in this candidate. Five are older; earlier reviews did not see them. One reviewer calls A-1 high.
- **No proposed ledger entry:** no path that was reviewed now is approved.

## Is the fuzz campaign worth starting now? No

Two gated files and `lexical.rs` need a change, and any change resets the hours. No panic, and no input that keeps a parser busy without a bound, was found.

## List A: needs a change of code before the campaign

| Finding | Severity | Age | Where | What | Fix | Report |
|---|---|---|---|---|---|---|
| X-1 | medium | **new** | `discovery/src/source/lexical.rs:1306` (no gate) | `$h = md5 /* as in src/*.php` wrapped before `($x)` is no longer found, scan "complete", exit 1 to 0; C, too | ask from the left whether the line ends in a comment, not about the last `/*` | [U3](U3-source-lines.md) |
| A-1 = X-3 | medium | older | `discovery/src/ai/mcp.rs:1621` | `npx -y good@1.0.0-x.tar-gz` runs a local archive and passes as the approved package, **pinned**; `good@.evil` runs a directory and passes, not pinned | accept known forms of a version only | [U5](U5-ai-discovery.md) |
| X-4 | medium | older | `discovery/src/ai/mcp.rs:1986` | `uvx good@1.2.3+a.` runs the directory of that name and passes as approved and **pinned** | no empty parts in the label, short numbers | [U5](U5-ai-discovery.md) |
| A-2 = X-7 | medium | older | `report/src/cbom_in.rs:913` | a key `ML-KEM-512` that refers to a library passes the pack `cnsa-2.0` and a deny rule on that name | keep the own name as a second finding | [U8](U8-reports.md) |
| A-4 | medium | older, one form from `51814f5` | `lexical.rs:1421` | `<a href="<?php echo hash(` wrapped: nothing, "complete" | blank the text of the page before joining | [U3](U3-source-lines.md) |
| A-6 | medium | older | `lexical.rs:1061` | after a line `//*****`, `*out = EVP_md5();` in C is taken for a comment | whichever of `//` and `/*` comes first | [U3](U3-source-lines.md) |

Why these are not mere limits: in each the tool says something false, "complete", "pinned" or no violation, about a thing that it knows. The older ones would have been list A in any earlier round.

### List A2: small, and best done in the same candidate

- **X-2, low, new against old** (older misses it too): `hash( //see <?php foo();` wrapped, `lexical.rs:77-121`.
- **A-5, low, older:** `/* <?php echo md5($x); ?> */` at the start of a line, `lexical.rs:1045`.
- **A-3, low, older:** a key without a telling name loses its size, `cbom_in.rs:886`.

These are on list B if no change is made there.

## List B: known limits, to be written down

- **Source lines:** X-5 and X-6 (new, `--no-syntax` only), X-9, part of A-7. [U3](U3-source-lines.md)
- **MCP:** X-10 and part of A-7: a command that is not of the approved package has a note only; `uvx evil.tgz`. [U5](U5-ai-discovery.md)
- **CBOMs:** X-8 (time in proportion to the keys), a key `ECDH` beside ECDSA. [U8](U8-reports.md)
- What earlier reviews list as open limits stays open.

## What the causes have in common

1. **Lists of bad signs.** `npm_spec` has had a sign added in each of the last rounds (colon, slash, `@`, `$`, `%`), and there was always one more. Say what a version is, and refuse the rest. npm's own `npm-package-arg` is short and can be compared rule by rule.
2. **Each function of `lexical.rs` guesses by itself** what is page, string, comment and code. Five findings here come from that, and it is the third candidate in a row in which a fix in this file lost what the one before found. One reader from the left that carries its state from line to line would end it. The last summary proposed a part of this.
3. **An added finding cannot hide anything,** so there is no need to leave one out (A-2).

For the owner: `lexical.rs` has no gate, and had a finding of list A in the last two reviews and in this one.

## Old findings

"Fixed" is for the inputs of [the lead](reviewers/V.md) and the reviewers, not a proof.

| Finding of the last review | Result |
|---|---|
| SX-1 = SA-1 | **fixed**; the fix brought X-2. A wrapped call after `$5, # ` is a written limit |
| RX-1 = RA-1n | **partly**: fixed for all that is broken or that a quantum computer breaks; A-2 is left for names that are safe |
| RX-2 | **fixed** |
| SX-2 = SA-2 | **fixed**; X-4 has the same effect by another way |
| SA-3 | **fixed**; the fix brought X-1 |
| RX-3 | **fixed** |
| SX-3 | **fixed** as reported; the fix brought X-6, only with `--no-syntax` |
| SX-4 | **fixed**; the fix brought X-5, only with `--no-syntax` |
| SX-7 | **fixed**; A-1 has the same effect without a variable |
| RX-4 = RA-4n | **fixed**: the message is right |

### Answers in place of a change

| Finding of the last review | Result |
|---|---|
| MA13-1, MA13-2, MX-3 | **answer accepted**: written in `docs/SECURITY_ASSUMPTIONS.md`, with a sound reason for leaving the approved file alone |
| SA-4, SA-5, SX-6 = SA-6, SA-7 | **answer accepted**: `docs/SECURITY_ASSUMPTIONS.md` says it; for SA-5 only for names wrapped at dots (X-9) |
| RX-5, RX-6 = RA-3n | RX-6: **answer accepted**, `docs/POLICY.md`. RX-5: the answer says it is in `docs/SECURITY_ASSUMPTIONS.md`; the lead found no such text among the changes there. Info only |
| MB-4, MA13-3, MA13-4, MB-3, MX-2, MX-4, SX-5, RA-2n, RA-5n, RA-6n | listed as open by the author. **Accepted**; SX-5 as reported is found now |

Statements of the author that do not hold, or not as widely as they are written:
- "The lost ones … all have a comment, a bracket or a tag that never ends": X-1 and X-2 are losses in well-formed files. The generator did not have them.
- `CHANGELOG.md`, that a key is read by its own name whatever it refers to: not for a safe name (A-2). `docs/STABILITY.md` says so.

## Dissent

On `cbom_in.rs`: X approves the change and puts A-2 on list B, because it is a stated limit; A and the lead ask for a change. On severity: A calls A-1 high, X calls X-1, A-1 and X-4 medium to high; the lead calls them medium, like the same effects in the last review. X puts X-2 on list A, and A puts A-3 and A-5 there; the lead puts all three on list A2.

## Reviewers

| Role | Files | Report |
|---|---|---|
| A | `cbom_in.rs`, `mcp.rs`, `lexical.rs` | [A](reviewers/A.md) |
| X, adversary | the same | [X](reviewers/X.md) |
| V, lead | pin, old findings, repetition | [V](reviewers/V.md) |

All are AI sessions, started by the same lead. A and X worked without each other's reports.

## Limits of this review

- Reviewers and author are AI models, possibly of the same family. Three AI reviewers are not three independent opinions.
- 57 paths were compared by hash only.
- Of `mcp.rs`, lines 233-559 and 2961-4281 were not read, but for the changed tests.
- No suggested fix was built. The test suite, `scripts/verify.sh`, long fuzzing, Windows and macOS were not run. pipx, yarn, docker and podman were not run.
- The held-out and independent corpus was not opened.
- That older faults still turn up in files that were reviewed several times shows how little a clean round would prove.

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
| `crates/aegisq-discovery/src/ai/mcp.rs` | G-SEC | `d041a5804cd0c6c2783d799241971b8d56036fe82abd0b6c3c4579400fb0921c` | **changes requested** | A; adversary X; V | list A: A-1 = X-3, X-4 medium. List B: X-10, A-7 in part low | [U5](U5-ai-discovery.md) |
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
| `crates/aegisq-report/src/cbom_in.rs` | G-SEC | `9e96659f7774861cd37122d5385c5393be7ed8c6aec3de77ddb9839c8d43cd83` | **changes requested** | A; adversary X; V | list A: A-2 = X-7 medium. A2: A-3 low. List B: X-8, A-7 in part low | [U8](U8-reports.md) |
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

Without a gate, reviewed all the same: `crates/aegisq-discovery/src/source/lexical.rs`, `e372a91fea12d048d8019544a65190e37f8e14df2bbd3203f39b0ae3ded70326`, changes requested ([U3](U3-source-lines.md))
