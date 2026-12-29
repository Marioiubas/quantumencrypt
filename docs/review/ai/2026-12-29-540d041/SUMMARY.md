# Independent AI review of the nineteenth candidate (540d041): summary

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `540d04163e3cb98a25f789991868fba3e5ca3f61989baf914bdd6cbd7f070064`, implementation digest `46e34f32ed5658bb6c9329e06e1b67d3f6e6bb3d565fd31963f0edece7194f41`, 218 files, compared with `a05e150`. Both checks of the pin pass.
- **Result:** of 59 gated paths, **none is newly approved**, **1 has changes requested** (`untrusted.rs`), and **58 were approved earlier and are unchanged** (hash compared, not read again). None is "not reviewed".
- **A-4, A-5 and the nine smaller findings are fixed for their inputs.** Two of the fixes brought a new fault each: A-6 comes from the fix of B-20, A-7 from that of A-4.

## Is the long fuzz campaign worth running now? No

List A has two findings. Both have a small fix that was tried in a copy, and each fix resets the hours. The fuzz targets see neither.

## List A: needs a change of code before the campaign

| Finding | Severity | Age | What | Report |
|---|---|---|---|---|
| A-6 (R-2, X-1) | medium | **new** | C#: a call in an `#elif` part without `#else`, with an `#if` alone in it, is not reported any more; the scan says complete | [U3](U3-source-lines.md) |
| A-7 (R-1, X-2, V-4) | medium | **new** | what follows an AWS key ID after `Bearer`, `Basic` or a dot was masked and is shown, also in the names of a certificate | [U1](U1-material.md) |

A-6 is in `source/code.rs:141-143`, A-7 in `untrusted.rs:1133` (gated).

## List B: known limits, to be written down

| Finding | Severity | Age | What |
|---|---|---|---|
| B-23 (X-3) | low to medium | **new** | an escaped quotation mark after the name of a secret hides the rest of the line in the evidence, with the algorithm |
| B-24 (V-1) | low to medium | **new** | a call after `new` at the end of a line is lost after `@"c:\"` or a string over two lines |
| B-25 (V-2) | low | **new** | `%20s`, `%64x` after the name of a secret hide the arguments in the evidence |
| B-26 (X-4) | low | **new** | `--no-syntax`: one call as `RSA` and as `RSA-2048` |
| B-27 (X-5) | low | **new** | `\x0D\x0A` joins literals, and a harmless one is masked |
| B-28 (V-3) | low | older | a key ID after `%00`, `%E9` or an octal escape is shown |
| B-29 (V-5) | low | older | a choice that only two `#if` after each other have together |
| B-30 (R-3) | info | older in part | "chosen at run time" for a part with a fixed name that is not read |
| B-31 (R-4) | info | older | `safe_identifier` decodes nothing |

Since list A starts the hours again anyway, the lead would do B-23 and B-24 in the same change. Neither has to come first.

## Old findings

"Fixed" is for the original inputs, unchanged, and for other spellings that were tried. It is no proof.

| Finding | Result |
|---|---|
| A-4: a token beside an escape | **fixed**; the fix brought A-7 |
| A-5: a choice in an `#if` in another | **fixed**, to depth 9 |
| B-11: `AES` lost beside `AES-128-CBC` | **fixed**; B-26 is a side effect. `RSA` beside `RSA-4096` of another key is still lost, and written down |
| B-12: one call twice after `new` | **answer accepted**: written down |
| B-13: a part with only a comment | **fixed** |
| B-14: `password%3D…` | **fixed**; B-23, B-25 and B-27 are side effects |
| B-15: `=` after a value | **fixed** |
| B-16: many directives in a call | **fixed** (60 groups) |
| B-17: masked by accident before | **answer accepted** |
| B-18: digits of an escape join the value | **fixed** for the escapes that are read; B-28 is what is left |
| B-19: a value before `\/` | **fixed** |
| B-20: `#elif` without `#else` left out | **fixed** for its input; the fix brought A-6 |
| B-21: only an unread combination knows | **answer accepted**: written down, but for calls (B-29) |
| B-22: `new` in a string over several lines | **fixed** for its two inputs; not where a line of the string has a quotation mark in it (C# `"""`); the fix brought B-24 |

## Statements of RESPONSE.md

- "With syntax analysis, all that a combination reports is reported for the file" does not hold (A-6). The author's generator does not seem to make the form, and neither did the lead's.
- "Less masked than before: … of the kind of B-17" is not complete (A-7).

## GitHub's checks

At 06:51 UTC, of `19a9337`: run 52463693451 (CI) completed, 11 of 11 jobs with success. Run 52463748321 (short fuzz) had 26 jobs completed with success, 15 still running and none failed, so its end was not seen by this review. Its target `redact` passed.

## Dissent

- **B-23:** X asks for a change before the campaign, because the evidence of a common line loses the algorithm. The lead has it on list B: the finding itself stays, nothing false is said and no secret is shown.
- **A-7:** the lead had it as "info" at first, since no real token looks so. R and X both say that text masked before must not be shown now. The lead agrees, because of `safe_identifier`.
- **B-24, B-25:** R reports no loss from `wraps` and no change for formats. The lead's inputs show both, and were run on both programs.

## For the owner

Which further files get a gate is your decision. `source/code.rs` had a finding of list A in each of the last three reviews, so the lead recommends it again, with `source.rs`. The fixes of `branches` have moved the fault from one combination of parts to another. A test that compares with every combination, including groups without `#else` in each other, would end this better than one more input.

## Reviewers

| Role | Files | Report |
|---|---|---|
| R | all of this review | [R](reviewers/R.md) |
| X, adversary | all of this review | [X](reviewers/X.md) |
| V, lead | pin, old findings, repetition, own search | [V](reviewers/V.md) |

All are AI sessions. R and X were started by the lead and worked without each other's reports. The lead read RESPONSE.md after a first pass on the code. R printed about 40 lines of earlier review files by accident (its disclosure is in its report).

## Limits of this review

- Three AI reviewers are not three independent opinions.
- 58 paths were compared by hash only. About 5,000 lines of `untrusted.rs` were not read again.
- Not run by the reviewers: `scripts/verify.sh`, the test suite, the targets under libFuzzer, Windows, macOS. The fixes were tried in copies, without the tests of the repository.
- Archives and notebooks with C#, and helper following across files, were not tried.
- The held-out and independent corpus was not opened.

## Every gated path

| Path | Gate | SHA-256 | Verdict | Reviewers | Open findings | Report |
|---|---|---|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | G-CRYPTO | `a51a108bf968b5895adda05c6907284d072759e9605bbda062a463cf2f16b151` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C1](../2026-12-26-328392d/C1-classification.md) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | G-CRYPTO | `0b5a41c9d0afbaf1b2490427b8cd63b3aa7fc6cda804f03cd20a57f0b425aebf` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C1](../2026-12-26-328392d/C1-classification.md) |
| `crates/aegisq-core/src/one_reading.rs` | G-CRYPTO | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/document.rs` | G-CRYPTO | `4994776634d7a424366900b54a8555fa70bbd0729ef72903d6c2f74e46a9edfe` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U9](../2026-12-26-328392d/U9-policy-rules.md) |
| `crates/aegisq-discovery/src/material.rs` | G-SEC | `f78597efed241b0a81d6e8dd5cd3c52fe54076841a6c0609059f61bdebc78fd0` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-discovery/src/material/shapes.rs` | G-SEC | `522e4ca86796ab20e0e544b2016d305ae013575aa27a0150ffac58d8073d4154` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-core/src/untrusted.rs` | G-SEC | `8ca39c65b3228d34017b646648d6a3fddf7280f65ade33920802bf3346c4d3b4` | **changes requested** | R, V; adversary X | A-7; B-23, B-25, B-27, B-28, B-31 | [U1](U1-material.md) |
| `crates/aegisq-discovery/src/ast/mod.rs` | G-SEC | `a00fb7d43653cb5810ff310a8e312ea82e68cd4686fe5dee54ed1cb3e32aa304` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-28-c2c2a5e/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/process.rs` | G-SEC | `2947d0f7107269c0782c41c6a089586deacb4acddceebcc3a237bb29652d1abf` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/python.rs` | G-SEC | `7ec487810af9d5aafd52246503e7965b6923e3a79d63b8869e7291afdab55aeb` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/java.rs` | G-SEC | `95c853987e064e45dad4abd0bc7ece576183a31970889d27f839594dd4a0ed3c` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/go.rs` | G-SEC | `0b74d01c0453650593ef0a7e289b4daa3e145836381c0a32e700a4297fa4f4dd` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/typescript.rs` | G-SEC | `fad70cd34821262edac53e69d67ea7d8ceb13bc1bf1960c480efd270812a1f60` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/csharp.rs` | G-SEC | `0ca585336489d0564acc9f48c23f3927943255c66181e798899d22b04ceb93a7` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2, U3](../2026-12-26-b6f67ba/U2-U3-archives-sources.md) |
| `crates/aegisq-discovery/src/ast/rust.rs` | G-SEC | `62ed77c5984a10dff3e5cecdb50736372efc812fff1f374f1f0c0215b2357f4b` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2, U3](../2026-12-26-b6f67ba/U2-U3-archives-sources.md) |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | G-SEC | `803fecfb2a03c73ce7ce692b6f22b1e3a88d9ca05376cc1219da0607f6249345` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-29-a05e150/U2-syntax-analysis.md) |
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
| `crates/aegisq-discovery/src/ai/mcp.rs` | G-SEC | `feac4aa4eb6bdb027f56bdd52a93bd75e2d05ccd7ec1bfab2c8e22171450ce55` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U5](../2026-12-28-c2c2a5e/U5-ai-discovery.md) |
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
| `crates/aegisq-report/src/cbom_in.rs` | G-SEC | `4c9af549f192babe5a5190d032adc0e16e28c44a5e677dc162d16937d1dbc4e0` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U8](../2026-12-28-c2c2a5e/U8-reports.md) |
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
