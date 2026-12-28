# Independent AI review of the seventeenth candidate (876d2dd): summary

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `876d2dd5b7cef8a01b41e823379f4bc5c7a6ebf23f0f2ed0c9150177ce244495`, implementation digest `fce55acb39bfb38e65b7ff59f1ece5648d7d45cc155572396bf4efcc46fd69e4`, 216 files, compared with `c2c2a5e` ("old"). Both checks of the pin pass.
- **Result:** of 59 gated paths, **58 were approved earlier and are unchanged** (hash compared, not read again), and **1 has changes requested** (`untrusted.rs`). None is approved now, none is "not reviewed".
- **R-1, R-2, X-1 and the fuzz input are fixed**, for the original inputs and other spellings.
- **The `redact` fuzz target cannot qualify at this pin:** it fails on short texts with `%2f` or `%3d`. This is older.
- **The fix for C# brought a new loss:** some calls whose algorithm is chosen at run time are no longer reported, and the scan says complete.

## Is the long fuzz campaign worth running now? No

List A has three findings, and each fix resets the hours. The run that is already started can go on to look for more faults, but its hours will not count for the next candidate.

## List A: needs a change of code before the campaign

| Finding | Severity | Age | What | Report |
|---|---|---|---|---|
| A-1 (R-A, H2) | high for the campaign, low to medium as a leak | older | a value next to `%2f`, `%2b` or `%3d` is shown, and `fuzz_redact` fails on it: `x=gkaoqgaf7oeweuru%3d` | [U1](U1-material.md) |
| A-2 (R-B, H3) | medium | **new** | `HashAlgorithm.Create(` with `"SHA256"` in one part of an `#if` and a name in the other: the runtime selection is lost | [U3](U3-source-lines.md) |
| A-3 (R-D, H1) | medium to low | **new** in the default mode | the evidence of an added reading shows a password whose name stands before the `#if` | [U3](U3-source-lines.md) |

A-1 is in `untrusted.rs:5689` (gated) and `discovery/src/fuzz.rs:60-66`, A-2 in `dynamic.rs:308-313`, A-3 in `source.rs:1676` and `dynamic.rs:571`.

## List B: known limits, to be written down

| Finding | Severity | Age | What |
|---|---|---|---|
| B-1 | low | **new** in the default mode | one call gives `RSA` and `RSA-2048` |
| B-2 | low | older | an `#if` without `#else` is always read as taken |
| B-3 | low | older | thirty lines of comment in a part that is left out hide the call |
| B-4 | low | older | a directive between `new` and the name of the class hides the call |
| B-5 | info | **new** | twelve digits after `\u002f` are masked, with the whole run: account numbers, times, short commit ids |
| B-6 | low | older | a whole call in a middle part is hidden by what the part before leaves open |
| B-7 | low | **new** in the default mode | false findings where a string has directives in it, or a comment has only `#if` |
| B-8 | low | **new** | the budget runs out sooner, and literals are then called runtime choices |
| B-9 | low | older | with `--no-syntax`, a directive between `password` and its `=` leaves the value unmasked |

Details and inputs: [U3](U3-source-lines.md), and [U1](U1-material.md) for B-5. `SECURITY_ASSUMPTIONS.md:60` says more than is so for B-2, B-3, B-4, B-6 and B-7. What earlier reviews and RESPONSE.md list as open stays open.

## Old findings

"Fixed" is for the inputs of the lead and the reviewers, not a proof.

| Finding | Result |
|---|---|
| R-1 (= X-1 a, b): `#if` between the parts of a C# call | **fixed**; A-2, B-2 to B-4 are what is left around it |
| R-2, X-1 c, d: what a left-out part leaves open | **fixed**; in a middle part not (B-6) |
| `fuzz/corpus/redact/regression-digits-next-to-an-escape` | **fixed**: fails in old, passes in new. The same kind of fault with `%` is A-1 |
| RESPONSE.md: "none is missed and none is reported twice" | **answer accepted** for the author's generator; not so in general (A-2, B-1) |
| The time test `signs_in_time.rs` | slightly weaker, acceptable ([U3](U3-source-lines.md)) |

## GitHub's checks

Run 52394658083 passed in all 11 jobs at the second attempt, the time test that had failed among them. In run 52394707056 (900 seconds a target) 39 of 40 targets had ended without a crash and one still ran. That does not refute A-1: about one in 22,000 texts of a generator that writes escapes hits it.

## Dissent

- **A-3:** X would call it high, R would accept it as a written limit. The lead puts it on list A, since the default mode did not show the value before.
- **B-2:** X says medium.
- A-1 and A-2: R, X and the lead agree that they come before the campaign; X only recommends A-2.

## For the owner

`code.rs`, `source.rs` and `dynamic.rs` have no gate, and two of the three findings of list A are in them. The lead would gate them, as earlier reviews proposed for `code.rs` and `lexical.rs`.

## Reviewers

| Role | Files | Report |
|---|---|---|
| R | all of this review | [R](reviewers/R.md) |
| X, adversary | all of this review | [X](reviewers/X.md) |
| V, lead | pin, old findings, repetition, own search | [V](reviewers/V.md) |

All are AI sessions. R and X were started by the lead and worked without each other's reports or the author's answer. The lead read RESPONSE.md after a first pass on the code.

## Limits of this review

- Three AI reviewers are not three independent opinions.
- 58 paths were compared by hash only. `untrusted.rs` was read around the change, not as a whole.
- Not run: `scripts/verify.sh`, the test suite but for `call_forms` and `signs_in_time`, the targets under libFuzzer, Windows, macOS.
- No suggested fix was built.
- One claim of X (a file that becomes "incomplete" without cause) could not be repeated and is on no list.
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
| `crates/aegisq-core/src/untrusted.rs` | G-SEC | `5b2fae8a5faa9084124a9b21ef22e356b7bdc2b7be960494eaaa046ea48da70b` | **changes requested** | R, V; adversary X | A-1; B-5 info | [U1](U1-material.md) |
| `crates/aegisq-discovery/src/ast/mod.rs` | G-SEC | `a00fb7d43653cb5810ff310a8e312ea82e68cd4686fe5dee54ed1cb3e32aa304` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-28-c2c2a5e/U2-syntax-analysis.md) |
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
