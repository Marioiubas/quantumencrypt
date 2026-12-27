# Independent AI review of the twelfth candidate (6edadcd): summary

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `6edadcd89b45b1300cdddece6585d4f21763fe262724ff4a622ca6cbc8620b46`, implementation digest `cdb5ceafb432fa461a4e9af895fafdc56a64453dfe954dd13134c8f0b03a4631`, 213 files, compared with `b6f67ba` ("old"). The lead checked the digest, the hash of every gated file, and that the packages in `01137fd` change no product code.
- **Result:** of 59 gated paths, **1 is approved now**, **52 were approved earlier and are unchanged** (hash compared, not read again), and **6 have changes requested**. None is "not reviewed".
- **Three findings of high severity.** Two are new, brought by fixes in this candidate: MA-1 (a password shown after `mysql`) and SX-2 (PHP calls in a page lost; a file without a gate). One is older, in the limit on object keys of the Terraform parser: SA-1 = SX-1, whose details are withheld (below).
- **The old findings:** the reported inputs are fixed in nearly every case. But seven of the changes each brought a fault that the old program did not have.
- **Proposed ledger entry** for the one path: [ledger-entries.toml](ledger-entries.toml). Only the owner records it.

## Is the fuzz campaign worth starting now? No

Six gated files need a change, which would reset the hours, and the fuzz target `hcl` can meet SA-1 as a hang.

## List A1: needs a change of code before the campaign

| Finding | Severity | Age | Where | What | Report |
|---|---|---|---|---|---|
| SA-1 = SX-1 | **high** | older | `vendor/hcl-edit/.../nesting.rs:163` | a very small `.tf` file keeps the scan busy without end; form withheld | [U4](U4-terraform-kms.md) |
| MA-1 | **high** | **new** | `core/src/untrusted.rs:1938` | `cd /tmp;mysql -u root db; tool -passphrase tiger-lily` shows the passphrase | [U1](U1-material.md) |
| SX-2 = SA-3 | **high** | **new** | `discovery/src/source/lexical.rs:75` (no gate) | `<font color=#ff0000><?php echo md5 ($x);` is no longer found, scan "complete" | [U3](U3-source-lines.md) |
| MX-1 = MB-1 = MA-5 | medium | **new** | `core/src/untrusted.rs:1632` | `signing_key: &[u8] = match base64::decode("tigerlily")` shows the text | [U1](U1-material.md) |
| MA-3 = MB-2 = MX-3 | medium | **new** | `core/src/untrusted.rs:1788` | `authorization: header=Bearer tiger-lily`, `password: list[str]=tiger-lily` | [U1](U1-material.md) |
| MA-4 = MX-2 | medium | **new** | `core/src/untrusted.rs:1799` | `"password": value="tiger-lily"` | [U1](U1-material.md) |
| MA-2 = MB-3 | medium | **new** | `core/src/untrusted.rs:1952` | `mysql …; openssl …; $DB -ptiger-lily` | [U1](U1-material.md) |
| RX-1 = RA-2 | medium | **new** | `report/src/diff.rs:846` | RSA `2048`, then `PKCS#1 v2.2 (RFC 8017)`: "worsened" before, no change now | [U7](U7-reports.md) |
| RA-1 | medium | **new** | `policy/src/beside.rs:149` | a waiver for `AES-128-OTHER` covers XTS, KW, OCB, SIV and GCM-SIV | [U9](U9-policy-rules.md) |
| SA-2 = SX-6 | medium | older | `vendor/hcl-edit/.../nesting.rs:138` | an object in a `for` of a template avoids the charge | [U4](U4-terraform-kms.md) |
| RX-2 | medium | older | `report/src/cbom_in.rs:884` | a key `RSA-1024` whose `algorithmRef` leads to no algorithm passes all packs (rest of XP-5) | [U7](U7-reports.md) |
| SA-4 = SX-8 | medium | older | `discovery/src/ai/mcp.rs:2149` | `" ${URL}"` with a blank beside an approved address passes (rest of KR-2) | [U5](U5-ai-discovery.md) |
| SX-7 | medium | older | `discovery/src/ai/mcp.rs:1751` | `uvx good@evildir` runs a local directory as the approved package | [U5](U5-ai-discovery.md) |

## List A2: cheap, and best done in the same candidate

- **SX-3, SX-4 (medium, new), SX-5 (low, new):** wrapped calls lost behind comments, `lexical.rs`, no gate. [U3](U3-source-lines.md)
- **RX-3 (low, older):** `128` beside `Rijndael`, `AES-CMAC` and the like; with RA-1. [U9](U9-policy-rules.md)
- **MA-6 (low, new):** `-cipher` becomes `-cip[REDACTED]`; goes with MA-1. The unit report has it on list B.
- The comment in `nesting.rs` and `vendor/README.md` item 4, with SA-1.

## List B: known limits

- **Medium, first to close or to write down:** RA-3 = RX-4 ("improved" when `ecb`, an OID or TLS 1.0 is no longer given), SX-9 (a bridge that is a container image).
- **Masking:** MB-4 (new), MX-4, MX-5, MX-6, the rest of XU-3, and the forms that U1 takes over from the lead.
- **Reports and rules:** RA-4, RA-5, RA-6 (new), RA-7, RX-5, RX-6 = RA-8.
- **Terraform, MCP, source lines:** SA-5 (new), SA-6, SA-7, SA-8, SA-9.
- What RESPONSE.md of the last review lists as open, and list B of that review, stay open. They were not run again unless named here.

## What the causes have in common

1. **A fix takes a protection away.** MA-1 to MA-5, SX-2, SX-3, RX-1 and RA-1 all come from code that makes something narrower so that another case is right. For masking there is a simple rule: a fix may add a masked place, and may take one away only with a test that says why. Mask what the old rule and the new one mask, in doubt both.
2. **The old and the new program on the same generated input find these at once.** All reviewers found theirs so. RESPONSE.md says the author made such comparisons after the pin; they belong before it, with waivers and lines of several commands in the generator.
3. **A budget counts something other than the work.** SA-1 is the seventh round of this class. For this limit, refusing what Terraform cannot use is safer than a better formula.
4. **A fix covers the example.** SA-4 (of KR-2), RX-2 (of XP-5), RX-3 (of XP-2).

## Old findings

"Fixed" is for the inputs of [the lead](reviewers/V.md) and the reviewers, not a proof.

| Old finding | Result |
|---|---|
| UA-1, XU-2 = UA-4 | **fixed** |
| XU-1 = UB-2, UA-2 | **fixed** for what was reported; the fix brought MA-3 and MA-4 |
| UB-1 = XU-6 | **fixed**; the fix brought MX-1 |
| UA-3 | **fixed**; the fix brought MA-1 |
| XU-3 | **partly**: `; sudo openssl`, `/usr/bin/openssl` and ` ;openssl` are left |
| KX-1, KR-3 | **partly**: what was reported is refused at once; the limit is still no bound (SA-1, SA-2) |
| KR-2 | **partly**: `--flag=${URL}` is right; SA-4 is left |
| KX-2 = KR-1 | **fixed** |
| XP-1 = PB-4, PB-2 = PA-1 = XP-7, XP-3 | **fixed** |
| PA-2 | **fixed**; a change made beside it brought RX-1 |
| XP-2 | **partly**: RA-1 and RX-3 |
| XP-5 | **partly**: RX-2 |
| XP-6 | **fixed**; the answer about patterns that begin with `*` is accepted |
| SX-2 | **fixed** for comments in code; the fix brought the new SX-2 |
| SX-3 | **fixed** for Kotlin, Java, C and PHP; the fix brought the new SX-3 and SX-4. JavaScript with `--no-syntax`: not done, as the author says |
| LEAD-2 = XS-1, XG-1 | answers accepted: the texts now say what is not counted and where a level is not compared |
| The rest under "Open" | accepted as limits, as in the last review |

The names SX-1 to SX-5 are used again in this review for other findings.

## `testing/growth.rs` (outside the pin)

The new pause of half a second lies before the fifth and each later attempt and is not measured. The line at 8 and the sixteen attempts are as before. Quadratic code fails every attempt with or without it. **It does not weaken the test.**

## Every gated path

| Path | Gate | SHA-256 | Verdict | Reviewers | Open findings | Report |
|---|---|---|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | G-CRYPTO | `a51a108bf968b5895adda05c6907284d072759e9605bbda062a463cf2f16b151` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C1](../2026-12-26-328392d/C1-classification.md) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | G-CRYPTO | `0b5a41c9d0afbaf1b2490427b8cd63b3aa7fc6cda804f03cd20a57f0b425aebf` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C1](../2026-12-26-328392d/C1-classification.md) |
| `crates/aegisq-core/src/one_reading.rs` | G-CRYPTO | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/document.rs` | G-CRYPTO | `4994776634d7a424366900b54a8555fa70bbd0729ef72903d6c2f74e46a9edfe` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U9](../2026-12-26-328392d/U9-policy-rules.md) |
| `crates/aegisq-discovery/src/material.rs` | G-SEC | `f78597efed241b0a81d6e8dd5cd3c52fe54076841a6c0609059f61bdebc78fd0` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-discovery/src/material/shapes.rs` | G-SEC | `522e4ca86796ab20e0e544b2016d305ae013575aa27a0150ffac58d8073d4154` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-core/src/untrusted.rs` | G-SEC | `f454f3e7d5c3c3309c37e7a3f3db81ab738ce06a023087778d968fa85ed97adb` | **changes requested** | MA, MB; adversary MX; V | list A: MA-1 high (new); MX-1 = MB-1 = MA-5, MA-3 = MB-2 = MX-3, MA-4 = MX-2, MA-2 = MB-3 medium (new). List B: MB-4, MA-6, MX-4, MX-5 low; MX-6 info | [U1](U1-material.md) |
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
| `crates/aegisq-discovery/src/kms/terraform.rs` | G-SEC | `8390a14e86844b5dbd457de5b24ef707be65cc588bf744cb53088ca1fec348dc` | approved | SA; adversary SX; V | SA-6 info | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | G-SEC | `baaf2d421c4bcf3186d30640e2c1e1faa20bfb254f04204749ad956ad7b58277` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-b6f67ba/U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | G-SEC | `652a252eb073a72f13a66f28e37b67de66959cfead17f05663d1ca2aa7a9b651` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-328392d/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/expr.rs` | G-SEC | `bdb4c45b52812f4b910a5f6277c356bc6e4f918082add8e7b201571d988500e5` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-b6f67ba/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/template.rs` | G-SEC | `0ee11ae71f23145416e7c4117a5c00c29e901354f7733e8c11eee5951e416eb6` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-7691e3b/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/nesting.rs` | G-SEC | `299110c434ed9a1825fcf90f272e5fbbd04065c53e69531ac78dd67915bbb789` | **changes requested** | SA; adversary SX; V | list A: SA-1 = SX-1 high, details withheld; SA-2 = SX-6 medium. List B: SA-7 info | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/ai/mcp.rs` | G-SEC | `0a8d69bb4d9196d46bd4fbff71dfcde37283b1cccf08758d778a8af91cccaf4e` | **changes requested** | SA; adversary SX; V | list A: SA-4 = SX-8, SX-7 medium. List B: SX-9 medium; SA-8 info | [U5](U5-ai-discovery.md) |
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
| `crates/aegisq-report/src/diff.rs` | G-SEC | `5450bc98f6c41edcc47ca39549777b7a713413a2a0a72dd956f9099e8aee7ff1` | **changes requested** | RA; adversary RX; V | list A: RX-1 = RA-2 medium (new). List B: RA-3 = RX-4 medium; RA-4, RA-5 low | [U7](U7-reports.md) |
| `crates/aegisq-report/src/json_in.rs` | G-SEC | `4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-bench/src/providers/external.rs` | G-SEC | `8346096cca2ff5c249d9bd2e67f84d7f1b3c290e7bd6e6ca3c924efff1943f9b` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-report/src/cbom_in.rs` | G-SEC | `682c4b33882f1c56ac7a4dc71518c47d6f1785db2bd5f5d136167ff21bfb2f66` | **changes requested** | RA; adversary RX; V | list A: RX-2 medium. List B: RA-6 low; RX-5, RX-6 = RA-8 info. Dissent: RA approves | [U7](U7-reports.md) |
| `crates/aegisq-policy/src/rules.rs` | G-SEC | `681f15b9226be041a2028ec2a770fdcdc759c92ec0b5a77dbfc521697c81650e` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U9](../2026-12-26-328392d/U9-policy-rules.md) |
| `crates/aegisq-policy/src/beside.rs` | G-SEC | `dfd5678d9ac0cdb368a5864964d1a304eaef97fc38a742ed13023337e091357a` | **changes requested** | RA; adversary RX; V | list A: RA-1 medium (new), RX-3 low. List B: RA-7 low | [U9](U9-policy-rules.md) |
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

Without a gate, reviewed all the same: `crates/aegisq-discovery/src/source/lexical.rs`, `793a00974ba4e491b239ed3e6da6e147006f5a2a1ee9cace3af74e5e355acec6`, changes asked for ([U3](U3-source-lines.md)).

## Dissent

| Path | Dissent | Decision |
|---|---|---|
| `cbom_in.rs` | RA approves | changes requested for RX-2, which RA did not try |
| `untrusted.rs` | none on the verdict; MB and MX hold MA-2 and MA-3 for low, MA holds MA-3 and MA-4 for high | medium |
| `diff.rs` | RA holds RX-1 = RA-2 for low | medium |
| `lexical.rs` | SA holds SX-2 = SA-3 for medium | high: common older PHP, default mode, "complete", and a gate that passes |
| `nesting.rs` | SX holds SA-2 = SX-6 for low | medium, as SA: it gives a way round the limit |

## Reviewers

MA and MB read `untrusted.rs`, each without knowledge of the other; RA `diff.rs`, `cbom_in.rs` and `beside.rs`; SA the parser, Terraform, MCP and `lexical.rs`. Three adversaries (MX, RX, SX) tried to break the same files. V is the lead, who checked the old findings, repeated the findings of list A and most of list B, and decided. Reports: [reviewers/](reviewers/). Units: [U1](U1-material.md), [U3](U3-source-lines.md), [U4](U4-terraform-kms.md), [U5](U5-ai-discovery.md), [U7](U7-reports.md), [U9](U9-policy-rules.md).

## Limits of this review

- The 52 unchanged paths were compared by hash only.
- SA-1 = SX-1: the published crate has the same behaviour, so form, times and cause are not in this repository. The owner has them. EXT-F3 and U2b-4 stay withheld as before.
- Not every file was read from the first line to the last; each report says what was. For `terraform.rs` only the change was read.
- No long fuzz run, no whole test suite, no Windows or macOS, no side channels. The author's local run and the hosted runs were not repeated or looked at by this review.
- Neither Terraform nor the MCP bridges were run; `uvx` was, by one reviewer.
- Severity is a judgement. The masking findings need a finding on or near the line before a report shows it.
