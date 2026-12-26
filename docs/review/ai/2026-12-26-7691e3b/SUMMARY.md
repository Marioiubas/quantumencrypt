# Independent AI review of the tenth candidate (7691e3b): summary

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `7691e3bca1432dcc9927b1383cd8ef44b5518165d9bbf3425926f5df711ed456`, implementation digest `99496d2a80c92ad34ac1806b293545e9a9652cdab79eff1faba4ef59d9ed32d6`, 211 files. The lead checked the digest, the hash of every gated file, and that the commits after it change no product code.
- **Result:** of 59 gated paths, **13 are approved now**, **40 were approved earlier and are unchanged**, and **6 have changes requested**. No path is "not reviewed", but the 40 were not read again.
- **One of the 6 had an approval:** `kms/terraform/values.rs` has not changed since the last review, which approved it. That review overlooked a fault of high severity. The entry it proposed should not be recorded.
- **Proposed ledger entries** for the 13: [ledger-entries.toml](ledger-entries.toml). Only the owner records them.
- **Better than the last candidate:** the time faults of the last list are gone at their cause, the new clock leaves no wrong state behind, and no panic was found in several hundred thousand altered files. An adversary tested the probe and the data policy for the first time in this series and found nothing above "info".

## Is the fuzz campaign worth starting now? No

**Two findings of high severity let a small archive hold a scan for a minute or more, and the comparison of two reports lost gates that worked in the last candidate.** Their fixes change the code, and that would reset the hours.

The fuzz targets themselves are no obstacle this time:

| Hosted run | Commit | Result |
|---|---|---|
| fuzz, 51948426187 | `3ee066b` | **all 40 targets succeeded** (900 s each), among them the three targets that stopped last time (`elf_pe`, `redact`, `hcl`). The step of `ast_python` took 39 minutes for its 900 s, 30 in the run before; the cause was not looked into |
| CI, 51948384790 | `3ee066b` | **failed**: 8 jobs passed, 2 failed ("Experimental features (all at once)", "Tests (with Go interop required)") |

**LEAD-1, the CI failure.** Both jobs stop at the test `adversarial_two_megabyte_inputs_finish_in_time`, limit 2 seconds: C# 2.89 s and 2.67 s, Rust 2.07 s. In the run for the last candidate both jobs passed. The lead measured about 10 percent more CPU time than before for the C# input and no difference for the Rust input. So it is mostly the speed of the hosted machine, with too little room in the limit. The limits are inside gated files (`ast/csharp.rs:668`, `ast/rust.rs:679`), so a change of them needs a new pin as well.

## List A: change the code before the campaign

### A1. Must be changed

"New" means that the last candidate did this right. All were repeated by the lead with the built program.

| ID | Severity | Since | Place | What | Report |
|---|---|---|---|---|---|
| V-1 | **high** | older | `kms/terraform/values.rs:752` | definitions of one name are walked before they are paid for: a zip of 57 KB takes 68 s | [U4](U4-terraform-kms.md) |
| XR-1 | **high** | older | `binary/limits.rs`, ungated; `ast/mod.rs:98` | no total time for an archive: 15 KB take 44 s, "complete"; more members take longer without a limit | [U3](U3-archives-images.md) |
| PB-1 | medium | **new** | `report/src/diff.rs:663-673`, `cbom_in.rs:1043` | a 3DES suite is read as SSLv3; SSLv3 that is newly allowed is "unchanged" | [U7-U8](U7-U8-vectors-reports.md) |
| XG-1 | medium | **new** | `report/src/diff.rs:705`, `:723` | a smaller key is "unchanged": 3DES 168 to 56, ECDSA 192 to 160 | [U7-U8](U7-U8-vectors-reports.md) |
| PB-3 | medium | **new** | `report/src/diff.rs:731-755` | a CBOM of 2.2 MB takes 42 s of CPU, before 1.2 s | [U7-U8](U7-U8-vectors-reports.md) |
| PB-2 | medium | **new** | `core/src/algorithm/names.rs:903-914`, ungated | a number of an OID is read as a key size; hides 4096 to 1024 bits | [C1](C1-classification.md) |
| XG-2 = V-5 | medium | older | `report/src/cbom_in.rs:651` | SHA-3 with 512, then 256 is "improved" | [U7-U8](U7-U8-vectors-reports.md) |
| XS-1 | medium | older | `kms/terraform.rs:984` | an RSA key in a list in a list is lost, or reported as AES-256-GCM | [U4](U4-terraform-kms.md) |
| SA-1 | medium | older | `ai/mcp.rs`, `argument_addresses` | the gate passes a server whose address was not read | [U5](U5-ai-discovery.md) |
| XS-2 | medium | older | `ai/endpoint.rs:69`, ungated | `https://approved\@other/` passes the list of hosts | [U5](U5-ai-discovery.md) |
| XS-3 | medium | older | `ai/mcp.rs:2304` | `PREFIX`, `XDG_CONFIG_DIRS` change the registry; the package stays "pinned" | [U5](U5-ai-discovery.md) |
| UA-1 = UB-1 = V-2 | medium | older | `core/src/untrusted.rs:590`, `:1706` | a command's secret in escaped quotes is shown | [U1](U1-material.md) |
| UB-3 = UA-2 | medium | older | `core/src/untrusted.rs:1970` | `curl -u` shows digits, and what follows a variable | [U1](U1-material.md) |
| UB-2 | medium | older | `core/src/untrusted.rs:2214` | a tab hides an assignment | [U1](U1-material.md) |
| XA-3 | medium | older | `core/src/untrusted.rs:1275` | `.withPassword("x")` is shown | [U1](U1-material.md) |
| XA-1 | medium | older | `source/imports.rs`, ungated | a Python import continued with a backslash is lost in files with CRLF | [U2](U2-syntax-analysis.md) |
| XA-2, with XA-5 | medium | older | `source/lexical.rs`, ungated | a comment in a wrapped call hides the call | [U2](U2-syntax-analysis.md) |

### A2. Low, small, and best done in the same change

They would not justify a new candidate on their own: **HB-1** = HA-1 = XS-4 (the limit on object keys counts bytes), **RA-1** = XR-3 (a PEM header in a GNU long name), **SA-2** (an alias in two forms of Unicode, new), **V-4** (an OID with `urn:oid:`, against POLICY.md), **LEAD-1** (the limit of the time tests).

## List B: can be written down as known limits

- **Not known yet, nothing false is said, or the file is counted:** XA-4 (= U1A-4, already listed), XA-6 to XA-8, UA-3 to UA-5, UB-4, UB-5, SA-3, SA-4, V-3, V-8, V-9, PB-5 to PB-7, XG-4, XG-5, XG-7, XS-5, XS-6, RB-1, XR-2, HA-3, HA-4 = HB-3, HB-2 = HA-2, XP-1, XP-3.
- **New, on the safe side or without effect on a result:** UA-6, UA-7, UA-8, PB-4, XG-3, XG-8, RA-3, RB-2.
- **Info:** UB-6, RB-3 = RA-2, RB-4, XR-4, SA-5, XG-6, XP-2, HB-4.
- **Texts that say more than the code does (V-6, V-7).** These need no new hours where the text is not in a product file: `docs/POLICY.md` (a report with other counts gets a warning), `docs/design/signing.md` step 8 (a repeated key is refused), `docs/THREAT_MODEL.md` T2 (the comment lists all forms), T13 (number of connections), T31 (slow only with "many large archives"), and the header of `ai/mcp.rs` on `context_servers`.

## Causes behind several findings

1. **A budget counts steps, not work.** V-1, HB-1, PB-3. This is the fifth round with this class. The clock was to be the net under it, but **no reader in `kms/` looks at it**, and it is one for each member. Two things would close more than single fixes: a `tick()` wherever a budget is charged, and **one time limit for a whole artefact** that its members share.
2. **A fix covers the example, not the cause.** SA-1 (of U45A-2), UA-1 and UB-3 (of X1-1), XG-2 (of X4-4), RA-1 (of U3A-4).
3. **A fix brings a new fault.** PB-1 (of U89A-2), XG-1 and PB-3 (of X4-4), PB-2 (of X4-2), SA-2 (of U2A-3). For `diff`, a test that every pair which failed the gate in the last candidate still fails would have found PB-1 and XG-1.

## Gated paths

"Approved earlier, unchanged" means that an earlier AI review approved exactly this content. These files were **not read again**, except where a report says so.

| Path | Gate | SHA-256 | Verdict | Reviewers | Open findings | Report |
|---|---|---|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | G-CRYPTO | `a51a108bf968b5895adda05c6907284d072759e9605bbda062a463cf2f16b151` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C1](../2026-12-26-328392d/C1-classification.md) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | G-CRYPTO | `0b5a41c9d0afbaf1b2490427b8cd63b3aa7fc6cda804f03cd20a57f0b425aebf` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C1](../2026-12-26-328392d/C1-classification.md) |
| `crates/aegisq-core/src/one_reading.rs` | G-CRYPTO | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/document.rs` | G-CRYPTO | `4994776634d7a424366900b54a8555fa70bbd0729ef72903d6c2f74e46a9edfe` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U9](../2026-12-26-328392d/U9-policy-rules.md) |
| `crates/aegisq-discovery/src/material.rs` | G-SEC | `f78597efed241b0a81d6e8dd5cd3c52fe54076841a6c0609059f61bdebc78fd0` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-discovery/src/material/shapes.rs` | G-SEC | `522e4ca86796ab20e0e544b2016d305ae013575aa27a0150ffac58d8073d4154` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-core/src/untrusted.rs` | G-SEC | `7b16637894bfbd57ac7270fa9e153d45d5ac169d1dc0e5d6b9d74450e3147329` | **changes requested** | UA, UB; adversary XA; V | UA-1 = UB-1 = V-2, UB-2, UB-3 = UA-2, XA-3 medium; XA-4 medium, known before as U1A-4; UB-4, UB-5, UA-3 to UA-6, XA-6, XA-7, SA-4, V-3, V-8 low; UA-7, UA-8, UB-6 info | [U1](U1-material.md) |
| `crates/aegisq-discovery/src/ast/mod.rs` | G-SEC | `76648ccd3a96fd1c7b11a9e9b16b17b49df858e89a539d105c81a2ca6b4f1416` | approved earlier, unchanged | lead: hash compared only | see the earlier report; XR-1 touches it | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/process.rs` | G-SEC | `2947d0f7107269c0782c41c6a089586deacb4acddceebcc3a237bb29652d1abf` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/python.rs` | G-SEC | `7ec487810af9d5aafd52246503e7965b6923e3a79d63b8869e7291afdab55aeb` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/java.rs` | G-SEC | `95c853987e064e45dad4abd0bc7ece576183a31970889d27f839594dd4a0ed3c` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/go.rs` | G-SEC | `0b74d01c0453650593ef0a7e289b4daa3e145836381c0a32e700a4297fa4f4dd` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/typescript.rs` | G-SEC | `fad70cd34821262edac53e69d67ea7d8ceb13bc1bf1960c480efd270812a1f60` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/csharp.rs` | G-SEC | `adaff3cf69ca9fcf4535bf2ca34c76d33a181a17e72ff8348072b1a3c0c5461c` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/rust.rs` | G-SEC | `96572af8766ae1af5d09b827bd7ac408e9dee1c145ecd55206fbb87b0bb9be86` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | G-SEC | `c8088f99dcc46ae1357fa176a25be6355a067ef7dfe679587102275676775ef8` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | G-SEC | `3338f7b6720f778ce0890029b82ebd64237da2262e6c1a8f8b42d257dba0af86` | approved | RA, RB; adversary XR; V | RB-1 low; RA-3, XR-4 info | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/archive.rs` | G-SEC | `c12fad3b26d2929a04252e27dc0868a4ee7fe1fe93fb28699dffbafa0224d1fd` | approved | RA, RB; adversary XR; V | RB-4 info | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/names.rs` | G-SEC | `fac6f4a8e3b469b2e68e843b9f9d95672b991f5da26e381d9d861504b7149d2e` | approved | RA, RB; adversary XR | none | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/jar.rs` | G-SEC | `3f750004ae8c6d393af3126443f7627e90c785838081c4ad9e285d138b0b9194` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U3](../2026-12-26-328392d/U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/oci.rs` | G-SEC | `f90dcde705cb3c5c0726ea5ad796f11df03086cbab2d974b1e873f0e39e61a6b` | approved | RA, RB; adversary XR; V | RA-1 = XR-3 low; RB-2, RB-3 = RA-2 info. Dissent: **RA requests a change** (RA-1) | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/kms/terraform.rs` | G-SEC | `8e34b54460a695f14ed5d593a1cc7e89ff579e1368aec318d268e5a808b58f12` | **changes requested** | HA; adversary XS; V in part | XS-1 medium; HA-3 info. Dissent: HA approves, without XS-1 | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | G-SEC | `ebf3955abf8c859ebdc2952fddd0afd5161e1c80482096b1de420b8e6273d897` | **changes requested** (approved earlier, unchanged) | V, lead; adversary XS | V-1 **high** | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | G-SEC | `652a252eb073a72f13a66f28e37b67de66959cfead17f05663d1ca2aa7a9b651` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-328392d/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/expr.rs` | G-SEC | `aa48382c5328769134792725c77829efc7de8b491b12266792540f3f713829f5` | approved | HA, HB; adversary XS | none | [U4](U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/template.rs` | G-SEC | `0ee11ae71f23145416e7c4117a5c00c29e901354f7733e8c11eee5951e416eb6` | approved | HA, HB; adversary XS | HA-4 = HB-3 info | [U4](U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/nesting.rs` | G-SEC | `86ebd837866cc264c0161e58cfd3c939d8a1dd726f305f2ac1226186efee96ce` | approved | HA, HB; adversary XS | HB-1 = HA-1 = XS-4 low. Dissent: **HB requests a change** (HB-1) | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/ai/mcp.rs` | G-SEC | `c1f55cdbfba7e683793ca77b8f36913e2d36756607f0e6c243a9f845c23327aa` | **changes requested** | SA; adversary XS; V | SA-1, XS-3 medium; XS-5, XS-6, V-6 low; V-9 info | [U5](U5-ai-discovery.md) |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | G-SEC | `5000e67046abe1361231a0c566717df6759772f325923be0808b9097ccdf0d20` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-discovery/src/ai/callsite.rs` | G-SEC | `3964487a8b67e4059d9ad436ec43b13234d2c261add149cc1285c20fc17c6de2` | approved | SA; adversary XS; V | SA-3 low | [U5](U5-ai-discovery.md) |
| `crates/aegisq-probe/src/allow.rs` | G-SEC | `064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/lib.rs` | G-SEC | `294f40fc406fa6e2ccf8e96d2a3cf0f2fdaa34421f72a3801bcdab50cfc761ca` | approved | HA, HB; adversary XP; V | XP-1 info | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/tls.rs` | G-SEC | `ff6f21cac66f9d6db685167eb059518191652e369f92867f2e7d051f232e2606` | approved | HA, HB; adversary XP; V in part | HB-2 = HA-2 low | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/ssh.rs` | G-SEC | `8bf57ef2bcf4e44a57a5792a840e82350cc9db14baaa3271e4af46fa4ed790f4` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U6](../2026-12-26-328392d/U6-probe.md) |
| `crates/aegisq-probe/src/legacy.rs` | G-SEC | `6c0a764280566750a21c019909db9f51702b7f94b4bed4ecede7ae510bf21819` | approved | HA, HB; adversary XP; V | HB-2 = HA-2 low | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/tls12.rs` | G-SEC | `e0115714d9b402308f1e52ae0b33ad96dab14365aaec00b95051c9636a055e7b` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U6](../2026-12-26-328392d/U6-probe.md) |
| `crates/aegisq-probe/src/mask.rs` | G-SEC | `4b1ddd470e81654e3a925e5b863ae42ad24b8ac1864ba038b66eaab844883570` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-probe/src/socks.rs` | G-SEC | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/mod.rs` | G-SEC | `3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/smtp.rs` | G-SEC | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/ldap.rs` | G-SEC | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/postgres.rs` | G-SEC | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-bench/src/acvp.rs` | G-SEC | `c2174ed05a9d6d343ad814af9d3798c895dfe00756d126eb9df7d210b8d2041f` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-report/src/diff.rs` | G-SEC | `5d4c23e207d84276ac8f9a5eb3c15de708a513536d867e89c3bc4585c8e46f34` | **changes requested** | PB; adversary XG; V | PB-1, PB-3, XG-1 medium; PB-4, PB-6, PB-7, XG-3, XG-7 low; XG-8 info. Dissent: V approves the changes, without PB-1, PB-3, XG-1 | [U7](U7-U8-vectors-reports.md) |
| `crates/aegisq-report/src/json_in.rs` | G-SEC | `4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-bench/src/providers/external.rs` | G-SEC | `8346096cca2ff5c249d9bd2e67f84d7f1b3c290e7bd6e6ca3c924efff1943f9b` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-report/src/cbom_in.rs` | G-SEC | `6f3504f6f7ad5bf1eb9f18af19fe7540324cc224df6bc3c2273b0acaee4e29d9` | **changes requested** | PB; adversary XG; V | PB-1, XG-2 = V-5 medium; PB-5, XG-5 low. Dissent: V approves the changes, without PB-1, XG-2 | [U7](U7-U8-vectors-reports.md) |
| `crates/aegisq-policy/src/rules.rs` | G-SEC | `681f15b9226be041a2028ec2a770fdcdc759c92ec0b5a77dbfc521697c81650e` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U9](../2026-12-26-328392d/U9-policy-rules.md) |
| `crates/aegisq-policy/src/beside.rs` | G-SEC | `034b32160465486e68016c34397ea9ff03262022fb73c88075e958b652e5d65a` | approved | PB; adversary XG; V | PB-5, XG-6, V-4 low | [U9](U9-policy-rules.md) |
| `crates/aegisq-core/src/recognised.rs` | G-SEC | `09a9bac2c8bd41c9f8ed4d7b8194bc4b2d5506f65a220d68470b550ead65a1fa` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-policy/src/evidence.rs` | G-SEC | `bb7121de5bb5b306857c2100124e385fb0556d55179a5f42b7c55babc1596757` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U9](../2026-12-26-328392d/U9-policy-rules.md) |
| `crates/aegisq-policy/src/data/format.rs` | G-SEC | `b9dcdb21e1a1b007d9d660554da639f22e2602564ba83309ef8d4ac568ba5665` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U10](../2026-12-26-328392d/U10-data-policy.md) |
| `crates/aegisq-policy/src/data/resolve.rs` | G-SEC | `66eec7c42f203d16fafcb1af5e8238425c93dc3ea7712ea46c0c2a0c57d37323` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/data/engine.rs` | G-SEC | `b79e916f03c89eca68ed111731cc4911831a8a0e0e798468cea7e03bef3fc3fb` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U10](../2026-12-26-328392d/U10-data-policy.md) |
| `crates/aegisq-policy/src/data/flowset.rs` | G-SEC | `2e5d6e05d74aef7390aeef7ed895ecfb9fe6c29c147c2705c61f6c8b4723aa6d` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/data/fixture.rs` | G-SEC | `8a242195baeec2a62947441cbcccd02c92a8738950558f4475e9b8e13929d977` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-policy/src/data/replay.rs` | G-SEC | `e5dfcd5595a43c22eb93ffd2e66b51e9a11a85f3963ff5b84ccabece57cd67ea` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U10](../2026-12-26-328392d/U10-data-policy.md) |
| `crates/aegisq-report/src/attest.rs` | G-CRYPTO | `23bc865529323aa8e353a50013c425ceff74e89122a3580902d27d5b06e794c5` | approved | PB; adversary XG; V | CA-4 of the last review low (V-7: a text to correct) | [C2](C2-attest.md) |
| `crates/aegisq-cli/src/cmd/attest.rs` | G-CRYPTO | `8fdec676b5636364886494a29b07b3e1820b5403443bc5dd7ec56d3d607fb764` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C2](../2026-12-26-328392d/C2-attest.md) |

## The findings of the review of 328392d

"Fixed" means that the cause is gone: V ran the old input with both versions and tried other spellings, tables and callers. Details and inputs: [V](reviewers/V.md).

| Finding | Result |
|---|---|
| U3A-1 | fixed |
| X3-1, U45A-1 | fixed |
| U3B-1 | fixed |
| X2-1 | fixed |
| U45A-7 | fixed |
| U2A-1 | fixed |
| U2A-2 | fixed; the rest (own arguments over 16 lines) is described truly |
| U89A-1 = X4-3 | fixed |
| X4-2 | fixed, but the fix brought PB-2 (medium, new) |
| X4-5 | **partly**: V-4 (low) |
| X4-4 = U89A-3 | **partly**: XG-2 (medium), and the fix brought XG-1 and PB-3 (medium, new). The answer "compares strength now, for every family it knows" is **not accepted** |
| U45A-2 | **partly**: SA-1 (medium). V alone would have called it fixed |
| U1A-1 = U1B-2 = X1-2, U1A-2 | **partly**: V-3 (low); U1A-2 fixed |
| X1-1 = U1A-3 = U1B-1 | **partly**: UA-1, UB-3 (medium) |
| U9B-1, U9B-2, U9B-3 | fixed |
| CA-2 | fixed |
| U89A-2 | fixed for its inputs, but the fix brought PB-1 (medium, new) |
| U3B-3 | fixed; the build with overflow checks was run on the new version only |
| L-1 | fixed by reading and by the hosted run of the target `redact`; the old fault was not shown again |
| X3-5 | fixed; XS-3 is another way to the same false "pinned" |
| CA-1 = X4-1 | fixed |
| U3B-2 = U3A-5 | fixed |
| U2A-3 | **partly**: SA-2 (low, new) |
| U45A-3 | **partly**: SA-1 |
| X1-3, X1-4, X1-5 | **partly**: UA-3, V-8, XA-6 (low) |
| X1-6 = U2A-4 | fixed |
| X3-4 | fixed |
| U3A-4 | **partly**: RA-1 (low) |
| U6A-1 = CB-3 | fixed for its input; the rest is HB-2 (low) |
| U6A-2 | fixed |
| U4-F1 to U4-F3 | fixed for all inputs that were tried; the limit on object keys leaves HB-1 (low) |
| U3B-4, U3B-9 (texts) | answers accepted |
| U45A-4 (text) | **partly**: V-6 |
| U6A-3 (text) | **partly**: T34 and ALLOWLIST.md are right, T13 is not |
| EXT-F3 | open; software of others, details withheld |

**What the author claims beyond the list:**

| Claim | Result |
|---|---|
| White space of several bytes, PE libraries without functions, long library names | fixed |
| The clock is a net under all budgets | true where a reader looks at it. **Not accepted for U45A-5**: Terraform does not (V-1) |
| The limits of list B are "not hidden by a claim that is false" | true for most that were run. **Not accepted** for the texts in V-7 |
| Open: U1A-4, U1A-5, U1B-3, U1B-4, X1-7 to X1-11, X3-2, X3-3, U3A-2, CA-3, X4-7, X4-9 | answer accepted; U1A-5 and U1B-4 are better than said for the inputs that were tried |
| Open: CA-4 = X4-8, CB-2 | accepted as limits; the documents say otherwise (V-7) |
| Open: U1B-6, U45A-6, U3A-3, U3B-5, U89A-4, X4-10, the rest of U2A-5 and U3B-6, and what an earlier answer lists | **not run**; taken over as open |
| No adversary for the probe and the data policy, mutation run not repeated | true then; an adversary has tested both now |

## Which other code should be gated

The list of the last review stands. Of the 17 findings on list A1, **5 have their cause wholly or partly in files without a gate**: `binary/limits.rs`, `algorithm/names.rs`, `ai/endpoint.rs`, `source/imports.rs` and `source/lexical.rs`. `core/src/clock.rs` is new and belongs on that list. An approval of the gated files says nothing about these.

## Dissent

| File | Who | Decision of the lead |
|---|---|---|
| `binary/oci.rs` | RA requests a change for RA-1; RB approves; XR: list B | approved, RA-1 on list A2 |
| `parser/nesting.rs` | HB requests a change for HB-1; HA and XS: list B | approved, HB-1 on list A2 |
| `kms/terraform/values.rs` | V requests a change; XS found nothing | changes requested; the lead repeated V-1 |
| `kms/terraform.rs` | HA approves; XS requests a change | changes requested; the lead repeated XS-1 |
| `diff.rs`, `cbom_in.rs` | V approves the fixes; PB and XG request changes | changes requested |

The owner may see the first two otherwise. If list A is changed anyway, both should be in it.

## Limits of this review

- **Reviewers:** 14 AI reviewers under one lead. `untrusted.rs`, the archive and image readers, the vendored parser and the TLS code of the probe had two reviewers without knowledge of each other and an adversary. The other changed files had one reviewer and one adversary. V checked the old findings and is not independent of the last review.
- **A mistake of the lead:** the first program of the old version contained the new Terraform parser. A clean one was built, and all `.tf` comparisons quoted in this summary and in the unit reports are from it. The report HA was written before that.
- **Small breaches of the rules by reviewers:** UB and XP saw some titles of commits, which they were told not to read. Both reported it.
- **Approval of a changed file** covers the changes and what they touch. How much of the rest was read is in each reviewer's report. In `archive.rs` only comments changed.
- **The lead** repeated all findings of high and medium severity with the built programs, read the changes before the author's answer, and found nothing alone in that first pass. The low findings were repeated only in part.
- **The unit tests of the repository were not run here** as a whole. `cargo xtask candidate` passed, and the hosted CI run is reported above.
- **Terraform was not available.** What it accepts is from the knowledge of the reviewers.
- **Not done:** long fuzzing, a member that really runs for 120 seconds, other systems than Linux x86-64, images from a registry, OpenSSH, side channels, third-party libraries. The held-out and independent corpora were not opened.
- Times are from a shared machine with 4 cores and vary.
- Fixes are proposals. None was built. "Older" was tested against `328392d` only.
