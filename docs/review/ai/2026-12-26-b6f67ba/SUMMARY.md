# Independent AI review of the eleventh candidate (b6f67ba): summary

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `b6f67ba5c9fd334a2ae8ecd2bd54f8048f95ecba0fc63c7e7805d7f59d277698`, implementation digest `9ff79dff1d06cc159d79eb8b63c7d9e5581eb05edd569bb10886e7af96f5aa37`, 212 files. The lead checked the digest, the hash of every gated file, and that the packages in `b2c5c95` change no product code.
- **Result:** of 59 gated paths, **9 are approved now**, **45 were approved earlier and are unchanged**, and **5 have changes requested**. No path is "not reviewed", but the 45 were not read again.
- **No finding of high severity.** Six of medium severity need a change of code. Two of them are, wholly or in one form, faults that this candidate brought.
- **Two of the 5 were approved in the last review:** `policy/src/beside.rs` and `vendor/hcl-edit/src/parser/nesting.rs`. Both have changed since, but XP-2, XP-3 and KX-1 are in the versions of the last review too, which overlooked them. The entries it proposed for the two should not be recorded.
- **Proposed ledger entries** for the 9: [ledger-entries.toml](ledger-entries.toml). Only the owner records them.
- **Better than the last candidate:** of the 40 old findings that were on list A or that the author claims, 28 are closed, 10 are closed in part, one answer is accepted, and for one the lead could not show a difference. Both faults of high severity are gone. Masking hides far more, and in several hundred thousand altered files nothing panicked.

## Is the fuzz campaign worth starting now? No, but it is close

The seven changes of list A1 are small, most of them a few lines. They change gated files, and that would reset the hours. The hosted runs on `b2c5c95` (CI 51999272980, Fuzz 51999407806) both succeeded, so the targets themselves are no obstacle.

## List A1: needs a change of code before the campaign

| Finding | Severity | Age | Where | What | Report |
|---|---|---|---|---|---|
| UA-1 | medium | **new** | `core/src/untrusted.rs:1683` | `'DB_SECRETS={"password": "x"}'` in a literal shows the password; the last candidate masked it | [U1](U1-material.md) |
| XU-1 = UB-2 | medium | older, **new** with a tab | `core/src/untrusted.rs:1584` | `# password: Sommer2024=x9` is shown whole | [U1](U1-material.md) |
| KX-1 | medium | older | `vendor/hcl-edit/.../nesting.rs:142` | the rest of HB-1: a `.tf` file of 1.3 MB takes 48 s and is "complete" | [U4](U4-terraform-kms.md) |
| XP-2 | medium | older | `policy/src/beside.rs:205` | `AES-GCM` with 128 beside it passes a rule on `AES-128*`, and the pack `cnsa-2.0.toml` | [U9](U9-policy-rules.md) |
| XP-3 | medium | older | `policy/src/beside.rs:15` | two crafted reports of 442 KB hold `diff` for 146 s; time in the square | [U9](U9-policy-rules.md) |
| XP-5 | medium | older | `report/src/cbom_in.rs:1359` | a public key `RSA-1024` without `algorithmRef` passes every rule on RSA, and `diff` | [U7](U7-reports.md) |
| KR-2 | low | older | `discovery/src/ai/mcp.rs:2147` | the rest of SA-1: `--sse=${URL}` beside an approved address passes; one word to change | [U5](U5-ai-discovery.md) |

## List A2: cheap, and best done in the same candidate

They would not justify a new candidate on their own.

- **SX-2 (new)** and **SX-3 (new for one form):** a comment inside or before a wrapped call hides the call, and the scan says "complete". `source/lexical.rs`, no gate. Both are unusual to look at, but they lose findings that the last candidate had.
- **PA-2 (new):** a larger curve that is not known is called worse. One line in `diff.rs`.
- **PB-2 = PA-1:** a stated level that falls is not seen, and three texts say that it is. Correct the code or the texts.
- **XP-6:** a waiver by `paths` covers an asset without a place, against docs/SECURITY_ASSUMPTIONS.md.
- **KX-2 = KR-1:** `mcp_proxy` is not taken for `mcp-proxy`.

## List B: known limits

- **Medium, first to close or to write down:** XU-2 = UA-4 (`"SELECT DES_ENCRYPT(a, 'x')"` shows the key; the module text does not name it) and SX-1 (each archive has its own time; the author says so).
- **Reports and rules:** XP-1 = PB-4 ("improved" when a size is no longer given), XP-4 = PB-3, PB-1 (both on list B of the last review as XG-7), PB-5, PB-6, PA-3, PA-5 to PA-9, XP-8, XP-9.
- **Masking:** XU-3 (new), UB-1 = XU-6, UB-3, UB-4, UA-3, UA-5, XU-4, XU-5, XU-7.
- **Terraform and AI discovery:** KR-4, KR-5, KR-6, KR-7, KX-3 to KX-6, LEAD-2.
- **Archives and source lines:** SR-1 = SX-4 (new, only with `--no-syntax`), SR-2, SR-3, SR-4, SR-5, SX-5.
- What the last review and its answer list as open stays open. It was not run again unless it is named here.

**For the owner to know:** a digest that gets shorter and stays strong, such as BLAKE2b 512 to 256, no longer fails `diff --fail-on-new low`. It did in the last candidate. It is still "worsened", with priority `info`.

## What the causes have in common

1. **A budget counts steps, not work.** KX-1 and XP-3. This is the sixth round with this class. The clock does not help where one call into a library does the work, or outside discovery.
2. **A fix covers the example, not the cause.** KX-1 (of HB-1), KR-2 (of SA-1), XP-3 (of PB-3).
3. **A fix brings a new fault.** UA-1, the tab form of XU-1, XU-3, SX-2, PA-2. All were found by running the old and the new program on the same generated input. Only these, out of more than a million lines, is a good result; a test that keeps this comparison would have found them first.

## The findings of the last review

The names in the left column are those of the last review; this review uses some of them again for other findings (UA-1, UA-3, PB-1 and others). "Closed" is for the inputs of [the lead](reviewers/V.md) and the reviewers, not a proof.

| Old finding | Result |
|---|---|
| V-1 (high) | **fixed**, also for four other shapes |
| XR-1 (high) | **fixed** for one archive; many archives add up (SX-1, stated) |
| UA-1 = UB-1 = V-2, UB-2, UB-3 = UA-2, XA-3 | **fixed**; the fixes brought UA-1 (new number) and the tab form of XU-1 |
| XA-1, XA-2, XA-5 | **fixed**; two rare forms are lost instead (SX-2, SX-3) |
| XS-1 | **fixed**. The answer that all else there is counted: not accepted (LEAD-2, low) |
| SA-1 | **partly**: KR-2 |
| XS-2, XS-3 | **fixed** |
| PB-1, PB-2 | **fixed** |
| PB-3 | **partly**: fixed for the old input; XP-3 is another way to the same |
| XG-1 | **fixed** for bits and sizes. The answer that a stated level is compared: not accepted (PB-2 = PA-1) |
| XG-2 = V-5 | **fixed** |
| HB-1 = HA-1 = XS-4 | **partly**: KX-1 |
| RA-1 = XR-3 | **fixed** for text in ASCII; UTF-16 is SR-3 |
| SA-2, V-4 | **fixed** |
| LEAD-1 | answer accepted: computing time in place of elapsed time; a little less strict, and said so |
| XA-4, XA-6, SA-4 | **fixed** |
| UA-3 | **partly**: `PWD = {x}` with spaces and `Password={a.b}` are shown |
| UB-4 | not shown to be fixed by the lead, whose inputs were masked before as well; better in UB's generated files |
| UA-4, UA-5, UB-5, XA-7, V-3, V-8 | partly, as the author says; 30 of 32 forms are masked |
| XR-2, XG-3, PB-4, V-6 | **fixed** |
| V-7, CB-2 | **fixed**; the texts were compared with the code by reading |
| The rest under "Open" | accepted as limits, as in the last review |

## Every gated path

| Path | Gate | SHA-256 | Verdict | Reviewers | Open findings | Report |
|---|---|---|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | G-CRYPTO | `a51a108bf968b5895adda05c6907284d072759e9605bbda062a463cf2f16b151` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C1](../2026-12-26-328392d/C1-classification.md) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | G-CRYPTO | `0b5a41c9d0afbaf1b2490427b8cd63b3aa7fc6cda804f03cd20a57f0b425aebf` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C1](../2026-12-26-328392d/C1-classification.md) |
| `crates/aegisq-core/src/one_reading.rs` | G-CRYPTO | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/document.rs` | G-CRYPTO | `4994776634d7a424366900b54a8555fa70bbd0729ef72903d6c2f74e46a9edfe` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U9](../2026-12-26-328392d/U9-policy-rules.md) |
| `crates/aegisq-discovery/src/material.rs` | G-SEC | `f78597efed241b0a81d6e8dd5cd3c52fe54076841a6c0609059f61bdebc78fd0` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-discovery/src/material/shapes.rs` | G-SEC | `522e4ca86796ab20e0e544b2016d305ae013575aa27a0150ffac58d8073d4154` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-core/src/untrusted.rs` | G-SEC | `aca36ec07c8f381385a3661fd50589840048462c1572427f939b408e10fa500b` | **changes requested** | UA, UB; adversary XU; V | UA-1 (new), XU-1 = UB-2 medium, list A; XU-2 = UA-4 medium, list B; XU-3 (new), UB-1, UB-3, UB-4, UA-3, XU-4, XU-5, XU-7 low; UA-5 info. Dissent: UB approves | [U1](U1-material.md) |
| `crates/aegisq-discovery/src/ast/mod.rs` | G-SEC | `76648ccd3a96fd1c7b11a9e9b16b17b49df858e89a539d105c81a2ca6b4f1416` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/process.rs` | G-SEC | `2947d0f7107269c0782c41c6a089586deacb4acddceebcc3a237bb29652d1abf` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/python.rs` | G-SEC | `7ec487810af9d5aafd52246503e7965b6923e3a79d63b8869e7291afdab55aeb` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/java.rs` | G-SEC | `95c853987e064e45dad4abd0bc7ece576183a31970889d27f839594dd4a0ed3c` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/go.rs` | G-SEC | `0b74d01c0453650593ef0a7e289b4daa3e145836381c0a32e700a4297fa4f4dd` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/typescript.rs` | G-SEC | `fad70cd34821262edac53e69d67ea7d8ceb13bc1bf1960c480efd270812a1f60` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/csharp.rs` | G-SEC | `0ca585336489d0564acc9f48c23f3927943255c66181e798899d22b04ceb93a7` | approved | SR; V | none | [U2, U3](U2-U3-archives-sources.md) |
| `crates/aegisq-discovery/src/ast/rust.rs` | G-SEC | `62ed77c5984a10dff3e5cecdb50736372efc812fff1f374f1f0c0215b2357f4b` | approved | SR; V | none | [U2, U3](U2-U3-archives-sources.md) |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | G-SEC | `c8088f99dcc46ae1357fa176a25be6355a067ef7dfe679587102275676775ef8` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | G-SEC | `3338f7b6720f778ce0890029b82ebd64237da2262e6c1a8f8b42d257dba0af86` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U3](../2026-12-26-7691e3b/U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/archive.rs` | G-SEC | `c12fad3b26d2929a04252e27dc0868a4ee7fe1fe93fb28699dffbafa0224d1fd` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U3](../2026-12-26-7691e3b/U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/names.rs` | G-SEC | `fac6f4a8e3b469b2e68e843b9f9d95672b991f5da26e381d9d861504b7149d2e` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U3](../2026-12-26-7691e3b/U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/jar.rs` | G-SEC | `f934e5668ae6043433c15f122529aa6e05fd6a0876cc6ca3097572c62c318f64` | approved | SR; adversary SX; V | SR-4 info | [U2, U3](U2-U3-archives-sources.md) |
| `crates/aegisq-discovery/src/binary/oci.rs` | G-SEC | `a2394dc48e3fd6fe4a0b7500a14635159e937120f1491c7197060f3ccfa8f137` | approved | SR; adversary SX; V | SR-3 low | [U2, U3](U2-U3-archives-sources.md) |
| `crates/aegisq-discovery/src/kms/terraform.rs` | G-SEC | `20b43b06b448138e3dcc8ea3aa0102ffc592d009e5c85e961ad864b3f4295d8a` | approved | KR; adversary KX; V | KR-4, LEAD-2 low; KX-6, KR-7 info | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | G-SEC | `baaf2d421c4bcf3186d30640e2c1e1faa20bfb254f04204749ad956ad7b58277` | approved | KR; adversary KX; V | none | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | G-SEC | `652a252eb073a72f13a66f28e37b67de66959cfead17f05663d1ca2aa7a9b651` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-328392d/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/expr.rs` | G-SEC | `bdb4c45b52812f4b910a5f6277c356bc6e4f918082add8e7b201571d988500e5` | approved | KR; adversary KX; V in part | none of its own. Dissent: KX requests a change (KX-1) | [U4](U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/template.rs` | G-SEC | `0ee11ae71f23145416e7c4117a5c00c29e901354f7733e8c11eee5951e416eb6` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-7691e3b/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/nesting.rs` | G-SEC | `7b2209f9419db056588f48121d6192129448b923beb0242e4a14f626d1951388` | **changes requested** | KR; adversary KX; V | KX-1 = KR-3 medium, list A. Dissent: KR approves | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/ai/mcp.rs` | G-SEC | `63155062616f9a9645394761f0634d4dcfe290d84a4724e213fe1fdf3b0b48ef` | **changes requested** | KR; adversary KX; V | KR-2 low, list A; KX-2 = KR-1, KX-3, KX-4, KR-5 low; KX-5, KR-7 info. Dissent: KR approves | [U5](U5-ai-discovery.md) |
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
| `crates/aegisq-report/src/diff.rs` | G-SEC | `3b30445258c8ab323fee9829b070596ddc013465820f80d6602a9a17da4092ca` | approved | PA, PB; adversary XP; V | XP-1 = PB-4, XP-4 = PB-3, PB-5, PA-2 (new), PA-3, PA-5, PA-8 low; PB-6 info. Dissent: XP requests changes | [U7](U7-reports.md) |
| `crates/aegisq-report/src/json_in.rs` | G-SEC | `4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-bench/src/providers/external.rs` | G-SEC | `8346096cca2ff5c249d9bd2e67f84d7f1b3c290e7bd6e6ca3c924efff1943f9b` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-report/src/cbom_in.rs` | G-SEC | `4ccd8c470dcf5e2bf1c05e45dc9a75cce0986e6df22afc4c27fbed1ea041a9fc` | **changes requested** | PA, PB; adversary XP; V | XP-5 medium, list A; XP-6, PB-2 = PA-1, PB-1, XP-8, XP-9 low. Dissent: PA approves | [U7](U7-reports.md) |
| `crates/aegisq-policy/src/rules.rs` | G-SEC | `681f15b9226be041a2028ec2a770fdcdc759c92ec0b5a77dbfc521697c81650e` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U9](../2026-12-26-328392d/U9-policy-rules.md) |
| `crates/aegisq-policy/src/beside.rs` | G-SEC | `d9b0796cea5b1042509372438371d882bf16064b9f1f9ecdbe280457c51371e4` | **changes requested** | PA; adversary XP; V | XP-2, XP-3 medium, list A; PA-9 info. Dissent: PA approves | [U9](U9-policy-rules.md) |
| `crates/aegisq-core/src/recognised.rs` | G-SEC | `09a9bac2c8bd41c9f8ed4d7b8194bc4b2d5506f65a220d68470b550ead65a1fa` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-policy/src/evidence.rs` | G-SEC | `d5490b45c64f08f439aa8f0f793d2efb4ca136b75ccf53cbebfe4426999492db` | approved | PA; adversary XP; V | PA-6, PA-7 low | [U9](U9-policy-rules.md) |
| `crates/aegisq-policy/src/data/format.rs` | G-SEC | `b9dcdb21e1a1b007d9d660554da639f22e2602564ba83309ef8d4ac568ba5665` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U10](../2026-12-26-328392d/U10-data-policy.md) |
| `crates/aegisq-policy/src/data/resolve.rs` | G-SEC | `66eec7c42f203d16fafcb1af5e8238425c93dc3ea7712ea46c0c2a0c57d37323` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/data/engine.rs` | G-SEC | `b79e916f03c89eca68ed111731cc4911831a8a0e0e798468cea7e03bef3fc3fb` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U10](../2026-12-26-328392d/U10-data-policy.md) |
| `crates/aegisq-policy/src/data/flowset.rs` | G-SEC | `2e5d6e05d74aef7390aeef7ed895ecfb9fe6c29c147c2705c61f6c8b4723aa6d` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/data/fixture.rs` | G-SEC | `8a242195baeec2a62947441cbcccd02c92a8738950558f4475e9b8e13929d977` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-policy/src/data/replay.rs` | G-SEC | `e5dfcd5595a43c22eb93ffd2e66b51e9a11a85f3963ff5b84ccabece57cd67ea` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U10](../2026-12-26-328392d/U10-data-policy.md) |
| `crates/aegisq-report/src/attest.rs` | G-CRYPTO | `23bc865529323aa8e353a50013c425ceff74e89122a3580902d27d5b06e794c5` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C2](../2026-12-26-7691e3b/C2-attest.md) |
| `crates/aegisq-cli/src/cmd/attest.rs` | G-CRYPTO | `8fdec676b5636364886494a29b07b3e1820b5403443bc5dd7ec56d3d607fb764` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C2](../2026-12-26-328392d/C2-attest.md) |

## Dissent

| Path | Dissent | Decision |
|---|---|---|
| `untrusted.rs` | UB approves | changes requested: UA-1 was repeated in three languages |
| `nesting.rs` | KR approves | changes requested: the lead measured 48 s |
| `expr.rs` | KX requests a change | approved: the cause is in `nesting.rs` |
| `mcp.rs` | KR approves, with KR-2 on list B | changes requested: a finding of list A that is not closed |
| `diff.rs` | XP requests changes (XP-1, XP-4) | approved: a known limit, and a wrong word for something no longer said |
| `cbom_in.rs` | PA approves | changes requested for XP-5 |
| `beside.rs` | PA approves | changes requested for XP-2 and XP-3 |

## Reviewers

UA and UB read `untrusted.rs`, PA and PB `diff.rs`, each without knowledge of the other. KR read Terraform, the HCL parser and AI discovery, SR archives, limits and source lines. Four adversaries (XU, XP, KX, SX) tried to break the same units. V is the lead, who checked the old findings, repeated every finding of list A and most of list B, and decided. Their reports are in [reviewers/](reviewers/). Units: [U1](U1-material.md), [U2 and U3](U2-U3-archives-sources.md), [U4](U4-terraform-kms.md), [U5](U5-ai-discovery.md), [U7](U7-reports.md), [U9](U9-policy-rules.md).

## Limits of this review

- The 45 unchanged paths were compared by hash only. The probe and the data policy were not attacked again.
- The files without a gate that carry decisions were reviewed as far as [U2 and U3](U2-U3-archives-sources.md), [U5](U5-ai-discovery.md) and [U7](U7-reports.md) say. An approval of the gated files says nothing about them.
- Some reviewers read parts of a file only; each report names them.
- No long fuzz run, no whole test suite, no Windows or macOS, no side channels. Of the hosted runs only the result was looked at.
- Neither Terraform nor the MCP clients and bridges were run. What they do is from their documentation or from memory where a report says so.
- The 146 s of XP-3 at 442 KB, the 82 s for 2 MB in KX-1 and the 228 s in SX-1 were measured by one reviewer each; the lead repeated smaller inputs of the same form.
