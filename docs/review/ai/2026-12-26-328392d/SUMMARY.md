# Independent AI review of the ninth candidate (328392d): summary

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622`, implementation digest `91f8f761b81266979ec719bcf5344756b68f09f35949ce1bc67457317086fbd1`, 209 files. The lead checked the digest, the hash of every gated file, and that the later package commit changes no product code.
- **Result:** of 57 gated paths, **28 are approved now**, **20 were approved earlier and are unchanged**, and **9 have changes requested**. One of the 9, the vendored parser `expr.rs`, was not read again: its earlier verdict is carried over.
- **Proposed ledger entries** for the 28: [ledger-entries.toml](ledger-entries.toml). Only the owner records them.
- **Much is better than in the last candidate.** All three findings of high severity of that review are fixed at their cause, and no crash of the release build was found in tens of thousands of altered files.

## Is the fuzz campaign worth starting now? No

**Two findings of high severity let one small file hold a scan for a minute or more. And three fuzz targets already stop within 15 minutes.** The hosted run 51881838469 (commit `856d383`, the same code) failed on:

| Target | After | Cause |
|---|---|---|
| `elf_pe` | about 13 min | integer overflow at `elf_pe.rs:1222`, which is U3B-3 |
| `redact` | about 15 min | an invisible character changes what is masked, L-1 |
| `hcl` | about 10 min | timeout in the Terraform path. The project does not publish the input, and nothing about it is written here |

The other 39 jobs of that run succeeded. In the hosted CI run 51881818334 nine jobs passed. The tenth, the full ACVP vector sets, failed because a download answered with HTTP 503; this says nothing about the code.

## List A: change the code before the campaign

### A1. Must be changed

| ID | Severity | Since | Place | What | Lead |
|---|---|---|---|---|---|
| U3A-1 | **high** | older | `binary/elf_pe.rs:601`, `:860`, `:1191`, `:1372` | ELF version tables: 2 MB take 61 s, a 33 KB archive over 60 s | run |
| X3-1, U45A-1 | **high** | partly **new** | `ai/callsite.rs:1732`, `:1793`, `:1811` | `scan --ai`: 61 KB take 20 s | run |
| U3B-1 | medium | **new** | `binary/oci.rs`, about 1378, 2174 | links in an image followed without a budget | run |
| X2-1 | medium | **new** | `binary/oci.rs:2044` | a JSON layer is parsed once for each hard link | run |
| U45A-7 | medium | older | `ai/endpoint.rs:431`, `:568`, ungated | time grows with the square of a YAML line | run |
| U2A-1 | medium | **new** | `source/lexical.rs:1300`, ungated | a weak call is lost and the scan says "complete" | run |
| U2A-2 | medium | older | `source.rs`, `source/dynamic.rs:19-21`, ungated | a call across the end of 16 joined lines is silent, against a stated rule | run |
| U89A-1 = X4-3 | medium | older | `report/src/cbom_in.rs:756-787` | the size of a key is lost: DSA-1024 passes the NIST pack | run |
| X4-2 (with X4-5) | medium | older | `core/src/algorithm/names.rs:880-890`, ungated; `cbom_in.rs:631-650` | RSA-512 beside `rsaEncryption` passes the NIST pack | run |
| X4-4 = U89A-3 | medium | older | `report/src/diff.rs:677-703` | a weaker curve is "unchanged" | run |
| U45A-2 | medium | older | `ai/mcp.rs:2046`, `:2554` | the gate passes a server whose address was not read | run |
| U1A-1 = U1B-2 = X1-2 | medium | older | `core/src/untrusted.rs:3572`, `:3973` | the secret that a function gives is shown | run |
| X1-1 = U1A-3 = U1B-1 | medium | older | `core/src/untrusted.rs:1640-1707` | `curl --user=a:x` and similar are shown | run |
| U9B-1, -2, -3 | low | **new** | `policy/src/beside.rs`, `rules.rs:927-937` | a waiver covers an algorithm that it does not name | run |
| CA-2 | low | **new** | `core/src/algorithm/names.rs:1670-1676`, ungated | a doubtful name reads as quantum-resistant | run |
| U89A-2 | low | **new** | `report/src/diff.rs:662`, `:677` | a good change is called "worsened" | run |
| U3B-3 | low | partly **new** | `binary/elf_pe.rs:1194`, `:1222`, `:1228` | integer overflow; stops the target `elf_pe` | read; hosted run |
| L-1 | low | older | `core/src/untrusted.rs` | stops the target `redact` | run |
| X3-5 | low | older | `ai/mcp.rs` (`MAX_NAMES`) | "pinned", although the registry is changed | run |

The target `hcl` must also be able to run its hours, or be taken out of the count openly. This depends on the owner's decision about U4-F1 to F3.

"Since: new" means that the last candidate did this right.

### A2. Low, small, and best done in the same change

They would not justify a new candidate on their own. Since the code changes anyway, fixing them now costs no hours: CA-1 (schemas built again for each line, new), U3B-2 = U3A-5 (names parsed at every look), U2A-3 (import with a letter outside ASCII, new), U45A-3 (hidden address after a flag), X1-3, X1-4, X1-5 (forms of secrets), X1-6 (the hash of a signature is dropped), X3-4 (false note), U3A-4 (false text), U6A-1 and U6A-2 (second certificate, new).

## List B: can be written down as known limits

- **Not known yet, nothing false is said:** X1-7 to X1-11, X3-2, X3-3, U45A-4 (correct the header), U45A-6, U3A-2, U3A-3, U3B-4 (correct the comment), U3B-5, U3B-9 (correct the text), U1A-2, U1A-4, U1A-5, U1B-3, U1B-4, U1B-6, U2A-5.
- **Bounded or on the safe side:** U45A-5, CA-3 = CB-1 = X4-6, CA-4 = X4-8, CB-2, U89A-4.
- **Info:** CA-5 to CA-8, CB-4, CB-5, U1A-6 to U1A-8, U1B-5, U1B-7, U3A-6, U3B-6 to U3B-8, U6A-3 to U6A-5, U89A-5, U9B-4, X3-6, X4-7, X4-9, X4-10.
- What RESPONSE.md of the last review lists as open.

Texts in gated files change their hash too, so they belong into the same change.

## Causes behind several findings

1. **A budget counts steps, not work.** U3A-1, X3-1, U45A-1, U3B-1, X2-1, U45A-7. This is the fourth round with this class. Terraform, where everything is paid in bytes before it is read, had no such finding this time. **The same principle for every reader would do more than single fixes.**
2. **A fix covers the example, not the cause.** GX-1, GX-2, GX-4, U5A-3, U1B-3, and the author's own fix for long symbol names in ELF files. Before a finding is closed, ask which other spellings, tables or callers have the same fault.
3. **A fix brings a new fault.** U2X-4 (U2A-1), U3B-7 (X2-1), GX-2 (U9B-1 to -3), V8-4 (U89A-2), CB-4 (CA-2). Running old and new program on the same generated files finds this class, if the generator breaks lines and quotes in enough ways: X1 compared 7,569 files and still missed U2A-1.

## Gated paths

"Approved earlier, unchanged" means that an earlier AI review approved exactly this content. These 20 files were **not read again**.

| Path | Gate | SHA-256 | Verdict | Reviewers | Open findings | Report |
|---|---|---|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | G-CRYPTO | `a51a108bf968b5895adda05c6907284d072759e9605bbda062a463cf2f16b151` | approved | CA, CB; adversary X4 | CA-3 low; CB-5 info. CA-2 and X4-2 have their cause in `algorithm/names.rs` | [C1](C1-classification.md) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | G-CRYPTO | `0b5a41c9d0afbaf1b2490427b8cd63b3aa7fc6cda804f03cd20a57f0b425aebf` | approved | CA, CB; adversary X4 | CB-5 info | [C1](C1-classification.md) |
| `crates/aegisq-core/src/one_reading.rs` | G-CRYPTO | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/document.rs` | G-CRYPTO | `4994776634d7a424366900b54a8555fa70bbd0729ef72903d6c2f74e46a9edfe` | approved | U89A, CA, CB; adversary X4 | none | [U9](U9-policy-rules.md) |
| `crates/aegisq-discovery/src/material.rs` | G-SEC | `f78597efed241b0a81d6e8dd5cd3c52fe54076841a6c0609059f61bdebc78fd0` | approved | U1A; adversary X1 | none | [U1](U1-material.md) |
| `crates/aegisq-discovery/src/material/shapes.rs` | G-SEC | `522e4ca86796ab20e0e544b2016d305ae013575aa27a0150ffac58d8073d4154` | approved | U1A; adversary X1 | U1A-5, X1-11 low; U1A-6 info | [U1](U1-material.md) |
| `crates/aegisq-core/src/untrusted.rs` | G-SEC | `3937799b0c7d570081503ca18b29336b9e73c06f3bd7c52fe97a4cbc54aa14ba` | **changes requested** | U1A, U1B; adversary X1 | U1A-1, X1-1 medium; X1-3, X1-4, X1-5, L-1, U1A-2, U1A-4, U1B-3, U1B-4, U1B-6 low; U1A-7, U1A-8, U1B-5 info | [U1](U1-material.md) |
| `crates/aegisq-discovery/src/ast/mod.rs` | G-SEC | `76648ccd3a96fd1c7b11a9e9b16b17b49df858e89a539d105c81a2ca6b4f1416` | approved | U2A; adversary X1 | none | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/process.rs` | G-SEC | `2947d0f7107269c0782c41c6a089586deacb4acddceebcc3a237bb29652d1abf` | approved | U1B, U2A; adversary X1 | none new; PB-6, PB-8 known | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/python.rs` | G-SEC | `7ec487810af9d5aafd52246503e7965b6923e3a79d63b8869e7291afdab55aeb` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/java.rs` | G-SEC | `95c853987e064e45dad4abd0bc7ece576183a31970889d27f839594dd4a0ed3c` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/go.rs` | G-SEC | `0b74d01c0453650593ef0a7e289b4daa3e145836381c0a32e700a4297fa4f4dd` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/typescript.rs` | G-SEC | `fad70cd34821262edac53e69d67ea7d8ceb13bc1bf1960c480efd270812a1f60` | approved | U2A; adversary X1 | none | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/csharp.rs` | G-SEC | `adaff3cf69ca9fcf4535bf2ca34c76d33a181a17e72ff8348072b1a3c0c5461c` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/rust.rs` | G-SEC | `96572af8766ae1af5d09b827bd7ac408e9dee1c145ecd55206fbb87b0bb9be86` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | G-SEC | `c8088f99dcc46ae1357fa176a25be6355a067ef7dfe679587102275676775ef8` | approved | U2A; adversary X1 | none | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | G-SEC | `f879b14801837af301297915941f0fa35d6b468adb7c2d93624dfb3a3a064e5c` | **changes requested** | U3A, U3B; adversary X2 | **U3A-1 high**; U3B-3, U3A-2, U3A-3, U3B-9 low | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/archive.rs` | G-SEC | `a938f3fb68729929fd4b45e607682e4ff8e12ade86ef48a19d5a484ab865ac9b` | approved | U3A, U3B; adversary X2 | U3B-4 low | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/names.rs` | G-SEC | `aad6fa9e09bcbbeedd377e140a4c472a6dfbddbc34d2fd8fe1054591956977d5` | approved | U3A, U3B; adversary X2 | U3B-2 = U3A-5, U3B-5 low | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/jar.rs` | G-SEC | `3f750004ae8c6d393af3126443f7627e90c785838081c4ad9e285d138b0b9194` | approved | U3A, U3B; adversary X2 | none | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/oci.rs` | G-SEC | `e1b01c585e689c747e0b5bb7bfd02d23241ac02ad05f4eb6a74510ccb9fa8b63` | **changes requested** | U3A, U3B; adversary X2 | U3B-1, X2-1 medium, new; U3A-4 low; U3A-6 info | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/kms/terraform.rs` | G-SEC | `2a43e9c3f4c7c979527c534c483505ea496667932407aa348a8e3d7ba76f54c5` | approved | U45A; adversary X3 | X3-3, X3-4 low | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | G-SEC | `ebf3955abf8c859ebdc2952fddd0afd5161e1c80482096b1de420b8e6273d897` | approved | U45A; adversary X3 | U45A-5, X3-2 low | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | G-SEC | `652a252eb073a72f13a66f28e37b67de66959cfead17f05663d1ca2aa7a9b651` | approved | U45A; adversary X3 | none | [U4](U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/expr.rs` | G-SEC | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | **changes requested** | carried over; hash compared only | U4-F1 to F3, open, details withheld; file unchanged | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/ai/mcp.rs` | G-SEC | `7b4afce1703c3d5ad4e67f4f221f9dc9c5612aca76a7af0c1c6ee6bdd5dfa687` | **changes requested** | U45A; adversary X3 | U45A-2 medium; U45A-3, U45A-4, X3-5 low; X3-6 info | [U5](U5-ai-discovery.md) |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | G-SEC | `5000e67046abe1361231a0c566717df6759772f325923be0808b9097ccdf0d20` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-discovery/src/ai/callsite.rs` | G-SEC | `6c2d15881c89802b82322025eb100f3177310f72c210fed9c81cccabd9619d26` | **changes requested** | U45A; adversary X3 | **X3-1 high, partly new** (with U45A-1); U45A-6 low | [U5](U5-ai-discovery.md) |
| `crates/aegisq-probe/src/allow.rs` | G-SEC | `064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/lib.rs` | G-SEC | `ded4a986280432806c024bc9704a413621dcbbaef50b3d19d94ee66eef95ca56` | approved | U6A (no adversary) | none | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/tls.rs` | G-SEC | `4007d3e3a67cc6346994ac08745743f4862f4a5ce2dfe5dc4e6e4fec41546a97` | approved | U6A, CB (no adversary) | U6A-1 = CB-3, U6A-2 low, new; CB-4 info | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/ssh.rs` | G-SEC | `8bf57ef2bcf4e44a57a5792a840e82350cc9db14baaa3271e4af46fa4ed790f4` | approved | U6A (no adversary) | none | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/legacy.rs` | G-SEC | `31e4aa3dbb79b74bb1a6dabc2e6d175cce429f40bcbfc2e085358b9126461c94` | approved | U6A, CB (no adversary) | none | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/tls12.rs` | G-SEC | `e0115714d9b402308f1e52ae0b33ad96dab14365aaec00b95051c9636a055e7b` | approved | U6A, CB (no adversary) | none | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/mask.rs` | G-SEC | `4b1ddd470e81654e3a925e5b863ae42ad24b8ac1864ba038b66eaab844883570` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-probe/src/socks.rs` | G-SEC | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/mod.rs` | G-SEC | `3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/smtp.rs` | G-SEC | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/ldap.rs` | G-SEC | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/postgres.rs` | G-SEC | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-bench/src/acvp.rs` | G-SEC | `c2174ed05a9d6d343ad814af9d3798c895dfe00756d126eb9df7d210b8d2041f` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-report/src/diff.rs` | G-SEC | `92d53e60ba871ae1f629a7af13586b011d0a093f3d42abf688f41357cec59be9` | **changes requested** | U89A; adversary X4 | X4-4 = U89A-3 medium; U89A-2 low, new | [U8](U7-U8-vectors-reports.md) |
| `crates/aegisq-report/src/json_in.rs` | G-SEC | `4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-bench/src/providers/external.rs` | G-SEC | `8346096cca2ff5c249d9bd2e67f84d7f1b3c290e7bd6e6ca3c924efff1943f9b` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-report/src/cbom_in.rs` | G-SEC | `3e2e4ade5da6147c571229c4a769ac8f4e028f69d3f472b8ec8937a7ff5ae646` | **changes requested** | U89A; adversary X4 | U89A-1 = X4-3, X4-2 medium; X4-5 low | [U8](U7-U8-vectors-reports.md) |
| `crates/aegisq-policy/src/rules.rs` | G-SEC | `681f15b9226be041a2028ec2a770fdcdc759c92ec0b5a77dbfc521697c81650e` | approved | U89A, U9B; adversary X4 | U89A-4 low; U9B-4 info. U9B-1 to -3 show here, their cause is in `beside.rs` | [U9](U9-policy-rules.md) |
| `crates/aegisq-policy/src/beside.rs` | G-SEC | `35ede89960c927089cbe24b3b21dbefc548d728240cdce006667536830e75394` | **changes requested** | U89A, U9B; adversary X4 | U9B-1, U9B-2, U9B-3 low, new: a stated rule is false and a gate passes | [U9](U9-policy-rules.md) |
| `crates/aegisq-core/src/recognised.rs` | G-SEC | `09a9bac2c8bd41c9f8ed4d7b8194bc4b2d5506f65a220d68470b550ead65a1fa` | approved | U1A, U89A, U9B | U1A-7 info | [U1](U1-material.md) |
| `crates/aegisq-policy/src/evidence.rs` | G-SEC | `bb7121de5bb5b306857c2100124e385fb0556d55179a5f42b7c55babc1596757` | approved | U89A, U9B, CB; adversary X4 | CB-2 low | [U9](U9-policy-rules.md) |
| `crates/aegisq-policy/src/data/format.rs` | G-SEC | `b9dcdb21e1a1b007d9d660554da639f22e2602564ba83309ef8d4ac568ba5665` | approved | U6A, U9B (no adversary) | U6A-4 info | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/resolve.rs` | G-SEC | `66eec7c42f203d16fafcb1af5e8238425c93dc3ea7712ea46c0c2a0c57d37323` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/data/engine.rs` | G-SEC | `b79e916f03c89eca68ed111731cc4911831a8a0e0e798468cea7e03bef3fc3fb` | approved | U6A, U9B (no adversary) | none | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/flowset.rs` | G-SEC | `2e5d6e05d74aef7390aeef7ed895ecfb9fe6c29c147c2705c61f6c8b4723aa6d` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/data/fixture.rs` | G-SEC | `8a242195baeec2a62947441cbcccd02c92a8738950558f4475e9b8e13929d977` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-policy/src/data/replay.rs` | G-SEC | `e5dfcd5595a43c22eb93ffd2e66b51e9a11a85f3963ff5b84ccabece57cd67ea` | approved | U6A, U9B (no adversary) | U6A-5 info | [U10](U10-data-policy.md) |
| `crates/aegisq-report/src/attest.rs` | G-CRYPTO | `a10258f0ce8e977c44b645438e4c6d7605e8228624a77eea2ab375c26c47e97d` | approved | CA, CB; adversary X4 | CA-1 = X4-1 low, new; CA-4 = X4-8 low | [C2](C2-attest.md) |
| `crates/aegisq-cli/src/cmd/attest.rs` | G-CRYPTO | `8fdec676b5636364886494a29b07b3e1820b5403443bc5dd7ec56d3d607fb764` | approved | CA, CB; adversary X4 | none | [C2](C2-attest.md) |

## The findings of the review of cfbac69

"Fixed" means that the cause is gone, by the reviewer's reading and by running the old input again; "by reading" where it was not run.

| Finding | Result |
|---|---|
| CB-1 = CA-1 | fixed |
| CB-2 = CA-2 = GX-7 | fixed; a rest is CA-4 of this round (low) |
| CA-3 = CB-3 | **partly**: a size below 1024 or an unusual one, X4-2; a digest in a TLS suite, CA-3 of this round |
| CA-4 | fixed |
| CB-4 | **partly**: CA-2 (new) and CB-1 of this round |
| CB-5 | fixed, but the fix costs time: CA-1 |
| CB-6 | fixed |
| CB-7 | not changed; a decision on design, answer accepted |
| CB-8, CB-9 | fixed |
| U1A-1 | fixed |
| U1A-2 | fixed for the reported forms |
| U1A-3 to U1A-6 | fixed |
| U1B-1 = U1X-1 | fixed, in the scan and in the probe |
| U1B-2 | **partly**: X1-1, X1-4 of this round |
| U1B-3 | **partly**: U1A-1, X1-1, X1-3 of this round |
| U1B-4 to U1B-6 | fixed |
| U1X-2 to U1X-5 | fixed |
| U1X-6 | **partly**; listed as open, answer accepted |
| LEAD-1 | fixed |
| U2A-1 = U2X-1 | fixed |
| U2A-2 | fixed |
| U2A-3 | fixed, by reading |
| U2A-4 | fixed |
| U2A-5, U2X-6 | fixed for the common forms; the rest is listed as open, answer accepted |
| U2X-2, U2X-3 | fixed |
| U2X-4 | **partly**, and the fix brought U2A-1 of this round (medium, new) |
| U2X-5, U2X-7 | fixed for the common forms; answer accepted |
| PB-1 | fixed |
| PB-2 | fixed, by reading |
| PB-3 = U68A-1 | fixed for TLS 1.2 and 1.3; U6A-1 is the rest for TLS 1.0 and 1.1 |
| PB-4 | fixed |
| PB-5, PB-7, PB-8, PB-9 | fixed or written down, by reading; answers accepted |
| PB-6 | not changed, written down; answer accepted |
| U3A-1 | fixed; the time fault U3A-1 of this round is another one |
| U3A-2 = U3B-3 | fixed |
| U3A-3, U3A-4 | fixed |
| U3B-1, U3B-2, U3B-4, U3B-5, U3B-8 | fixed |
| U3B-6 | **partly**: a section that ends exactly at the end of the file, and `.comment`, are still silent |
| U3B-7 | fixed, but the fix removed a limit on size: X2-1 (medium, new) |
| AX-1 | fixed; the exact silent input of that report was not built again |
| U4-F1 to U4-F3, EXT-F3 | open; software of others, details withheld |
| U4A-1 = U45X-2 | fixed; the rest is bounded, U45A-5 (low) |
| U4A-2 to U4A-5, U4A-7 | fixed |
| U4A-6 | not changed, a stated choice; answer accepted |
| U45X-1 | fixed |
| U45X-3 | fixed; the rest is U45A-6 (low) |
| U45X-4, U45X-5, U45X-6, U45X-8 | fixed |
| U45X-7 | fixed for its inputs; the rest is U45A-4 (low) |
| U5A-1, U5A-2 | fixed |
| U5A-3 | **partly**: U45A-2 (medium), U45A-3 |
| U5A-4, U5A-6 to U5A-9 | fixed |
| U5A-5 | fixed; the rest is U45A-6 (low) |
| U68A-2 = GX-3 | fixed |
| U68A-3 | fixed |
| U68A-4 | not fixed; listed as open, answer accepted (needs a new field) |
| U68A-5 | **partly**: fixed for TLS 1.2; with TLS 1.3 a certificate before a cut is not reported, but the probe is incomplete |
| U68A-6 = GX-5 | fixed |
| U68A-7 | fixed |
| GX-1 | **partly**: U89A-1 = X4-3 (medium) |
| GX-2 | **partly**, and the fix brought U9B-1 to U9B-3 (low, new) |
| GX-4 | **partly**: X4-4 (medium). Answer **not accepted**: fixed for the example, not the cause |
| GX-6 | fixed |
| U9A-1 | fixed |
| U9A-2 | fixed except for a hint on `3-DES`, `RC-4`, `MD-4*` |
| U9A-3 to U9A-8 | fixed |
| U10A-1 = U10B-3 | fixed |
| U10A-2 to U10A-5 | fixed |
| U10B-1, U10B-2, U10B-4 | fixed |
| V8-4 (2026-12-25) | fixed, but the fix brought U89A-2 (low, new). Against older CBOMs open and listed |

## The process for the C parsers and the guard for each file

Both hold. A parser that crashes, hangs or uses too much memory is counted, and the scan is incomplete. The guard turns a panic in one file into one file that is not analysed. As the author says, it does not cover memory, stack overflow, or the code outside. It also does not cover **time**: U3A-1 and X3-1 show that one file can still hold a scan. A limit on the time of each file, counted as "not analysed", would contain this class.

## Which other code should be gated

**First.** Five of the findings on list A1 have their cause in ungated files, and these files decide what is found and what is "complete":
`discovery/src/source.rs`, `source/lexical.rs`, `source/dynamic.rs`, `source/imports.rs`, `discovery/src/lib.rs`, `protocols.rs`, `binary/limits.rs`, `binary/mod.rs`, **`ai/endpoint.rs`** (new on this list), and under G-CRYPTO `core/src/algorithm.rs` and `core/src/algorithm/names.rs`.

**Then:** `cmd/policy.rs`, `cmd/probe.rs`, `cmd/scan.rs`, `cmd/diff.rs`, `cmd/policy_test.rs`, `policy/src/data/lint.rs`, `kms/mod.rs`, `ai/mod.rs`, `report/src/schema.rs`, `core/src/finding.rs`, `deps.rs`.

This is nearly the list of the last review. None of these files is gated yet. The two that are, `beside.rs` and `document.rs`, are new. An approval of the gated files says nothing about these.

## Limits of this review

- **Reviewers.** The G-CRYPTO files, `untrusted.rs`, `ast/process.rs`, the archive and image readers, `rules.rs`, `beside.rs`, `evidence.rs`, the data policy and the TLS code had two reviewers. All other files had one reviewer and an adversary. All are AI models under one lead.
- **No adversary tested the probe or the data policy.** X2 had no budget left for them. Both had two reviewers, except for `lib.rs` and `ssh.rs` of the probe, which had one.
- **Independence was weaker once:** U1B saw the text of U1A's report late, in a list of processes.
- **Approval of a changed file** covers the changes and what they touch. How much of the rest was read is in each reviewer's report; for `engine.rs` and `format.rs` large parts were not.
- **The lead** repeated all findings of high and medium severity with the built programs, and wrote a first impression before reading the author's answer. Reviewers wrote their findings before they saw the old ones.
- **The unit tests were not run:** they did not build without a network. `cargo xtask candidate` passed.
- **Not done:** long fuzzing, other systems than Linux x86-64, real container runtimes, OpenSSH, side channels, third-party libraries. The held-out and independent corpora were not opened.
- Times are from a shared machine with 4 cores and vary.
- Fixes are proposals. None was built. "Older" was tested against `cfbac69` only.
