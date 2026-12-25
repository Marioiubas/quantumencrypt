# Independent AI review of the eighth candidate (cfbac69): summary

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2`, implementation digest `13cfc9691905d389955587a55b3432de02289943f148377861404db527754a95`, 204 files. The lead checked the digest, the hash of every gated file, and that the later package commit changes no code.
- **Result:** of 55 gated paths, **18 are approved now**, **17 were approved on 2026-12-25 and are unchanged**, and **20 have changes requested**. None is left unreviewed.
- **Proposed ledger entries** for the 18: [ledger-entries.toml](ledger-entries.toml). Only the owner records them.

## Is the fuzz campaign worth starting now? No

**Three findings of high severity let one small file end a whole scan without a report. Change the code first**, because every change sets the 912 CPU-hours back to zero.

| Group | Findings | Why before the campaign |
|---|---|---|
| **Must be fixed: high** | U1B-1 (white space of several bytes before `@tcp(`, also ends the probe), PB-1 (442 bytes of source), U45X-1 (96 KB of Terraform, **new**) | a fuzz target that reaches them stops there again and again |
| **Should be fixed: new in this candidate** | U1A-1 (JSON Web Key hidden by a bracket), U2A-1 (`hashlib.new(name="md5")` silent), U4A-1 and U45X-2 (Terraform takes seconds to minutes), U68A-2 (new weak finding is "unchanged") | the version before did these right |
| **Best in the same change** | the other findings of medium severity below | each needs code in a gated path, so fixing them later costs the hours again |
| Can wait | low and info. For CB-2 and U4A-3 correcting a text is enough, but a comment in a gated file changes its hash too | |

**Before the hours are counted**, a short trial with better targets would pay off: put the driver words `@tcp(`, `@unix(`, `@udp(` and white space of several bytes into the dictionary, set a limit on memory, and run the whole path from file to report, not only the parsers.

## Causes behind several findings

1. **A budget counts steps, not work.** U45X-1, U45X-2, U4A-1, PB-1 and U9A-8: the number of names or rules is limited, but not the bytes behind each. This is the third round with this class. A test that times mixed input at two sizes, and measures memory, would find it.
2. **One file can end the scan.** The parser process guards the C parsers, but evidence and Terraform values are made in the main process, where a panic or a failed allocation loses the whole report. A guard for each file would turn U1B-1 into one file that is not analysed. It would not help with memory.
3. **Something is dropped and not counted.** AX-1, U3A-2, U3B-1, U5A-2, U2A-1 and U2X-3: a branch that skips has no counter, so the scan says "complete".
4. **Four fixes of the last round brought a new fault** (V1-8, V7-1, V8-3, V10-3).

## Findings of high and medium severity

"Run" means that the lead repeated it with the built program.

| ID | Severity | Since | Place | What | Lead |
|---|---|---|---|---|---|
| U1B-1 = U1X-1 | **high** | older | `core/src/untrusted.rs:894` | white space of several bytes before `@tcp(` ends scan and probe | run |
| PB-1 | **high** | older | `discovery/src/source.rs:1174`, ungated | text doubles with each argument; the scan aborts | run |
| U45X-1 | **high** | **new** | `kms/terraform/values.rs:264` | 77 MB of memory for each KB; the scan aborts | run |
| U1A-1 | medium | **new** | `material/shapes.rs:253` | a stray bracket hides a JSON Web Key | run |
| U2A-1 = U2X-1 | medium | **new** | `source/dynamic.rs:187`, ungated | `hashlib.new(name="md5")` is silent | run |
| U4A-1, U45X-2 | medium | **new** | `kms/terraform/values.rs:195-492` | seconds to minutes for a few KB | run |
| U68A-2 = GX-3 | medium | **new** | `report/src/diff.rs:731` | a new weak finding is "unchanged" | run |
| U1A-2, U1B-2, U1B-3, U1X-2 | medium | older | `core/src/untrusted.rs` | secrets in ordinary forms are shown in the evidence | run |
| CB-1 = CA-1 | medium | older | `report/src/attest.rs:320` | `runs` turns off a check of signed reports | run |
| U3A-2 = U3B-3 | medium | rest of V3-3 | `binary/names.rs:119`, `oci.rs:648` | hard link before a file of the same name | run |
| U3B-1 | medium | older | `binary/archive.rs:639` | Unicode name of a zip member | run |
| AX-1 | medium | older | `binary/archive.rs:783` | second directory with another name | run, corrected |
| U3A-1, U3B-2 | medium | older | `binary/elf_pe.rs:804`, `:838` | a running program hides its libraries | U3A-1 run |
| U68A-1 = PB-3 | medium | older | `probe/src/tls.rs:387`, `lib.rs:1043` | second certificate, for TLS 1.2, not seen | run |
| GX-1 | medium | older | `report/src/cbom_in.rs:691`, `policy/src/rules.rs:862` | shipped CNSA policy misses AES + 128, ML-KEM + 512 | run in part |
| U9A-1, U9A-2 | medium | older | `policy/src/rules.rs` | wildcard waiver too wide; misspelled pattern silent | run |
| U10B-1 | medium | older | `policy/src/data/replay.rs:269` | reroute to a new destination is a "tightening" | read |
| U5A-1, U5A-2, U5A-3 | medium | older | `ai/callsite.rs:1407`, `ai/mcp.rs:231`, `:1841` | time; hidden servers; lost address | run |
| U45X-3 | medium | older | `ai/callsite.rs:237` | "no base URL" although the call has one | run |
| U2X-2 | medium | older | `source/imports.rs:310`, ungated | a UTF-8 byte-order mark hides the import on line 1 | run |
| U2X-3 | medium | older | `source/dynamic.rs:308`, ungated | an apostrophe in a comment between arguments hides the call | run |

## Gated paths

"Approved earlier, unchanged" means approved in the AI review of 2026-12-25 and byte for byte the same now. These 17 files were **not read again**.

| Path | Gate | SHA-256 | Verdict | Reviewers | Open findings | Report |
|---|---|---|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | G-CRYPTO | `710307adf2eda1c29ed71fff52115964c29562c6e3ff486ce6612fcadbfaa500` | approved | CA, CB | CA-4 low; CB-6, CB-7 info | [C1](C1-classification.md) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | G-CRYPTO | `a51761fb209a5c135e579237034c83b49e8674b22a27faab96a50b58cd1e517e` | approved | CA, CB | CB-8 info | [C1](C1-classification.md) |
| `crates/aegisq-core/src/untrusted.rs` | G-SEC | `0f6b256a49737addc7e77099a91e62726f6e788d3411b4c6e753be1c522ae8a5` | **changes requested** | U1A, U1B; adversary U1X | **U1B-1 high**; U1A-2, U1B-2, U1B-3, U1X-2 medium; U1A-3, U1A-4, U1B-4, U1B-5 low; U1A-6, U1B-6 info | [U1](U1-material.md) |
| `crates/aegisq-core/src/recognised.rs` | G-SEC | `a21e31bc1a9d9f7b76389530aff54eff39cd53f2fc9ae3da7b1db546c07f88c8` | approved | U9A; adversary GX | U9A-4 low | [U9](U9-policy-rules.md) |
| `crates/aegisq-discovery/src/material.rs` | G-SEC | `3d7a8e60c93df9d7d7ac562c202c7d6650b749e06db437c628f29e1d6dc6f113` | approved | U1A (diff); adversary U1X (code) | none; U1X-5 low is in `lib.rs` | [U1](U1-material.md) |
| `crates/aegisq-discovery/src/material/shapes.rs` | G-SEC | `dc7ee9bcf6b6195b118ee5b12e497952d740a501735b925f65fb3156a30d8d9a` | **changes requested** | U1A; adversary U1X | U1A-1 medium, new; U1A-5, U1X-4 low | [U1](U1-material.md) |
| `crates/aegisq-discovery/src/ast/mod.rs` | G-SEC | `16b6763a2ee2e305ceace0895a97982aa8b48c413bcd49387b6831dd4609c86d` | **changes requested** | U2A, PB; adversary U2X | PB-2 low, a stated rule is false; U2A-3 low; PB-9 info | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/process.rs` | G-SEC | `9020fb7648e90ceedb47ae8e25b15c716451f58169893741d5efa9a1a0c272ed` | approved | U2A, PB; adversary U2X | PB-5 to PB-8 info | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/python.rs` | G-SEC | `7ec487810af9d5aafd52246503e7965b6923e3a79d63b8869e7291afdab55aeb` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/java.rs` | G-SEC | `95c853987e064e45dad4abd0bc7ece576183a31970889d27f839594dd4a0ed3c` | approved | U2A; adversary U2X | none | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/go.rs` | G-SEC | `0b74d01c0453650593ef0a7e289b4daa3e145836381c0a32e700a4297fa4f4dd` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/typescript.rs` | G-SEC | `0926138bb82422db4eaa59c5a9b0b39027e65e7e165a1b0b05213343e2e012c1` | approved | U2A; adversary U2X | none | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/csharp.rs` | G-SEC | `adaff3cf69ca9fcf4535bf2ca34c76d33a181a17e72ff8348072b1a3c0c5461c` | approved | U2A; adversary U2X | none | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/rust.rs` | G-SEC | `96572af8766ae1af5d09b827bd7ac408e9dee1c145ecd55206fbb87b0bb9be86` | approved | U2A; adversary U2X | V2-13, accepted limit | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | G-SEC | `2a569cbb81a623999e47bcda995eeadc663ea2098791b2511b80bab0207bf205` | approved | U2A; adversary U2X | none | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | G-SEC | `19d74285a7abed07c32ded6f6bf8adba6dc868621320a1afb9aaa070f566c7ff` | **changes requested** | U3A, U3B; adversary AX | U3A-1, U3B-2 medium; U3B-6 low | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/archive.rs` | G-SEC | `8ebb96acc37862ad03c84e783e60025c5068e5eced042bf84714fbdd04f7c5f2` | **changes requested** | U3A, U3B; adversary AX | U3B-1, AX-1 medium; U3A-3, U3A-4, U3B-5 low | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/jar.rs` | G-SEC | `30ca29f010257f7186d652aacaab758102e155119db2048922089551d11cdbd4` | approved | U3A, U3B; adversary AX | none | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/oci.rs` | G-SEC | `913f284aec1253c367eece56ddc095127b7babbd4138f77e5d3ebd6a7b08d0e1` | **changes requested** | U3A, U3B; adversary AX | U3A-2 medium (with `names.rs`); U3A-3, U3A-4, U3B-4, U3B-7 low; U3B-8 info | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/names.rs` | G-SEC | `0fa74a76a982d125c3d40f02300d38262580c641d33f756eaddd8f3d2aa94ad1` | **changes requested** | U3A, U3B; adversary AX | U3A-2 medium | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/kms/terraform.rs` | G-SEC | `8e2bf33c43b585e3fe57d1c6581e2cf035e49ca3f4dd77d72d8b02277ab52591` | approved | U4A; adversary U45X | U45X-4, U45X-5 low | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | G-SEC | `18d822e4529a9256a255f7dc910a181db0611aab966e5152f8aca425d00ff88f` | **changes requested** | U4A; adversary U45X | **U45X-1 high, new**; U4A-1, U45X-2 medium, new; U4A-4, U4A-5 low | [U4](U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/expr.rs` | G-SEC | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | **changes requested** | U4A | U4-F1 to F3, open, details withheld; file unchanged | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | G-SEC | `ca84a4d9ff2b22287637f7d79f9c96182c3566f5a15a87b6d4f16b434803265a` | **changes requested** | U4A; adversary U45X | U4A-3 low, a stated rule is false; U4A-2, U45X-4, U45X-6 low | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/ai/mcp.rs` | G-SEC | `d660581240b39fd8e3383eda7502994b91a180905e72888329f9515b01bcecb7` | **changes requested** | U5A; adversary U45X | U5A-2, U5A-3 medium; U5A-4, U5A-7, U5A-8, U45X-7 low | [U5](U5-ai-discovery.md) |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | G-SEC | `5000e67046abe1361231a0c566717df6759772f325923be0808b9097ccdf0d20` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ai/callsite.rs` | G-SEC | `49cf80e57c7b9b94402e734b65ff2a37ff4bf7d1d3f5534c3b9e302b3931e936` | **changes requested** | U5A; adversary U45X | U5A-1, U45X-3 medium; U5A-5, U5A-6 low | [U5](U5-ai-discovery.md) |
| `crates/aegisq-probe/src/allow.rs` | G-SEC | `064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-probe/src/lib.rs` | G-SEC | `27d1351ab33c32487eb68095e7cc565a40eedfc2bd03379a6a1d66e23a7cc1de` | **changes requested** | U68A, PB; adversary GX | U68A-1 medium; U68A-5 low | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/tls.rs` | G-SEC | `70bc7f966fe7e861ed00457028486e18d5e5e8a39f852eae3df26c37e6ac5a54` | **changes requested** | U68A, PB; adversary GX | U68A-1 medium; U68A-3 low, new | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/ssh.rs` | G-SEC | `ed31205e4de61dadfcfb7ae59c28e1205f891288dba05ec8dc780fce934c64d3` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-probe/src/legacy.rs` | G-SEC | `12fdab367137886587deac522c8b27f9acb41871b4a323c84b3b2092558bc8ca` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-probe/src/tls12.rs` | G-SEC | `374841c2d83b28ed35fee960f2564dc9cc3576be617b8406e64e978dc86f7352` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-probe/src/mask.rs` | G-SEC | `4b1ddd470e81654e3a925e5b863ae42ad24b8ac1864ba038b66eaab844883570` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-probe/src/socks.rs` | G-SEC | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/mod.rs` | G-SEC | `3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/smtp.rs` | G-SEC | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/ldap.rs` | G-SEC | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/postgres.rs` | G-SEC | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-bench/src/acvp.rs` | G-SEC | `c2174ed05a9d6d343ad814af9d3798c895dfe00756d126eb9df7d210b8d2041f` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-report/src/diff.rs` | G-SEC | `f7b4792de151cb15947b79a3c6a7501f025e3b41dcb64430e1a223bdffae75d7` | **changes requested** | U68A; adversary GX | U68A-2 medium, new; U68A-6, GX-4 low | [U8](U7-U8-vectors-reports.md) |
| `crates/aegisq-report/src/json_in.rs` | G-SEC | `4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-bench/src/providers/external.rs` | G-SEC | `8346096cca2ff5c249d9bd2e67f84d7f1b3c290e7bd6e6ca3c924efff1943f9b` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-report/src/cbom_in.rs` | G-SEC | `5005a09ef5b1a2bef2640ec75bbad7803bb42afb2590ae08452004549aa281d6` | **changes requested** | U68A; adversary GX | GX-1 medium; U68A-7 low | [U8](U7-U8-vectors-reports.md) |
| `crates/aegisq-policy/src/rules.rs` | G-SEC | `777a9326d126f03b3f5e9d6743025a6eaa9e2a98515158a94900640f54021c9e` | **changes requested** | U9A; adversary GX | U9A-1, U9A-2, GX-1 medium; GX-2, U9A-8 low; GX-6 info | [U9](U9-policy-rules.md) |
| `crates/aegisq-policy/src/evidence.rs` | G-SEC | `91c220c829e29f027a56f72a4236971fb0d2014e9bd622c6a1907046922bb13c` | approved | U9A; adversary GX | U68A-4, U9A-3 (new), U9A-6 low | [U9](U9-policy-rules.md) |
| `crates/aegisq-policy/src/data/format.rs` | G-SEC | `fb6379f42d7a822e9d8f3e3f5ee030fa328f5c9c52a71d110b913d5fcf1a8b05` | approved | U10A, U10B; adversary AX | U10A-2 low | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/resolve.rs` | G-SEC | `66eec7c42f203d16fafcb1af5e8238425c93dc3ea7712ea46c0c2a0c57d37323` | approved | U10A, U10B; adversary AX | none | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/engine.rs` | G-SEC | `6ebc1c8ea27eaeb9cc7a9cda4b69bf9dbb6915e7da7c3d265b67b040bb71a0c0` | approved | U10A, U10B; adversary AX | U10A-1 (new), U10A-5, U10B-2 low | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/flowset.rs` | G-SEC | `2e5d6e05d74aef7390aeef7ed895ecfb9fe6c29c147c2705c61f6c8b4723aa6d` | approved | U10A, U10B; adversary AX | none | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/fixture.rs` | G-SEC | `8a242195baeec2a62947441cbcccd02c92a8738950558f4475e9b8e13929d977` | approved earlier, unchanged | lead: hash compared only | see the report of 2026-12-25 | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-policy/src/data/replay.rs` | G-SEC | `b0ecc8d475b7c5b466fd449d24c669a6f70e07fec2c4cecedf334d1491362c78` | **changes requested** | U10A, U10B; adversary AX | U10B-1 medium; U10B-4 low | [U10](U10-data-policy.md) |
| `crates/aegisq-core/src/one_reading.rs` | G-CRYPTO | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | approved | CA, CB; adversary GX | none of its own (CB-2 low touches it) | [C2](C2-attest.md) |
| `crates/aegisq-report/src/attest.rs` | G-CRYPTO | `853e17e76bd166abe613b4964a77180b2f04a1fb6c9076c7d69864a88eb8a454` | **changes requested** | CA, CB; adversary GX | CB-1 medium | [C2](C2-attest.md) |
| `crates/aegisq-cli/src/cmd/attest.rs` | G-CRYPTO | `4621f7bd4df698f3384a8078f12c044e66b5c541b2491b91c80110b5c225ae22` | **changes requested** | CA, CB; adversary GX | CB-2 low, a stated rule is false | [C2](C2-attest.md) |

## The findings of 2026-12-25

"Fixed" means that the cause is gone, by the reviewer's reading and by running the old input again.

| Finding | Result |
|---|---|
| V1-1 | fixed |
| V1-2 | fixed |
| V1-3 | fixed |
| V1-4 | fixed |
| V1-5 | fixed |
| V1-6 | fixed |
| V1-7 | fixed; the answer on the limit is accepted |
| V1-8 | fixed, but the fix brought U1A-1 |
| V2-1 | fixed |
| V2-2 | fixed |
| V2-3 | fixed |
| V2-4 | fixed |
| V2-5 | fixed |
| V2-6 | fixed |
| V2-7 | fixed |
| V2-8 | fixed |
| V2-9 | fixed |
| V2-10 | fixed |
| V2-11 | fixed |
| V2-12 | fixed |
| V2-13 | partly, by design; answer accepted |
| V3-1 | fixed |
| V3-2 | fixed |
| V3-3 | **partly**: a link before a file of the same name, U3A-2. Not listed as open |
| V3-4 | partly; answer accepted (bounded and counted) |
| V3-5 | **partly**: U3A-1, U3B-2. Not listed as open |
| V3-6 | fixed |
| V3-7 | fixed |
| V3-8 | fixed for files on disk; inside an archive U3A-4 |
| V4-1 | fixed |
| V4-2 | **partly**: CA-3, CB-4. The answer says more than is done |
| V4-3 | fixed |
| V4-4 | fixed; answer on `ipsec.conf` accepted |
| V4-5 | fixed |
| V4-6 | **partly**: CA-3 |
| V4-7 | fixed; answer accepted |
| V5-1 | fixed |
| V5-2 | **partly**: CB-1 |
| V5-3 | **partly**: CB-2 |
| V5-4 | fixed |
| V5-5 | answer accepted |
| V6-1 | fixed |
| V6-2 | fixed |
| V6-3 | fixed as reported; the rest is U5A-4 |
| V6-4 | fixed |
| V6-5 | fixed |
| V6-6 | fixed |
| V6-7 | fixed as reported; the rest is U5A-5 |
| V6-8 | fixed |
| V7-1 | fixed as reported; the class is back as U4A-1, U45X-2 and U45X-1 (high) |
| V7-2 | fixed; answer on the limit accepted |
| V7-3 | fixed |
| V7-4 | fixed |
| V7-5 | **partly**: U4A-2, U4A-3. Answer not accepted for Azure |
| V7-6 | fixed |
| V7-7 | fixed |
| V7-8 | fixed |
| V7-9 | fixed |
| V7-10 | fixed |
| V8-1 | **partly**: U68A-4 |
| V8-2 | fixed |
| V8-3 | fixed, but the fix brought U68A-2 and U68A-6 |
| V8-4 | not fixed; answer **not accepted**: the remark is missing when CBOMs are compared |
| V8-5 | fixed |
| V8-6 | fixed |
| V9-1 | fixed |
| V9-2 | fixed |
| V9-3 | fixed |
| V9-4 | **partly**: U10A-5. The answer says more than is done |
| V9-5 | fixed |
| V9-6 | fixed |
| V10-1 | **partly**: U68A-1. Answer **not accepted** as complete |
| V10-2 | fixed |
| V10-3 | fixed, but the fix brought U68A-3 |
| V10-4 | not fixed; a text by choice, accepted |
| V11-1 | fixed |
| V11-2 | **partly**: a certificate whose references name no component still passes, with a warning. Not listed as open |
| V11-3 | **partly**: U9A-2. Not listed as open |
| V11-4 | fixed |
| V11-5 | fixed |
| V11-6 | fixed |
| V11-7 | fixed |
| V11-8 | **partly**: U9A-3. Not listed as open |
| V11-9 | fixed |
| V11-10 | fixed |
| U4-F1 to U4-F3 | open; software of others, details withheld |

**For RESPONSE.md:** the rests of V3-3, V3-5, V11-2, V11-3 and V11-8 are not listed there as open.

## The process for the C parsers

It holds: a parser that crashes, hangs, uses too much memory or does not start is always counted, and the scan is incomplete. `ast/process.rs` is approved. It does not protect the main process from its own work on the answer (PB-1, PB-2). Details in [U2](U2-syntax-analysis.md).

## Which other code should be gated

**First**, because findings of this review have their cause there or because they decide what is "complete":
`discovery/src/source.rs`, `source/dynamic.rs`, `source/imports.rs`, `source/lexical.rs`, `discovery/src/lib.rs`, `protocols.rs`, `binary/limits.rs`, `binary/mod.rs`, `core/src/algorithm.rs` and `core/src/algorithm/names.rs` (the last two under G-CRYPTO).

**Then:** `cmd/policy.rs`, `cmd/probe.rs`, `cmd/scan.rs`, `cmd/diff.rs`, `kms/mod.rs`, `ai/mod.rs`, `report/src/schema.rs`, `core/src/finding.rs`, `deps.rs`.

The six files that the author proposes are all in these lists. That is the agreement of reviewers who may share the author's blind spots.

## Limits of this review

- **Reviewers.** The G-CRYPTO files, `untrusted.rs`, the parser process, the data policy engine and resolver, the TLS code and the archive and image readers had two reviewers blind to each other. All other files had one reviewer and an adversary. This includes `rules.rs`, `diff.rs` and `cbom_in.rs`. All are AI models under one lead.
- **An error of the lead.** The first copy of the old version for comparison was in truth the new one, because a failed build went unseen. A reviewer noticed. It was built again and checked, and all reviewers say that they repeated their comparisons.
- **Blindness was broken once.** U2A opened the old report of unit U2 before writing down the first phase; the experiments had been run by then. U2A also stopped processes that were not only its own for a moment, which may have made one false incomplete scan elsewhere.
- **The adversary of unit U2 was stopped early** by the lead. What it did not try is in its report.
- **Adversaries' reports are not reviews**, also where one says "approved".
- **Not done:** long fuzzing, other systems than Linux x86-64, side channels, third-party libraries, the full test suite. The held-out and independent corpora were not opened.
- Times and memory are from a shared machine with 4 cores and vary.
- Fixes are proposals. None was built.
