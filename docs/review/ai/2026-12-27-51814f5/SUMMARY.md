# Independent AI review of the thirteenth candidate (51814f5): summary

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `51814f58459c8dfa985eb94c313ce973f59638e5b9ebd71bca26752f473594af`, implementation digest `bab3e40d326ffc0cfe75d3d111677bf9800bab93a94fd295d96d3d894078f5bd`, 214 files, compared with `6edadcd` ("old") and `b6f67ba` ("older"). The lead checked the digest, the hash of every gated file, and that `f8b8687` changes only documents.
- **Result:** of 59 gated paths, **5 are approved now**, **52 were approved earlier and are unchanged** (hash compared, not read again), and **2 have changes requested**: `cbom_in.rs` and `mcp.rs`. None is "not reviewed". `source/lexical.rs`, which has no gate, needs a change too.
- **No finding of high severity.** Four of medium severity are on list A. One is new, brought by a fix in this candidate; three are older.
- **Old findings:** 14 fixed, 4 partly (table below). Counted by finding, not by number.
- **Proposed ledger entries** for the five paths: [ledger-entries.toml](ledger-entries.toml). Only the owner records them.

Finding numbers are those of this review. Several were used in the last review for other things; where those are meant, the text says so.

## Is the fuzz campaign worth starting now? No

Two gated files and `lexical.rs` need a change, and any change resets the hours. The changes are small. No input that keeps a parser busy was found.

## List A: needs a change of code before the campaign

| Finding | Severity | Age | Where | What | Fix | Report |
|---|---|---|---|---|---|---|
| SX-1 = SA-1 | medium | **new** | `discovery/src/source/lexical.rs:88` (no gate) | `Order&nbsp;#<?php echo md5 ($x); ?>` is no longer found, scan "complete", exit 0 | return `None` there, or carry whether `<?php` is open | [U3](U3-source-lines.md) |
| RX-1 = RA-1n | medium | older | `report/src/cbom_in.rs:902` | a key `RSA-1024` whose `algorithmRef` leads to a library passes the rules and all three packs; `diff` 4096 to 1024 is "unchanged" (rest of RX-2 of the last review) | do not return early; read the key's own name | [U7](U7-reports.md) |
| RX-2 | medium | older | `report/src/cbom_in.rs`, `Index::new`, `by_own_name` | the same for a key without a `bom-ref`, which is optional | work it out from the component | [U7](U7-reports.md) |
| SX-2 = SA-2 | medium | older | `discovery/src/ai/mcp.rs:1773` | `uvx --from "good @ 1.2.3" good` runs a local directory as the approved, pinned package (rest of SX-7 of the last review) | a blank beside `@`, and every `@` in `--with`, gives `Spec::Other`; correct the test at `:3616` | [U5](U5-ai-discovery.md) |

Why these are not mere limits: in each the tool says something false, "complete", "pinned" or no violation, about a thing that it knows.

### List A2: small, and best done in the same candidate

- **SA-3, low:** an apostrophe in a comment hides a wrapped call, `lexical.rs:1301-1309`. One form of it is new. [U3](U3-source-lines.md)
- **RX-3, low, older:** with RX-1. [U7](U7-reports.md)
- **MA13-1 and MA13-2, low:** one list of the options of `openssl`, `untrusted.rs:2050`. This changes a file that is approved now, so it would have to be reviewed again. [U1](U1-material.md)

These three are on list B if no change is made there.

## List B: known limits, to be written down

- **Masking:** MA13-1 = MB-1 = MX-1, MA13-2 = MB-2, MX-3, MB-4 low; MA13-3, MA13-4, MB-3, MX-2, MX-4 info. [U1](U1-material.md)
- **Source lines:** SX-3, SX-4, SA-4, SA-5 low; SX-5 info. [U3](U3-source-lines.md)
- **Terraform:** SX-6 = SA-6 low. [U4](U4-terraform-kms.md)
- **MCP:** SX-7 low; SA-7 info. [U5](U5-ai-discovery.md)
- **Reports and rules:** RX-3, RA-2n, RX-4 = RA-4n, RX-6 = RA-3n low; RX-5, RA-5n, RA-6n info. [U7](U7-reports.md), [U9](U9-policy-rules.md)
- What earlier reviews list as open limits stays open. It was not run again unless named here.

## What the causes have in common

1. **The example is fixed, not the class.** RX-1 is the first case of the old finding, a library; the new test gives a target the name `openssl` but the type `algorithm`. SX-2 leaves the same hole with a blank, and its test expects the wrong answer. A test should use the input of the finding, unchanged.
2. **A fix takes a protection away,** once this time (SX-1), against seven in the last candidate. Masking what both older rules mask has worked: no reviewer found a realistic line where new shows what old hid.
3. **Guessing whether a line of PHP is page or code** has now failed in two candidates. One state carried from line to line would end it.

## Old findings

"Fixed" is for the inputs of [the lead](reviewers/V.md) and the reviewers, not a proof.

| Finding of the last review | Result |
|---|---|
| MA-1 | **fixed** |
| MX-1 = MB-1 = MA-5 | **fixed** |
| MA-3 = MB-2 = MX-3 | **fixed** |
| MA-4 = MX-2 | **fixed** |
| MA-2 = MB-3 = MX-7 | **partly**: MA13-1 is left |
| MA-6 | **fixed** for `-cipher` and `-ciphersuites`; MA13-2 is the same cause |
| SA-1 = SX-1 (withheld) | **fixed in its cause**, by SA and SX. The original input was not available to this review and should be run once more by the owner or the author |
| SA-2 = SX-6 | **fixed** |
| SA-4 = SX-8 | **fixed** |
| SX-7 | **partly**: SX-2 of this review is left |
| SX-2 = SA-3 | **partly**: the reported forms are found; the fix brought SX-1 of this review |
| SX-3 | **fixed** as reported; SA-3 of this review is left |
| SX-4 | **fixed** |
| SX-5 | **fixed** as reported; the fix brought SX-3 of this review, only with `--no-syntax` |
| RX-1 = RA-2 | **fixed** |
| RX-2 | **partly**: RX-1 of this review is left |
| RA-1 | **fixed** |
| RX-3 | **fixed** |
| SA-5 (time) | gone |
| RX-5 | **not fixed**, stays a limit |

### Answers in place of a change

| Finding of the last review | Result |
|---|---|
| RA-3 = RX-4, RA-4, RA-5 | **answer accepted**: `docs/STABILITY.md` says it |
| MX-4, MX-5 | **answer accepted**: in the head of `untrusted.rs` |
| RX-6 = RA-8 | **answer accepted**: `docs/SECURITY_ASSUMPTIONS.md` names patterns such as `[a-z]*/**` |
| RA-6, RA-7, SX-9 | **answer accepted**: `docs/SECURITY_ASSUMPTIONS.md` says it; for SX-9 also what is missing: no note, and an address that cannot be read is not reported |

Four statements of the author do not hold, or not as widely as they are written:
- "No line shows a value that the eleventh or the twelfth hid": MA13-1 and MX-2 are counterexamples, both made up and rare.
- RX-2 of the last review as closed: only where the target is an algorithm.
- `docs/STABILITY.md`, "A key with an `algorithmRef` is also read by its own name and OID": not where the target is no algorithm.
- The comparison of source files, in which every loss was in a file "that no program could be": it did not contain the loss SX-1.

## Dissent

None on a verdict. On severity: SX notes that the loss in SX-1 was called high last time; SX, SA and the lead call it medium, for the reasons in [U3](U3-source-lines.md).

## Reviewers

| Role | Files | Report |
|---|---|---|
| MA, MB | `untrusted.rs` | [MA](reviewers/MA.md), [MB](reviewers/MB.md) |
| MX, adversary | `untrusted.rs` | [MX](reviewers/MX.md) |
| SA | `nesting.rs`, `terraform.rs`, `mcp.rs`, `lexical.rs`, `source.rs` | [SA](reviewers/SA.md) |
| SX, adversary | the same | [SX](reviewers/SX.md) |
| RA | `cbom_in.rs`, `diff.rs`, `beside.rs` | [RA](reviewers/RA.md) |
| RX, adversary | the same | [RX](reviewers/RX.md) |
| V, lead | pin, old findings, repetition | [V](reviewers/V.md) |

All are AI sessions, started by the same lead. They worked without each other's reports.

## Limits of this review

- Reviewers and author are AI models, possibly of the same family. Eight AI reviewers are not eight independent opinions.
- **An error of the lead:** the first programs for "old" and "older" were copies of "new". Three reviewers noticed it; the programs were rebuilt and the comparisons repeated ([V](reviewers/V.md)).
- 52 paths were compared by hash only. `mcp.rs` was read in the changed parts and around them, `terraform.rs` in the changed test only. MX and SX did not read their files whole.
- No suggested fix was built. The whole test suite, `scripts/verify.sh`, long fuzzing, Windows and macOS were not run.
- The held-out and independent corpus was not opened.
- Generated inputs follow the ideas of those who wrote the generators.

## Every gated path

| Path | Gate | SHA-256 | Verdict | Reviewers | Open findings | Report |
|---|---|---|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | G-CRYPTO | `a51a108bf968b5895adda05c6907284d072759e9605bbda062a463cf2f16b151` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C1](../2026-12-26-328392d/C1-classification.md) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | G-CRYPTO | `0b5a41c9d0afbaf1b2490427b8cd63b3aa7fc6cda804f03cd20a57f0b425aebf` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [C1](../2026-12-26-328392d/C1-classification.md) |
| `crates/aegisq-core/src/one_reading.rs` | G-CRYPTO | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/document.rs` | G-CRYPTO | `4994776634d7a424366900b54a8555fa70bbd0729ef72903d6c2f74e46a9edfe` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U9](../2026-12-26-328392d/U9-policy-rules.md) |
| `crates/aegisq-discovery/src/material.rs` | G-SEC | `f78597efed241b0a81d6e8dd5cd3c52fe54076841a6c0609059f61bdebc78fd0` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-discovery/src/material/shapes.rs` | G-SEC | `522e4ca86796ab20e0e544b2016d305ae013575aa27a0150ffac58d8073d4154` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-core/src/untrusted.rs` | G-SEC | `b202ba30c131f713d2f0fc044d7d15d0003c9ee0addeceb22dfb9a02e60e505b` | approved | MA, MB; adversary MX; V | list B: MA13-1 = MB-1 = MX-1, MA13-2 = MB-2, MX-3, MB-4 low; MA13-3, MA13-4, MB-3, MX-2, MX-4 info | [U1](U1-material.md) |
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
| `crates/aegisq-discovery/src/kms/terraform.rs` | G-SEC | `3381b9195f319e39a895d25c896d53b6098f6b32e7c034d02d99fcac30006a46` | approved | SA; adversary SX; V | none; only the changed test was read | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | G-SEC | `baaf2d421c4bcf3186d30640e2c1e1faa20bfb254f04204749ad956ad7b58277` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-b6f67ba/U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | G-SEC | `652a252eb073a72f13a66f28e37b67de66959cfead17f05663d1ca2aa7a9b651` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-328392d/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/expr.rs` | G-SEC | `bdb4c45b52812f4b910a5f6277c356bc6e4f918082add8e7b201571d988500e5` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-b6f67ba/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/template.rs` | G-SEC | `0ee11ae71f23145416e7c4117a5c00c29e901354f7733e8c11eee5951e416eb6` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U4](../2026-12-26-7691e3b/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/nesting.rs` | G-SEC | `da1bd3a49a442e1a09cde360f846f48c237954916858acb2dc89dcc46b5e0fad` | approved | SA; adversary SX; V | list B: SX-6 = SA-6 low | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/ai/mcp.rs` | G-SEC | `5ab944f8f40d803278548b5d8d66cc5633694bc35612534748b12284b3aa24eb` | **changes requested** | SA; adversary SX; V | list A: SX-2 = SA-2 medium. List B: SX-7 low; SA-7 info | [U5](U5-ai-discovery.md) |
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
| `crates/aegisq-report/src/diff.rs` | G-SEC | `522a5d1a7aeb3e50e0f9d32e8d508c0a2b0da1a656eb21e03eea79a4af2e6047` | approved | RA; adversary RX; V | list B: RX-5, RA-6n info | [U7](U7-reports.md) |
| `crates/aegisq-report/src/json_in.rs` | G-SEC | `4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-bench/src/providers/external.rs` | G-SEC | `8346096cca2ff5c249d9bd2e67f84d7f1b3c290e7bd6e6ca3c924efff1943f9b` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-report/src/cbom_in.rs` | G-SEC | `cbba2ae5314de9b8d6ba63709781549d2a87205f2243870e41c20add4324cd7b` | **changes requested** | RA; adversary RX; V | list A: RX-1 = RA-1n, RX-2 medium. List B: RX-3, RA-2n, RX-4 = RA-4n low; RA-5n info | [U7](U7-reports.md) |
| `crates/aegisq-policy/src/rules.rs` | G-SEC | `681f15b9226be041a2028ec2a770fdcdc759c92ec0b5a77dbfc521697c81650e` | approved earlier, unchanged | lead: hash compared only | see the earlier report | [U9](../2026-12-26-328392d/U9-policy-rules.md) |
| `crates/aegisq-policy/src/beside.rs` | G-SEC | `3d2613f1f9b66096c187ef67a205791707c46b0a0d941e0061eb3d12b9d5ed82` | approved | RA; adversary RX; V | list B: RX-6 = RA-3n low | [U9](U9-policy-rules.md) |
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

Without a gate, reviewed all the same: `crates/aegisq-discovery/src/source/lexical.rs`, `649d8c014a1130dfbaf21015905232cae4f761dd448a416ba33e37ed9e525737`, changes requested; `crates/aegisq-discovery/src/source.rs`, `feaf61a91b97ab0196e322bf8cfe371af557660981ef540c8eef1e41108c846d`, the change approved ([U3](U3-source-lines.md)).
