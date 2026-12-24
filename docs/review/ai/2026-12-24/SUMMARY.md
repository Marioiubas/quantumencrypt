# Independent AI review, 2026-12-24: summary

**This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `4cfb9218338a56154aec04c5b9b3787a27619890e1156a852be440da1fdd6785`, implementation digest `f81f5077e57279ac19b3dd9962665214e7af5265e87837cfb83859b37626c409`. `cargo xtask candidate` passes and all 48 hashes of the package match.
- **Result:** of 48 gated paths, **20 are approved** and **28 have changes requested**. None is left unreviewed.
- **Proposed ledger entries** for the 20: [ledger-entries.toml](ledger-entries.toml). Only the owner records them.

## Does this candidate need another change? Yes

Fuzz hours spent on `4cfb921` will not count for the next candidate. The lead reproduced each of these on a build of the pin, except where the unit report says otherwise. Highest first:

1. **Secrets reach the reports.** Literal keys in common calls, passwords given as defaults, and tokens in addresses are copied into JSON and CBOM (U1b-1 to 5).
2. **A scan says "complete" and exits 0 with weak cryptography in plain sight.** A space before a bracket, `getInstance ("MD5")` (U2b-1). An nginx block on one line, lists over several lines, and `sshd_config.d` files (C1b-1 to 3). Ten bytes in front of a JAR, and hidden zip entries (U3b-1 to 3). MCP servers in several usual forms (U5b-1, 2).
3. **`diff` can be deceived.** A chosen file name makes a new finding look like an old one (U78b-1). `SHA1withRSA` in a CBOM passes a rule against SHA-1 (U78b-2).
4. **Small files hold or stop the scan.** Three are new in this candidate: U2b-2, U4b-1 and U5b-3. Others are U2b-3, U2b-4 and U78b-3.
5. **Design:** a transform that found nothing still lowers the class of the data (P0Ab-1). The offline engine does the same.

**New faults of the fixes** of 2026-12-23: U1b-8, U2b-2, U4b-1, U5b-3 and P0Ab-3; U10b-4 is new in part.

## Gated paths

"Carried over" means: approved, or changes requested, on 2026-12-23 and byte for byte the same now. The hash was checked.

| Path | Gate | SHA-256 | Verdict | Reviewers' roles | Open findings | Report |
|---|---|---|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | G-CRYPTO | `1743b731795965c069958c559f46833ccc32d47832aefd1d3370c7b02a905237` | changes requested | 2 reviewers, adversary | C1b-1 to 11 (high: 1 to 3) | [C1](C1-classification.md) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | G-CRYPTO | `06b69f8b1be8e415c66b21710904cbffe583830378f2d7eea797fc4918afe13f` | changes requested | 2 reviewers, adversary | C1b-4 to 8, 12 | [C1](C1-classification.md) |
| `crates/aegisq-discovery/src/material.rs` | G-SEC | `f1ba13f18b8ec660a8429a8da7cd6219cca7536a57ecf00b585dff97da6f6054` | changes requested | reviewer, adversary | U1b-9 to 12 | [U1](U1-material.md) |
| `crates/aegisq-core/src/untrusted.rs` | G-SEC | `b5159701af12363b64983d07aa378518942e9d58ba369d7a81740f97ee0880d4` | changes requested | 2 reviewers, adversary | U1b-1 to 8 (high: 1 to 5), 13 | [U1](U1-material.md) |
| `crates/aegisq-discovery/src/ast/mod.rs` | G-SEC | `5c88f36bf42cf34efb7d3735dd0e018376d4fc79c955b458bd161542d79a34b4` | changes requested | reviewer, adversary | U2b-1, 4 (high), 5 | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/python.rs` | G-SEC | `9c5a250e4f275c03bab0edecaed2c6c7774327a41c9b54c291c552cd82bfb8f6` | **approved** | reviewer, adversary | low: U2b-11 | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/java.rs` | G-SEC | `8b78a3c42f56bcccb25cc0d336951c9fa60f1bd12751a5bb1e215ff5d802fb6e` | **approved** | reviewer, adversary | low: U2b-11 | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/go.rs` | G-SEC | `04f16f14486e7b35a4f64f3d4cac22b218f6c61d0ac476dcfc39d7a730a0995a` | **approved** | reviewer, adversary | none in this file | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/typescript.rs` | G-SEC | `415f7578617d8b0d0baa0daada2487da42bf5fd39441349dee502f6566642be9` | changes requested | reviewer, adversary | U2b-1 (high), 7, 9 | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/csharp.rs` | G-SEC | `82bfdb67174ba0010b1c85c7e55f24850fd07b40972c43b4bea922c764ed6055` | changes requested | reviewer, adversary | U2b-1 (high), 8, 11 | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/rust.rs` | G-SEC | `6bf1e3e12b4cfc6a9237406d3a7ab454e78fde5216180568e420ffa2cff544c8` | changes requested | reviewer, adversary | U2b-1 (high) | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | G-SEC | `504438cef73d186a8f0b0eebd786a0ac04d5c40e7deae48d0c952042a80a37d7` | changes requested | reviewer, adversary | U2b-6, 11 | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | G-SEC | `7d4003c5fb57c7917fff1f26e066e06a629a798d6a47e8e8906ba44183082cd3` | **approved** | 2 reviewers, adversary | low: U3b-8 | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/archive.rs` | G-SEC | `230cf59b118c6765573ec84c83cd946282c7134daffce8b40c60a3f6d32dec0d` | changes requested | 2 reviewers, adversary | U3b-2, 3 (high), 7 | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/jar.rs` | G-SEC | `6fcd880ba71bc1984ba94d3f3fb4ac8fa7c613bfcd192c2e5851b28c2f502809` | changes requested | 2 reviewers, adversary | U3b-1 (high) | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/oci.rs` | G-SEC | `8b5ed9457b7e98d1bc8bd16eea776d7ab8fd29e9fdbe21292a672abcf381fc04` | changes requested | 2 reviewers, adversary | U3b-4, 5, 7 | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/kms/terraform.rs` | G-SEC | `b97678340f9149e5f374ac5fc0309bc2f85e1f512fd4cfac4cd5292fd9d8565d` | changes requested | reviewer, adversary | U4b-3 to 7; U4-F1 to F3 open | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | G-SEC | `2643ead1e1f18192d37a45f6ac3f71736f4765259f67a7f67d2a43865bfe6421` | changes requested | reviewer, adversary | U4b-1 (high), 2, 7 | [U4](U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/expr.rs` | G-SEC | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | changes requested | carried over from 2026-12-23 | U4-F1 to F3 (details withheld) | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/ai/mcp.rs` | G-SEC | `dabafd7162d5d0986df9e7c34e14fe85476c2e8f29c08f4af7c69a2b65a75bc8` | changes requested | reviewer, adversary | U5b-1, 2 (high), 5, 8 | [U5](U5-ai-discovery.md) |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | G-SEC | `5000e67046abe1361231a0c566717df6759772f325923be0808b9097ccdf0d20` | **approved** | reviewer, adversary | low: U5b-8; U5b-1 through `mcp.rs` | [U5](U5-ai-discovery.md) |
| `crates/aegisq-discovery/src/ai/callsite.rs` | G-SEC | `bf8be0914b20a7a11ccbac3166d9e4922fdd47a3f0c3cb104e92bbdd5857f261` | changes requested | reviewer, adversary | U5b-3 (high), 4, 7 | [U5](U5-ai-discovery.md) |
| `crates/aegisq-probe/src/allow.rs` | G-SEC | `064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028` | **approved** | reviewer, adversary | low: U6b-7 | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/lib.rs` | G-SEC | `be4ff7601b1d36460b8507646a2a848d31583895b3ecf5b795e83d10681c62f6` | changes requested | 2 reviewers, adversary | U6b-1 to 5, 7 | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/tls.rs` | G-SEC | `7a0b979bd285191e4d3ba5de6609aec630386f23d15a9f3a1879460c43085ab0` | changes requested | 2 reviewers, adversary | U6b-1, 7 | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/ssh.rs` | G-SEC | `ed31205e4de61dadfcfb7ae59c28e1205f891288dba05ec8dc780fce934c64d3` | **approved** | carried over; adversary asked for changes | low: U6b-7; see Dissent | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/legacy.rs` | G-SEC | `5179da3d1c7f07f02f041afccaa9b817ae6e06025d8936d05f6378ff72845f8f` | changes requested | 2 reviewers, adversary | U6b-2 | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/tls12.rs` | G-SEC | `374841c2d83b28ed35fee960f2564dc9cc3576be617b8406e64e978dc86f7352` | **approved** | 2 reviewers, adversary | none in this file | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/mask.rs` | G-SEC | `02bd29255a68de78b1e8ec8a182aee5090a90a7179d5de6e0aa641b0d70de370` | **approved** | reviewer, adversary | info: wording | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/socks.rs` | G-SEC | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | **approved** | carried over; adversary | low: U6b-7 | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/starttls/mod.rs` | G-SEC | `3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b` | **approved** | reviewer, adversary | none in this file | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/starttls/smtp.rs` | G-SEC | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | **approved** | carried over; adversary | none new | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/starttls/ldap.rs` | G-SEC | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | **approved** | carried over; adversary | none new | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/starttls/postgres.rs` | G-SEC | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | **approved** | carried over; adversary | none new | [U6](U6-probe.md) |
| `crates/aegisq-bench/src/acvp.rs` | G-SEC | `3683fe323062ce60b96fd25085b409262fa185fd2b328547540a8ce1e91f1634` | **approved** | reviewer, adversary | low: U78b-10 | [U7](U7-U8-vectors-reports.md) |
| `crates/aegisq-report/src/diff.rs` | G-SEC | `ad1131362ce22c71bf1d03b52d05ab800aeb1beb8f2b2bb7df719680e8763047` | changes requested | reviewer, adversary | U78b-1 (high), 4, 5 | [U7](U7-U8-vectors-reports.md) |
| `crates/aegisq-report/src/json_in.rs` | G-SEC | `b25e37c94d577ba919e14d44588c5ddbe4b4996f9aafa11930296e4d6a0c3e43` | **approved** | reviewer, adversary | low: U78b-10 | [U7](U7-U8-vectors-reports.md) |
| `crates/aegisq-bench/src/providers/external.rs` | G-SEC | `0752f602ae639da309933ec20440cc2d37629d5de7a437cf4dd1979675570a80` | **approved** | reviewer, adversary | low: U78b-10 | [U7](U7-U8-vectors-reports.md) |
| `crates/aegisq-report/src/cbom_in.rs` | G-SEC | `fcccde894de39f5923de28b39ffcc470dbff46c2d9b5cee65d9d5bad67376b9b` | changes requested | reviewer, adversary | U78b-2, 3 (high), 6 to 9 | [U7](U7-U8-vectors-reports.md) |
| `crates/aegisq-policy/src/rules.rs` | G-SEC | `8546ed415d9843b13c8a31db8f731847bdc501515a16d3210aaf11eb47019fed` | changes requested | reviewer, adversary | U9b-1, 4, 6 | [U9](U9-policy-rules.md) |
| `crates/aegisq-policy/src/evidence.rs` | G-SEC | `0dd838578294d0af25c04600a8f60d4739e0030fa04f3349e693f1b7b566cdef` | **approved** | 2 reviewers, adversary | low: U9b-5 | [U9](U9-policy-rules.md) |
| `crates/aegisq-policy/src/data/format.rs` | G-SEC | `147358845d7837aca6578e9c930338d6891969f8c22db2895b98bb9f4a8502cb` | changes requested | reviewer, adversary | U10b-4, 9, 10 | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/resolve.rs` | G-SEC | `c11b7664ae7d931b71525c7320ec55f73df45f57c02835c9f20cf7bf2354bfc0` | **approved** | 2 reviewers, adversary | low, see the report | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/engine.rs` | G-SEC | `4211e8a5e3c574f0aebf7919f8d3c2dcd5b40b7d65da6fe58512c84a196a5b7f` | changes requested | 2 reviewers, adversary | U10b-1 to 3, 8; P0Ab-1 | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/fixture.rs` | G-SEC | `c5e8d7f9e039e2a53a91b167946cda4c455686461731781586dbfaba3b5dcec6` | **approved** | reviewer, adversary | low: U10b-10 | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/replay.rs` | G-SEC | `06427091809ffdfdccf1ad71958c1146bfbb9aacb3fd929b7bc7868b57e3630f` | changes requested | reviewer, adversary | U10b-5 to 7 | [U10](U10-data-policy.md) |
| `crates/aegisq-report/src/attest.rs` | G-CRYPTO | `be287ed37967e34c068e052a185fefd21081f6b712b4833c00ad35ad0765e327` | changes requested | 2 reviewers, adversary | C2b-1, 5, 6, 9 | [C2](C2-attest.md) |
| `crates/aegisq-cli/src/cmd/attest.rs` | G-CRYPTO | `e705a46f08279c0b2e5642bc255fa1b89228f707a9e885e9c60170a77ad2dfd7` | changes requested | 2 reviewers, adversary | C2b-2 to 4, 7, 8 | [C2](C2-attest.md) |
Findings outside the gated paths matter too. Gates are suggested for `crates/aegisq-discovery/src/protocols.rs`, `crates/aegisq-discovery/src/source.rs`, `crates/aegisq-discovery/src/source/imports.rs` and `crates/aegisq-cli/src/cmd/policy.rs`.

## The findings of 2026-12-23

"Fixed" means that the cause is gone, shown with the original input where it could be run. "Partly" means that the original input is refused or found now, but the same cause shows in another form. In such a case the author's answer "fixed" is not accepted in full.

| Unit | Fixed | Partly | Open or other |
|---|---|---|---|
| [C1](C1-classification.md) | C1-F2, F4 to F6, F9 to F13, F15 | C1-F1, F3, F7 | F8: answer accepted (fixed in part, as stated). F14: for the owner to decide |
| [C2](C2-attest.md) | C2-F1, F3 to F13 | C2-F2 | |
| [U1](U1-material.md) | U1-F2 to F7, F9, F10, F12 | U1-F1, F8, F11 | |
| [U2](U2-syntax-analysis.md) | U2-F2, F4, F6 to F13 | U2-F1, F3, F5, F14 | |
| [U3](U3-archives-images.md) | U3-F1 to F4, F6 to F9, F12, F14, F15 | U3-F5, F10, F11, F13 | |
| [U4](U4-terraform-kms.md) | U4-F4, F5, F7, F9, F10 | U4-F6, F8 | F1 to F3: open by the owner's decision. F11: fixed in code, the text is not |
| [U5](U5-ai-discovery.md) | U5-F1, F3, F4, F7 to F13 | U5-F2, F5, F6, F14 | |
| [U6](U6-probe.md) | U6-F2 to F11 | U6-F1 | |
| [U7, U8](U7-U8-vectors-reports.md) | U78-F1, F3, F6 to F8, F10, F11 | U78-F2, F4, F5, F9 | F12: answer accepted |
| [U9](U9-policy-rules.md) | U9-F1, F3, F5 to F7 | U9-F2, F4 | |
| [U10](U10-data-policy.md) | U10-F1 to F10, F12 to F15 | U10-F11, F16 | |
| [Provider helpers](U7-U8-vectors-reports.md) | EXT-F1, F2, F4 to F9 (F6 and F7 by reading only) | | F3: open by the owner's decision |
| [Policy packs](policy-packs.md) | PP-F2, F3, F5, F6 | PP-F1, F4 | |
| [Mutants](mutants.md) | MUT-F2, F3 | MUT-F1 | |
| [P0a](P0A-design.md) | P0A-F1 to F7, F9 to F19, F21 to F45 | P0A-F8 | F20: open by decision |

## Other items

| Item | Verdict | Report |
|---|---|---|
| 11 design documents of P0a | 7 changes requested, 4 approved as text | [P0A-design.md](P0A-design.md) |
| 3 policy packs | changes requested. All 30 dates and quotes are right; some rules match too little | [policy-packs.md](policy-packs.md) |
| Claims that a mutant is equivalent | changes requested: one of eight is wrong | [mutants.md](mutants.md) |
| `cmd/policy.rs` (not gated) | changes requested | [U9](U9-policy-rules.md) |
| Provider helpers (not gated) | see the report | [U7, U8](U7-U8-vectors-reports.md) |

## How it was done

- 30 reviewers in 13 groups, each an AI agent, and a lead. Each wrote its own findings before it opened those of 2026-12-23; one exception is named in U9. None saw another's result for the same unit.
- Attestation, classification, archives and images, the policy engine and resolver, `untrusted.rs`, `evidence.rs` and the probe's TLS code had two reviewers and an adversary. The rest had one reviewer and one adversary.
- The severity is the lead's. Where reviewers disagreed, the unit report says so under "Dissent".

## Limits

- **Third-party details are withheld:** U4-F1 to F3 and EXT-F3 as before, and U2b-4. The owner gets the new one separately.
- **No fix was built or tested.** Each fix is a proposal. A changed file has a new hash and needs a new review.
- **An approval is narrow.** It is about one file at one hash. Several approved files are still affected by findings in the code that calls them.
- **Not run:** the full test suite, `scripts/verify.sh`, long fuzzing, the full ACVP sets, any platform but Linux on x86-64, and side channels. Times come from a machine with four cores under load.
- **Not read:** third-party source, apart from the vendored file; and, on purpose, the held-out and independent corpus sources and labels.
- **Not decided here:** the corpus gate, the release sign-off, and anything that only a person or a laboratory can do. The list in [other-blocked-work.md](../2026-12-23/other-blocked-work.md) of 2026-12-23 still holds for these; it was not reviewed again.
