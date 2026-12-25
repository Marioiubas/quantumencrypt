# Independent AI review, 2026-12-25: summary

**This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `98982a780a3da629eafdc8ae5231f2ca05954d315bf7847005741dbe356940b9`. Its 52 gated files match `docs/review/packages/dev2x-fac40d1.sha256`; the lead checked every hash.
- **Result:** of 52 gated paths, **33 are approved** (24 now, 9 carried over with the same bytes) and **19 have changes requested**. None is left unreviewed.
- **Proposed ledger entries** for the 33: [ledger-entries.toml](ledger-entries.toml). Only the owner records them.

## Does this candidate need another change? Yes

Highest first. The lead ran the findings below again, unless the unit report says otherwise.

1. **Ordinary code that the previous candidate caught is now missed**, with "complete" and exit 0: V2-1 (an import in a comment replaces the real one; in Go, MD5 can read as SHA-256), V2-2 (a `(` in a string hides AES-ECB), V2-3 (a Java comment hides DES). The fixes of the last round brought these in.
2. **Secrets still reach JSON and CBOM:** V1-2 (defaults of secret settings), V1-3 (a credential in a dependency address).
3. **Gates that pass wrongly:** V11-1 (a waiver for ECDSA covers an RSA-1024 key), V11-2, V11-3, V11-5, V8-1 (a later scan of less), V8-2 (key sizes in other tools' CBOMs), V10-1 (a weak certificate that the probe received is dropped).
4. **Seven new cases of time that grows with the square of the input:** V1-1, V2-4, V2-5, V4-1, V6-1, V7-1, V11-4. Files below 1 MB take 6 to 60 seconds where the previous candidate took at most about 2. All need a contrived file.
5. **Older silent misses:** V1-4, V2-6, V2-7, V2-8, V3-1, V3-2, V3-3, V7-2.
6. **Experimental features, off by default:** V6-2, V6-3, V6-4 (AI discovery), V9-1, V9-2 (data policy).

**One cause behind point 4.** Several tests for linear time repeat one piece, or allow so much time that the slow case passes (V1-1, V6-1, V7-1). A test that times mixed input at two sizes and compares the ratio would find this class. Fixing the seven one by one will probably not end it.

## Gated paths

"Carried over" means approved on 2026-12-24 and byte for byte the same now.

| Path | Gate | SHA-256 | Verdict | Open findings | Report |
|---|---|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | G-CRYPTO | `5599b4d60f6a831d267598a1c77ad85be0506d6dabacc12c622888714f2c990e` | approved | V4-6 low | [C1](C1-classification.md) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | G-CRYPTO | `ecc67546713d2bd8be23e46a23ce9da5f229e1aee655f0c32dca03cadf94e5ef` | approved | V4-2 low | [C1](C1-classification.md) |
| `crates/aegisq-core/src/one_reading.rs` | G-SEC | `4a218ce59d2194092c866db08634f71605d20500a3cce342d8ff1c2ddb048582` | approved | V5-4 info | [C2](C2-attest.md) |
| `crates/aegisq-discovery/src/material.rs` | G-SEC | `e2838fc96dd8ea4014c05c670e9e7c826b13eeaa25802e77daecefa2c5c2e29a` | approved | none | [U1](U1-material.md) |
| `crates/aegisq-discovery/src/material/shapes.rs` | G-SEC | `4dbbea2f65b18130abe7f216f7930e8af8d6d8c4b27eac7fbd18e8a25940043e` | **changes requested** | V1-4 medium; V1-8 low | [U1](U1-material.md) |
| `crates/aegisq-core/src/untrusted.rs` | G-SEC | `1a0c845c011856615b4ab50b737f4bc6ec6d4863b77a64629b37b7d222b84b75` | **changes requested** | V1-1, 2, 3 medium; V1-5, 6, 7 low | [U1](U1-material.md) |
| `crates/aegisq-discovery/src/ast/mod.rs` | G-SEC | `7338efd44088da833024f7b5b2d6b1b16aa00689fc3b723e26f3a858c7f00bb9` | **changes requested** | V2-4 medium; V2-11 low | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/python.rs` | G-SEC | `7ec487810af9d5aafd52246503e7965b6923e3a79d63b8869e7291afdab55aeb` | approved | none | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/java.rs` | G-SEC | `9650b6eaf6264deaa98fc71f193413b75e34279a7be13ef8656f61cfb92e1862` | **changes requested** | V2-3 medium | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/go.rs` | G-SEC | `0b74d01c0453650593ef0a7e289b4daa3e145836381c0a32e700a4297fa4f4dd` | approved | none | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/typescript.rs` | G-SEC | `c23bf9d9e424f557c22323b3061d37c83e20f741cca26d865b1bb249aca225b1` | approved | none | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/csharp.rs` | G-SEC | `d225dfc133264fad6ee3ffdd3d782dc3a45728fe2544fc928ff2ce1b6b177460` | approved | V2-12 low | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/rust.rs` | G-SEC | `f5abb2f8b579eec4182d82bd184793c616641257d67a80084784a9d786853553` | approved | V2-13 low | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | G-SEC | `12ff28dc8fbba939e31d653a2021c59254cc54a49970af0d1c6f91895dc67b1d` | approved | none | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | G-SEC | `300de045fefeb78d99c163f325301fe9dd507b756b66e07fb1aba72bf0d6c628` | **changes requested** | V3-5 low, a stated rule is false | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/archive.rs` | G-SEC | `abf89a37cfa281e1a5b3290c664e44bbf3589ecdd6b524f0f1ff14325ba8cfed` | **changes requested** | V3-1, 2, 4 medium; V3-6 low | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/jar.rs` | G-SEC | `c40053eec227a3479a0b88c7fe895a47c3450035f98e141462b6fc8a6ffc3722` | approved | low and info, see the report | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/oci.rs` | G-SEC | `dce20cb2b5c27c1d734def59196bb131c6fc7bcb6fa7be6b961c422d9b832304` | **changes requested** | V3-2, 3 medium | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/kms/terraform.rs` | G-SEC | `ea2c646a486325e5c5dd32fcaab25a5031d0d98f63b35d2d1c6046a4c013075a` | **changes requested** | V7-1, 2 medium; V7-3, 8, 9, 10 low | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | G-SEC | `8576aeb6474d5ca595e7597f5fa8b5b55294deb61686c7b1e0698b0a88489e66` | approved | V7-4 to 7 low | [U4](U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/expr.rs` | G-SEC | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | **changes requested** | U4-F1 to F3, withheld | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-discovery/src/ai/mcp.rs` | G-SEC | `9ea33abc818f9090d296bbe9591867787fa42d9c550b80f9dd3025b934eaccbf` | **changes requested** | V6-2, 3 medium; V6-5, 6 low | [U5](U5-ai-discovery.md) |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | G-SEC | `5000e67046abe1361231a0c566717df6759772f325923be0808b9097ccdf0d20` | approved (carried over) | see the report of 2026-12-24 | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-discovery/src/ai/callsite.rs` | G-SEC | `ec18536855e9363f5ac338e1be3444ed25c14a4655182a9c31854bc5c2aaf2e8` | **changes requested** | V6-1, 4 medium; V6-7, 8 low | [U5](U5-ai-discovery.md) |
| `crates/aegisq-probe/src/allow.rs` | G-SEC | `064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028` | approved (carried over) | see the report of 2026-12-24 | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/lib.rs` | G-SEC | `fc5431da0f11fe6d038f536848eebdf33c0964004225a4bb5ad43f64fb62a9cc` | approved | V10-2, 3, 4 low | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/tls.rs` | G-SEC | `5e564e0fa93a35c62d231f4e98b8ca4c82072cb112b06c616c37e9b7ad1d3622` | **changes requested** | V10-1 medium; V10-3 low | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/ssh.rs` | G-SEC | `ed31205e4de61dadfcfb7ae59c28e1205f891288dba05ec8dc780fce934c64d3` | approved (carried over) | see the report of 2026-12-24 | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/legacy.rs` | G-SEC | `12fdab367137886587deac522c8b27f9acb41871b4a323c84b3b2092558bc8ca` | approved | none | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/tls12.rs` | G-SEC | `374841c2d83b28ed35fee960f2564dc9cc3576be617b8406e64e978dc86f7352` | approved (carried over) | see the report of 2026-12-24 | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/mask.rs` | G-SEC | `4b1ddd470e81654e3a925e5b863ae42ad24b8ac1864ba038b66eaab844883570` | approved | none | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/socks.rs` | G-SEC | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | approved (carried over) | see the report of 2026-12-24 | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/mod.rs` | G-SEC | `3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b` | approved (carried over) | see the report of 2026-12-24 | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/smtp.rs` | G-SEC | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | approved (carried over) | see the report of 2026-12-24 | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/ldap.rs` | G-SEC | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | approved (carried over) | see the report of 2026-12-24 | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/postgres.rs` | G-SEC | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | approved (carried over) | see the report of 2026-12-24 | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-bench/src/acvp.rs` | G-SEC | `c2174ed05a9d6d343ad814af9d3798c895dfe00756d126eb9df7d210b8d2041f` | approved | none | [U7](U7-U8-vectors-reports.md) |
| `crates/aegisq-report/src/diff.rs` | G-SEC | `cfda6e888520e53f50ab5a6dc13921d2769e16cf988b8e68637d4290a8eafb92` | **changes requested** | V8-1 medium; V8-4 low | [U7](U7-U8-vectors-reports.md) |
| `crates/aegisq-report/src/json_in.rs` | G-SEC | `4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580` | approved | none | [U7](U7-U8-vectors-reports.md) |
| `crates/aegisq-bench/src/providers/external.rs` | G-SEC | `8346096cca2ff5c249d9bd2e67f84d7f1b3c290e7bd6e6ca3c924efff1943f9b` | approved | none | [U7](U7-U8-vectors-reports.md) |
| `crates/aegisq-report/src/cbom_in.rs` | G-SEC | `ad438c0dd8c1ffd10a7ea3d6fe3dba5353238e1ed7e876be0ac607dab8697a53` | **changes requested** | V8-2 medium; V8-3, 5 low | [U7](U7-U8-vectors-reports.md) |
| `crates/aegisq-policy/src/rules.rs` | G-SEC | `091161aeadf6c4b4f1b051defb97602b0903d6c1de2eb47ae31c19854cb4da71` | **changes requested** | V11-1, 3, 4 medium; V11-6 low | [U9](U9-policy-rules.md) |
| `crates/aegisq-core/src/recognised.rs` | G-SEC | `0a0ba003192c48b49db62cac773314415eee068438a63957ce6796228c7f5e06` | approved | V11-9 low | [U9](U9-policy-rules.md) |
| `crates/aegisq-policy/src/evidence.rs` | G-SEC | `e0950a1da37c2d9f519abe011c90f8954b09c39d0396259dd0af688c60ae0240` | approved | low and info, see the report | [U9](U9-policy-rules.md) |
| `crates/aegisq-policy/src/data/format.rs` | G-SEC | `d73b9e66bd9860ef8fe601a0c238b78dbb4e5a8388034f4241206176679ca38f` | **changes requested** | V9-2 medium; V9-3 low | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/resolve.rs` | G-SEC | `a1a24424bad3d3d7c3697ddbb5d4f16ab80a232bc1fe26e37d74452b3f30b712` | approved | none; merge and witness search not read again | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/engine.rs` | G-SEC | `8675d9888274c74d1085be6e707850050dd0934840b635d30fbe3bbc84fb0603` | **changes requested** | V9-1 medium | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/flowset.rs` | G-SEC | `5bce0c670d462f7ad47a546dd2eaff71f61551162ec7f6028ec654e66791077e` | approved | none | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/fixture.rs` | G-SEC | `8a242195baeec2a62947441cbcccd02c92a8738950558f4475e9b8e13929d977` | approved | none | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/replay.rs` | G-SEC | `e5dc7305a934572d5652c39cfc4972e759e01eaaa8fb5a7b066f7c465082a12c` | **changes requested** | V9-1 medium; V9-4 low | [U10](U10-data-policy.md) |
| `crates/aegisq-report/src/attest.rs` | G-CRYPTO | `f7e9b0a152904e6f3561a5580894e24fd84d2d74f1f918827707bb76243672b3` | approved | none | [C2](C2-attest.md) |
| `crates/aegisq-cli/src/cmd/attest.rs` | G-CRYPTO | `7dda07f7f00d89581e3883f298a0eca1975fb1b2932b21aa192d4dc2740e0ae7` | **changes requested** | V5-1 low, a stated rule is false; V5-2 low | [C2](C2-attest.md) |

Not gated, with changes requested: `crates/aegisq-discovery/src/protocols.rs` (V4-1), `source.rs` (V2-2, V2-8), `source/imports.rs` (V2-1, 5, 6, 7), `crates/aegisq-core/src/algorithm/names.rs` (V4-2, low), `crates/aegisq-cli/src/cmd/policy.rs` (V11-2) and the NIST policy pack (V11-5). They decide what is silent and which gate passes, so a gate on them is suggested again.

## The findings of 2026-12-24

| Unit | Fixed or answer accepted | Partly | Not checked |
|---|---|---|---|
| [C1](C1-classification.md) | C1b-1 to 4, 6 to 12 | C1b-5 | |
| [C2](C2-attest.md) | C2b-2 to 10 | C2b-1 (statements only) | |
| [U1](U1-material.md) | U1b-1 to 3, 6 to 13 | U1b-4, 5 | |
| [U2](U2-syntax-analysis.md) | U2b-1, 2, 5 to 9, 11 | U2b-3, 10 | U2b-4 (third-party, withheld) |
| [U3](U3-archives-images.md) | U3b-1 to 4, 6 to 8 | U3b-5 | |
| [U4](U4-terraform-kms.md) | U4b-1 to 3, 6, 7 | U4b-4, 5 | U4-F1 to F3 (third-party, withheld) |
| [U5](U5-ai-discovery.md) | U5b-4 to 8 | U5b-1 to 3 | |
| [U6](U6-probe.md) | U6b-1 to 7 | | |
| [U7, U8](U7-U8-vectors-reports.md) | U78b-1 to 3, 5 to 10 | U78b-4 | |
| [U9](U9-policy-rules.md) | U9b-1 to 3, 5, 6 | U9b-4 | |
| [Policy packs](U9-policy-rules.md) | PACKb-1, 2, 4 | PACKb-3 | PACKb-5 to 7 (5 and 6: the text is there, the sources were not compared) |
| [U10](U10-data-policy.md) | U10b-2 to 10; P0Ab-1, 7, 11 | U10b-1 | The other findings on the P0a design documents |

Some rows were checked by reading only. The unit reports say which.

## How it was done

- 11 reviewers, one for each area, and a lead. The review of 2026-12-24 had two or three for most areas, so **this one had fewer cross-checks**.
- Each reviewer was to write its own findings before it opened the earlier ones. Two (signed reports, probe) saw an earlier report first by mistake; their reports say so.
- The lead set the final severity and lowered V5-1 and V7-3 from medium to low, with reasons in the reports.
- The binary first given to the reviewers had the default features only. Those of signed reports, AI discovery and data policy worked around that. The lead ran the main AI and data-policy findings again with every feature on.

## Limits

- **No fix was built or tested.** A changed file has a new hash and needs a new review.
- **An approval is narrow.** It covers the changes since `4cfb921` and as much of the rest as the unit report says, at one hash.
- **Not run:** the full test suite, `scripts/verify.sh`, long fuzzing, the full ACVP sets, other platforms, side channels, a real registry image or cloud account. Times come from a shared machine with four cores.
- **Standards were judged from memory** in most places.
- **Not reviewed again:** the P0a design documents as a whole, the mutant list, and most test code.
- **Not read:** third-party source, and, on purpose, the held-out and independent corpus sources and labels.
- **Not decided here:** the corpus gate, the exit-code exceptions in STABILITY.md, and the release sign-off.
