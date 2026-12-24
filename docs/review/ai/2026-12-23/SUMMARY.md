# Independent AI review, 2026-12-23: summary

**This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. The owner decided on 2026-12-23 that an AI review counts for the gates. It is weaker evidence than a review by an outside expert, and it is not an audit, a certification or a penetration test. A clean result is not proof of security.

- **Reviewed:** commit `63ed8187ff8cc4fff3a4baeb12a838e17eddd9e551a177e88671eea8296cdee4`. At the end of the review `dev/2.x` was at `852e5a1d0af5`, and all 42 gated files had the same hashes there.
- **Result:** of the 42 gated paths, **9 approved and 33 with changes requested**. No path is unreviewed. Both G-CRYPTO gates and the G-SEC gate stay open.
- **How:** one reviewer and one adversary per path, and two reviewers and one adversary for G-CRYPTO, the policy engine and resolver, the probe's TLS code, and the archive and image readers. None saw another's result. The lead merged the reports, decided dissent, and reproduced the most serious findings. Only findings marked "reproduced by the lead" had that second check.
- **Rule for a verdict:** changes requested when a finding is medium or higher, or when a rule stated in the code or the documents is false.

## What to fix first

1. **Private keys and API keys reach reports.** Key text is copied into JSON, CBOM or warnings by four routes: base64url and colon-hex keys pass redaction (U1-F1, U5-F3), a constant used in a call is copied with its value (U2-F1), damaged tar headers are quoted (U3-F1), and JSON type errors are quoted (U3-F8). One strict redaction for every output would close most of it.
2. **A scan says "complete" and the gate passes although something was missed.** One NUL byte after a PEM key (U1-F2), a second gzip member or a directory entry with a size in a tar (U3-F2, F3), JAR members Java loads (U3-F5), a comment at the start of a line (U2-F2), a call split at the dot (U2-F3), `*.tf.json` (U4-F5).
3. **The checks after a scan ignore that it was incomplete.** `policy check` and `diff --fail-on-new` exit 0 (U9-F1, U78-F1).
4. **A project policy can loosen its org** (U10-F2 to F5), and a reroute skips the target's own deny (U10-F1).
5. **Algorithms are called safer than they are.** OpenSSL suites with RSA key exchange, group lists that remove the hybrid, and names that fall through to their digest (C1-F1 to F3).
6. **One small file stops a scan.** A non-ASCII URL panics (U5-F1), a 5 KB JAR and a 170-byte `.tf` file take from 20 seconds to minutes (U3-F6, U4-F1), findings have no cap (U3-F7).

## Gated paths

| Path | Gate | SHA-256 | Verdict | Reviewers' roles | Open findings | Report |
|---|---|---|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | G-CRYPTO | `493e874371c7a44faed565ebd21b195eaf26a65011c75877cf9d44c0185e46f6` | changes requested | 2 reviewers, adversary | C1-F1 to F15 (3 high) | [C1](C1-classification.md) |
| `crates/aegisq-discovery/src/material.rs` | G-SEC | `ed14e38fd18065fc9d9702912e6f83dd66fb1bf50e0f0108a3588e19ce92b6f4` | changes requested | reviewer, adversary | U1-F1 to F12 (2 high) | [U1](U1-material.md) |
| `crates/aegisq-discovery/src/ast/mod.rs` | G-SEC | `238077a7676cc63a1c752da561777b9b04cebcbde0d0be4f558d2b7914fb4b2a` | changes requested | reviewer, adversary | U2-F1 (high), F3, F6, F13 | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/python.rs` | G-SEC | `1df8417a9490ba50b692f75fbf8706ef97e097f5e0853b876424a49ee6312829` | changes requested | reviewer, adversary | U2-F4, F5, F10, F11 | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/java.rs` | G-SEC | `1b5e7a0449c5e632b15a66c99891e4622f98ddbb0d6b262a1d6fece19ab2fb79` | changes requested | reviewer, adversary | U2-F5, F10, F11 | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/go.rs` | G-SEC | `93e2480d98f4c5467a14a8136e687e55dad4369fb222d3294b6ce8fd420612de` | changes requested | reviewer, adversary (attack only) | U2-F5 (low part) | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/typescript.rs` | G-SEC | `4d16780031cf1b62fcea98f036c9080cfc78a9a1366d89ed68f7dcecdc79d89b` | changes requested | reviewer, adversary | U2-F7, F8, F9 | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/csharp.rs` | G-SEC | `e29585e2d26b3df7e43c21fb8f3c1ac6aa5656553d8a8ba8f67c0f830d065b11` | changes requested | reviewer, adversary (attack only) | U2-F5 (low part), F9, F14 | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/rust.rs` | G-SEC | `cfa9478cd14b724ca84efef07ce1b76d404f47621748152f40d3b31d262f6ddb` | **approved** | reviewer, adversary (attack only) | low: U2-F10, F13 | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | G-SEC | `4e0e0094ca6bab008f8d5764dff6be514c64c5d19fa4cd379ed24b21b69c69a6` | changes requested | reviewer, adversary (attack only) | U2-F12 | [U2](U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | G-SEC | `61bde85ec0cc67272a4d4fb01e545fd0c91b26d371185453151679f7d6b0e66b` | changes requested | reviewer, adversary | U3-F6 (high), F10 | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/archive.rs` | G-SEC | `6beb23b579c932c5c8179fc4158349925d34a194f6b017ea9903c36b8fe2da96` | changes requested | 2 reviewers, adversary | U3 (high: F1, F5, F7) | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/jar.rs` | G-SEC | `5027f591bdfaa1025418a74802f77507818f8a226e04c6995d79080c6e7314ee` | changes requested | 2 reviewers, adversary | U3 (high: F7), F11, F12 | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/oci.rs` | G-SEC | `0ef1f1db46f493d760ded0614e4f8fac5f8728bbcac054973ca7c6bda832530b` | changes requested | 2 reviewers, adversary | U3 (high: F1 to F4) | [U3](U3-archives-images.md) |
| `crates/aegisq-discovery/src/kms/terraform.rs` | G-SEC | `0d8b22917dc8afc63a07d983ca8620fe333e16a7493182759b0dc64314f65df7` | changes requested | reviewer, adversary | U4-F1 to F5, F7, F8, F10 | [U4](U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/expr.rs` | G-SEC | `113a360e14ceacdce52b2d50600286f1e2ed5300bba3b4df0b6ea4f1880adc50` | changes requested | reviewer, adversary | U4-F1 to F3 (details withheld), F9 | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | G-SEC | `5c1cfafa4b6d7bdfc37620361895c7255d91e6f48c06a493662319f09f690d18` | changes requested | reviewer, adversary | U4-F6, F8, F11 | [U4](U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/ai/mcp.rs` | G-SEC | `ea0c13bacbc7e3b1859b93a32321662e9e7c8ec504af8090b4095046df55e1b5` | changes requested | reviewer, adversary | U5-F4 to F6, F8 to F10, F14 | [U5](U5-ai-discovery.md) |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | G-SEC | `4b0105de37a17cb17d1c61dda635fc5af5a8166312370e2ffd1eb430e94fcaee` | changes requested | reviewer, adversary | U5-F7, F13 | [U5](U5-ai-discovery.md) |
| `crates/aegisq-discovery/src/ai/callsite.rs` | G-SEC | `9b20bffb0687ff97a5b45eaf98a69788ea59294bf9a7cc8d2a1b2d626c7f2b43` | changes requested | reviewer, adversary | U5-F1, F2 (high), F11, F12 | [U5](U5-ai-discovery.md) |
| `crates/aegisq-probe/src/allow.rs` | G-SEC | `8e89db5ad3ec23a89c5911fc86177e68e0200c5d95d97b684846429725235553` | changes requested | 2 reviewers, adversary | U6-F7, F8 | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/lib.rs` | G-SEC | `57164833099d4a4f035c48464aade92f4fdb83a8301ac2283ae00de2eec81f72` | changes requested | 2 reviewers, adversary | U6-F1 to F5, F9 | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/tls.rs` | G-SEC | `2cc1562a2136ce9580984ddb10e9deabd3722e6076ba0f9d66a50bfd69d190aa` | changes requested | 2 reviewers, adversary | U6-F1, F6, F10 | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/ssh.rs` | G-SEC | `ed31205e4de61dadfcfb7ae59c28e1205f891288dba05ec8dc780fce934c64d3` | **approved** | reviewer, adversary | low, in its caller: U6-F5 | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/legacy.rs` | G-SEC | `bfe9c2e2c75d8c1c58e64022faabf2ca2833858de04d78763f3cc3d31dcd2b1a` | **approved** | 2 reviewers, adversary | info: U6-F11 | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/socks.rs` | G-SEC | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | **approved** | reviewer, adversary | low, in its caller: U6-F9 | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/starttls/mod.rs` | G-SEC | `04f0c959ccd08ab8f13b53d7f55707af2e663f986ac285f0ec75437a60afbf6d` | **approved** | reviewer, adversary | none of its own | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/starttls/smtp.rs` | G-SEC | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | **approved** | reviewer, adversary | none of its own | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/starttls/ldap.rs` | G-SEC | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | **approved** | reviewer, adversary | none of its own | [U6](U6-probe.md) |
| `crates/aegisq-probe/src/starttls/postgres.rs` | G-SEC | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | **approved** | reviewer, adversary | none of its own | [U6](U6-probe.md) |
| `crates/aegisq-bench/src/acvp.rs` | G-SEC | `305dde2788b0be2bb72468a9855d0e854197d5b45f974536449189a62b8fdcf3` | changes requested | reviewer, adversary | U78-F7 | [U7/U8](U7-U8-vectors-diff-cbom.md) |
| `crates/aegisq-report/src/diff.rs` | G-SEC | `610be2c883c0706c98299069ddc92c400150dd8426cf115a6b442dce6a062853` | changes requested | reviewer, adversary | U78-F1, F2, F8 | [U7/U8](U7-U8-vectors-diff-cbom.md) |
| `crates/aegisq-bench/src/providers/external.rs` | G-SEC | `e391b849d6773c988004fc9c284926983cdfead60f18fa60e18cdf8630f42cab` | **approved** | reviewer, adversary | info: U78-F12 | [U7/U8](U7-U8-vectors-diff-cbom.md) |
| `crates/aegisq-report/src/cbom_in.rs` | G-SEC | `cf3a15ccc83c68121fafc6587238a24e7409e872d1e93b130089966b2b1c6423` | changes requested | reviewer, adversary | U78-F3 to F5, F9, F11 | [U7/U8](U7-U8-vectors-diff-cbom.md) |
| `crates/aegisq-policy/src/rules.rs` | G-SEC | `43396454a855e26302103fd9753b096d69e9ce5d4e2d9a92859901846dee4a75` | changes requested | reviewer, adversary | U9-F1, F2, F4, F6 | [U9](U9-policy-rules.md) |
| `crates/aegisq-policy/src/data/format.rs` | G-SEC | `e7b17d11269aa1c1c7c1165fea86177627bd323ae6295a6e20b5231b15b9d5bb` | changes requested | reviewer, adversary | U10-F11, F12, F15 | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/resolve.rs` | G-SEC | `4b34a02baa2947f4d3247e0d49c21db8415bcb31aea80eaa89d176fc0e7a3b92` | changes requested | 2 reviewers, adversary | U10-F2 to F8 (3 high), F14 | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/engine.rs` | G-SEC | `41abc181770aab6404deb9a4a9b17b9807d9ca90791d3cf982371f125a363ca3` | changes requested | 2 reviewers, adversary | U10-F1 (high), F9, F14, F16 | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/fixture.rs` | G-SEC | `2a7ab7c83d7fbfd6b5721f2106d28f72267e6e892ce0aabb3c9ada7e73433bb9` | changes requested | reviewer, adversary | U10-F11, F13 | [U10](U10-data-policy.md) |
| `crates/aegisq-policy/src/data/replay.rs` | G-SEC | `49de76ba09992148688e1d65b4b2d1eed9bf6596bb421c0432a40cfa0f5048bc` | changes requested | reviewer, adversary | U10-F10, F16 | [U10](U10-data-policy.md) |
| `crates/aegisq-report/src/attest.rs` | G-CRYPTO | `639ceff7cdee0ac40d18b1796b33b147fc1b30922f802c72d5eb6825673ef9ea` | changes requested | 2 reviewers, adversary | C2-F1 to F13 | [C2](C2-attest.md) |
| `crates/aegisq-cli/src/cmd/attest.rs` | G-CRYPTO | `f2c598afb2034b2faf3d7b2e5d221d2b782bbd92af440e2fe4458267cbc56528` | changes requested | 2 reviewers, adversary | C2-F1 to F13 | [C2](C2-attest.md) |

## Other items

| Item | SHA-256 | Verdict | Reviewers' roles | Open findings | Report |
|---|---|---|---|---|---|
| `docs/design/privacy-architecture.md` | `4c9457da5dd21905adc9ea7c119cfc0ec87a546737d4e9cc0dc7d67f425be83e` | changes requested | security role, 2 cryptography role (where it had questions), adversary, refuter | P0A-F1 to F45, see the report | [P0a](P0A-design.md) |
| `docs/design/data-policy.md` | `ee37fff9817e012036a6866785876b1b87e8b50c7658d8b95f0ebe6e29aa57be` | changes requested | security role, 2 cryptography role (where it had questions), adversary, refuter | P0A-F1 to F45, see the report | [P0a](P0A-design.md) |
| `docs/design/pseudonymization-dlp.md` | `83fe0831105c1974b097c70c32742a6976aa276aaf0c37ec3604ba567ae6a8e5` | changes requested | security role, 2 cryptography role (where it had questions), adversary, refuter | P0A-F1 to F45, see the report | [P0a](P0A-design.md) |
| `docs/design/vault-and-ledger.md` | `c2e06665b0cdc649a3801ea6dee7deb11746694ed384e6dfbc5be8e18dfb9652` | changes requested | security role, 2 cryptography role (where it had questions), adversary, refuter | P0A-F1 to F45, see the report | [P0a](P0A-design.md) |
| `docs/design/aibom.md` | `2254c42f9bd5e7b9901b28c94f74447c0ad9afee769aaf6178035336e2614949` | accepted as design | security role, 2 cryptography role (where it had questions), adversary, refuter | none | [P0a](P0A-design.md) |
| `docs/design/privacy-threat-model.md` | `1577bc7331361ebb7bc5f6159c6070c038cd1df912a80a3896c908d881256c63` | changes requested | security role, 2 cryptography role (where it had questions), adversary, refuter | P0A-F1 to F45, see the report | [P0a](P0A-design.md) |
| `docs/review/P0A_ADVERSARIAL_TEST_PLAN.md` | `e20613c47e6a7683d86f14d6799cb39692a2b46d59fe58ea4c83ec3d6c5ae112` | changes requested | security role, 2 cryptography role (where it had questions), adversary, refuter | P0A-F1 to F45, see the report | [P0a](P0A-design.md) |
| `docs/review/P0A_REMEDIATION_MATRIX.md` | `729556c04a5f786a5fbc97696d8b73dc0af76266294d14803ee367ad0f02c332` | changes requested | security role, 2 cryptography role (where it had questions), adversary, refuter | P0A-F1 to F45, see the report | [P0a](P0A-design.md) |
| `docs/review/P0A_TEST_VECTORS.md` | `b05e4b62ea925f1a18154ad799258a18ce0b3a4e292c5a75b2850d625c8f7d5c` | changes requested | security role, 2 cryptography role (where it had questions), adversary, refuter | P0A-F1 to F45, see the report | [P0a](P0A-design.md) |
| `docs/review/P0A_CRYPTO_SECURITY_REVIEW.md` | `5b5c27f1d0525aae984ee8bb97e7811644a79884ce490dd182c5d101d90c09f4` | changes requested | security role, 2 cryptography role (where it had questions), adversary, refuter | P0A-F1 to F45, see the report | [P0a](P0A-design.md) |
| `crates/aegisq-bench/src/kat/mldsa.rs` | `6933fe30e4a7f48c6f6e29f9beb6b07e5b68e8a26d437f223a89d0f731e604e3` | changes requested | reviewer, adversary | EXT-F1 to F9, see the report | [helpers](provider-helpers.md) |
| `crates/aegisq-bench/src/providers/rustcrypto.rs` | `54aac35aee4af1c10d3b97bc61a1cb8de9116e45c3af0982acacfdf2d6b63d1c` | changes requested | reviewer, adversary | EXT-F1 to F9, see the report | [helpers](provider-helpers.md) |
| `tools/providers/openssl35/harness.c` | `21bd1fec0a1de825d5540a3fc775fb1a5bff0b24f6f4dbdd355665905be94fd4` | changes requested | reviewer, adversary | EXT-F1 to F9, see the report | [helpers](provider-helpers.md) |
| `tools/providers/libcrux-pq/src/main.rs` | `256e7d3300afb7827c0a4b2c9f932ab34b8b423133433a54e3f25b8db3b7d5f0` | changes requested | reviewer, adversary | EXT-F1 to F9, see the report | [helpers](provider-helpers.md) |
| `xtask/src/openssl35_harness.rs` | `380bc31c5e8670b7acbc27762d0cbf38cc2ecf4b90455c4e17e76faa4981c9bf` | changes requested | reviewer, adversary | EXT-F1 to F9, see the report | [helpers](provider-helpers.md) |
| `crates/aegisq-bench/src/kat/mlkem.rs` | `f12552cd3bed6db24f37eff45f3441bb2411a00ddfd48f10275a4296565dc239` | approved | reviewer, adversary | EXT-F1 to F9, see the report | [helpers](provider-helpers.md) |
| `crates/aegisq-bench/src/kat/mod.rs` | `2021322700ccdcbe907c6df44ce20326bc28e4e0b5406ebd40a96906295e48f8` | approved | reviewer, adversary | EXT-F1 to F9, see the report | [helpers](provider-helpers.md) |
| `crates/aegisq-bench/src/kat/slhdsa.rs` | `2ed7f4ea1f4bb115f5fb9644d87ddecf35790b6c5f1a08cc7a118d0d511def51` | approved | reviewer, adversary | EXT-F1 to F9, see the report | [helpers](provider-helpers.md) |
| `crates/aegisq-bench/src/providers/mod.rs` | `09a875578c9efc6b036b11eb868646c154319bebb35028a69e8225945b8b6d3e` | approved | reviewer, adversary | EXT-F1 to F9, see the report | [helpers](provider-helpers.md) |
| `crates/aegisq-bench/src/providers/aws_lc.rs` | `c47306ff016cc18981c0f22b0473567e9e420bea0f2d7fc4345a49bafbd6dba6` | approved | reviewer, adversary | EXT-F1 to F9, see the report | [helpers](provider-helpers.md) |
| `tools/providers/go-mlkem/main.go` | `4b3dc606891ae74bd8e309348e12bdc0dd6c8de97f10f63c6fcbc936d29fcbd1` | approved | reviewer, adversary | EXT-F1 to F9, see the report | [helpers](provider-helpers.md) |
| `examples/policies/cnsa-2.0.toml` | `30f01d9893455376d1ed82d57d9f7b2cef7a123b49b8481726aa158fe0d0258b` | changes requested | reviewer, adversary | PP-F1 to F6 | [packs](policy-packs.md) |
| `examples/policies/eu-pqc-roadmap.toml` | `8b7920ca370bdf60d0731ab54202a92bd5976e188fb17665f0a026c1f19b069a` | changes requested | reviewer, adversary | PP-F1 to F6 | [packs](policy-packs.md) |
| `examples/policies/nist-ir-8547.toml` | `0e3c804fa42b6a5deabafb4ccd3fb775409723b088703118bfc6bfbcfbe5ed16` | changes requested | reviewer, adversary | PP-F1 to F6 | [packs](policy-packs.md) |
| `docs/mutants/survivors.txt` | `3b4d2b3472d83da076e67212da91e5df2f8cb15127d19cdd747a8ff46a6cde11` | changes requested | 2 reviewers | MUT-F1 to F3 | [mutants](mutants.md) |
| `docs/MUTATION_TESTING.md` | `6ddefefb66f95cf118b4a80191de2474adf1142cda38f131944d396354e4f23b` | changes requested | 2 reviewers | MUT-F1 to F3 | [mutants](mutants.md) |
| `crates/aegisq-policy/src/config.rs` | `d665e0e4d609106ed00f6fca5586c4d14b4ca08aa9cb617119067ae8cf185d6c` | changes requested | reviewer, adversary | U9-F2, F3, F5 | [U9](U9-policy-rules.md) |

- **Policy packs:** 3 of 15 entries are verified against the source by both reviewers. The other 12 have the right date and quote, but a mapping that is wrong or disputed.
- **G-CRYPTO packet AQ-11 and AQ-12:** each question is answered in [C2-attest.md](C2-attest.md). Of P-1 to P-12, one is not accepted (P-11, `--max-age`) and one is changed (P-4).
- **P0a:** as design, C4, C10 and the surrogate randomness are acceptable. C5 cannot be decided. The other items need changes.
- **Mutants:** 16 of 18 entries are equivalent, one is not and is labelled as such, one is labelled wrongly.
- **The fixes in `3d59cc4` and `6ee797e`** were read as part of their files. The vendored parser fix does not cover every slow form (U4-F1), and the bound on path patterns leaves the number of scopes open (U9-F3). The size limit for the syntax parsers still has two ways around it (U2-F6).
- **Everything else blocked on a review**, with the reason where it was left out: [other-blocked-work.md](other-blocked-work.md).

[ledger-entries.toml](ledger-entries.toml) proposes entries for the approved paths only. Only the owner records them.

## Limits

- **Third-party details are withheld.** U4-F1 to F3 and EXT-F3 also concern published third-party software. Their inputs and causes are not in this repository; the owner gets them separately.
- **No fix was built or tested.** Every suggested fix is a proposal, and a fixed file has a new hash and needs a new review.
- **Adversaries did not read every file in full.** For `ast/{go,csharp,rust,wrappers}.rs` the adversary attacked the file without reading all of it.
- **Severity is a judgement.** Where reviewers disagreed, the unit report says so under "Dissent".
- **Builds.** Several reviewers first shared one build folder, where one copy's test program could replace another's. The problem was noticed late. The reviewers still running then were told, and the reports of U1-r1, U10-r1, U10-r2, U10-adv and MUT-r1 rest on repeated runs in private folders. The lead repeated U6-F10. Most other findings rest on one prebuilt program; the reports that finished earlier do not always say which program a test run used, and the timing in U2-F13 was not repeated.
- **Times** come from a loaded machine with four cores.
- **Not done:** long fuzzing, the full ACVP sets, `scripts/verify.sh`, platforms other than Linux on x86-64, side channels, and the source of third-party libraries apart from the vendored file.
- **Not read:** the held-out and independent corpus sources and labels, on purpose.
