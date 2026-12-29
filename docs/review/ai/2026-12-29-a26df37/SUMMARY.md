# Independent AI review of the twenty-third candidate (a26df37): summary

> **This is an AI review. No human reviewed anything recorded here.** Reviewer and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `a26df3723c4311fba89ccb4e689c4aa0959b431cbffe510348899159bbb3e594`, implementation digest `44b666e897767a3317d5d8762f82f60b602c9adb83d9dcce7da0b00c05803371`, 220 files, compared with `f087e3f`. One reviewer, working alone.
- **Result:** A-13 is **fixed**. **List A is empty.** List B has two new entries, B-46 (low, new with this fix) and B-47 (info, old).
- **Gated paths:** all 59 are unchanged since the last review, and their approvals carry over by hash. None was read again. None has changes requested, and none is "not reviewed".

## Is the long fuzz campaign worth starting now? Yes

Nothing found here needs a change of code first. This is no statement about what the campaign will find.

## Pin

| Check | Result |
|---|---|
| `cargo xtask candidate` | 220 files match, digest as above |
| Digest from the list with `sha256sum` only | the same |
| `sha256sum -c docs/review/packages/dev2x-a26df37.sha256` | 59 of 59 `OK` |
| `crates`, `vendor`, `Cargo.toml`, `Cargo.lock`, `.cargo` at `a26df37` and `e323ef7` | the same |
| Product code that differs from `f087e3f` | `crates/aegisq-discovery/src/source/dynamic.rs` only, in `scan` (one statement, two lines of comment) |

| File without a gate (`crates/aegisq-discovery/src/source/`) | SHA-256 |
|---|---|
| `dynamic.rs` (changed) | `ff8cca12e3ec0e043cc5072d8e7a78d082ea2d517aec9112b7546ad1dde56f2c` |
| `code.rs` (unchanged) | `01a973225b92a5be80cdb6aac90f5ccb8b2dcf4cffb7e52a97bf0d57ad7296c3` |
| `imports.rs` (unchanged) | `4dcb50cad4f97ed119df942acbb7f64d23c2228f57dc6df1712da491804c4bf9` |
| `lexical.rs` (unchanged) | `0f6b12aaa133fda1c1abeeddbc28ebd92eee6a177aa102a3a8c42ed5c0be0773` |

## List A: needs a change of code before the campaign

None.

## List B: known limits, to be written down

### B-46: the note is also said because of an `#if` in the next statement

**Low, new with this fix.** `source/dynamic.rs:562` (the end that is used), with `source/code.rs:236-240` (`skips_in`, which goes on over white space to the next code).

```csharp
using HA = System.Security.Cryptography.HashAlgorithm;
class A { void F() {
var h = HA.Create(
    "SHA256");
#if DEBUG
Log();
#endif
#if TRACE
Trace();
#endif
End();
} }
```

SHA-256 of this file: `aa8818755e7c2dcd53e2bfe7357ecb31be5335ee9ba6c986d1bbda960efd16b5`.

| Program | Line 3 |
|---|---|
| `f087e3f` | SHA-256 |
| `a26df37` | SHA-256, **and "selects its algorithm at run time from a value the scan did not resolve"** |
| both, with `HashAlgorithm.Create(` | SHA-256 |

The same with `HA` and `.Create("SHA256");` on two lines, with eight or more parts of one `#if` without `#else` after the call, also behind a blank line or a comment, and with `--no-syntax`. It needs a call over two lines or more. It does not happen with one short `#if` after it, with other code between, or with the call on one line. A second form: in `var g = HA.Create("SHA256"); Use(` with a long `#if` in the arguments of `Use`, the first call gets the note too.

**Cause.** The end is that of all that was joined, here the `;`. `skips_in` then goes on over what is blank up to the next code, because an argument can go on there. After a `;` it cannot, but the directives are blank in a reading, so the `#if`s of the next statement are counted.

**The written limit is too narrow.** SECURITY_ASSUMPTIONS.md says "for an `#if` after the argument in the same statement". Both forms above are in another statement.

**Why it is not on list A.** The statement is wrong, but on the careful side: the algorithm is still reported, nothing is lost, the gate of `--fail-on high` passes as before, and `dynamic.rs` says of these records that "too many are better than too few". It needs an alias of a rarely used class. A-10, A-12 and A-13 were the opposite: "complete" about a file that uses MD5.

**What to do.** Correct the sentence, for example: "for an `#if` after the argument, in the same statement or directly after it, or in a later statement that starts on the same line". The document is not frozen. If the code changes for another reason anyway: do not go on over white space in `skips_in` where the byte at `r.end` is `;`. This was tried in a copy. The first form is gone; of 3,283 notes in 2,500 generated files 740 go away, none that the same file has with the class by its own name, and no algorithm of a combination is left without a report. The trial is no review of a fix, and it is **not** a reason to reset the hours.

### B-47: `Create` through `using static` of the class that chooses by name

**Info, old** (the same at `f087e3f`). `source/imports.rs:130` (`CS_STATIC`). After `using static System.Security.Cryptography.HashAlgorithm;` the call `Create("MD5")` is not reported, and after `using static …CryptoConfig;` neither is `CreateFromName("MD5")`. With `using static …MD5;` `Create()` is found. The list holds the classes of one algorithm only. This is a spelling that AegisQ does not know, and nothing false is said of the call. One sentence in SECURITY_ASSUMPTIONS.md is enough.

## A-13: fixed

- **Original input, unchanged** (the chain of eleven parts with MD5 as the eighth): `f087e3f` says SHA-256, SHA-384, SHA-512 and no more. `a26df37` says "chosen at run time" as well, in both modes.
- **Other spellings, all fixed, both modes:** one `);` after the `#endif`; CRLF; characters of several bytes before the call and in the parts; comments between all parts of the name; `?.`; two calls on the line; the call inside another call; the whole call in an `#if`; the alias with two meanings in an `#if`; an alias inside a namespace; an alias of `HMAC`. `CryptoConfig`, `KeyedHashAlgorithm`, `SymmetricAlgorithm`, the namespace and `global using` are in the generated files. A file that ends in the last part had the note before.
- **Generated files:** 5,300 (three seeds), each written twice, with aliases and with the classes by their own names. Wherever the second has the note, the first has it: 0 missing in both modes. At `f087e3f` 3,189 are missing.
- **Combinations written out:** 6,257 files without directives, sampled from every tenth generated file. Of 14,235 algorithms in them (14,849 with `--no-syntax`) none is left without its name or the note on its line. At `f087e3f` it is 314 (358).

## Answers to the questions on the change

1. **Is every such call reported?** Yes, in all that was read and tried, but for calls that no reading finds (a written limit, and B-47).
2. **Can the end be wrong?** Not in a way that breaks anything, by reading:
   - *Outside the joined text, or before the start:* `c.end` of a call of the list is never before its name. The fallback is the last byte of the text the call was found in.
   - *Underflow:* `Code::joined` gives no empty text, and `checked_sub` would give no end.
   - *Inside a character, or past the end of the file:* it can be the last byte of a longer character, but it is only used on bytes, and `skips_in` reads with `get`.
   - *Where the end does have a place* (the argument ends in a name of `using`), it is the start of that name. A literal cannot end so.
   - *Too short:* a call whose argument is cut off by the end of the joined text is `Later` or too long, and both have the note already.
   - *Too far:* yes, that is B-46 and the written limit.
3. **Is the note said of calls that are read in full?** In C#, yes: the written limit and B-46. In other languages, no: the end is only used where there is a reading by parts, and those exist only for C# with a `#`.
4. **Is a finding lost, doubled or moved?** No. In all generated files the findings are the same, with the same lines, no note is lost, and no call has two.
5. **Time and memory.** Bounded. The new end costs up to 1.3 times on made-up lines of 90 such calls (1.2 MB: 6.1 s against 4.7 s), and grows with the length, not its square. Up to 1.8 MB of blanks after such calls: 0.49 s against 0.34 s. Memory at most 4 MB more.

## What else was compared

- The programs have different hashes: `72a000c7…` (`f087e3f`) and `3a344768…` (`a26df37`), built in directories of their own.
- `crates/` of this repository, and 7,499 files of published packages (5,311 findings): the same reports. These have hardly any C#, so they only show that nothing else changed.
- **The tests:** `call_forms` (44) and `csharp_directives` (1) pass at `a26df37`. With the old `dynamic.rs`, the new test and the generator fail, as they should; the other 43 pass.
- **`crates/aegisq-probe/tests/hostile_servers.rs`:** the change was read, not run here. The lock is held around each start of `openssl`; no path takes it twice; no assertion is weaker. The last review came to the same result.

## B-41 to B-45: the text says what the program does

The inputs named in SECURITY_ASSUMPTIONS.md were run through both programs, with the same output.

| Finding | Result |
|---|---|
| B-41 | right: the call after `%64x\|%3d` is hidden, its finding, place and algorithm stay; with `%5d` the line stays |
| B-42 | right: all three are shown |
| B-43 | right: shown, and also with real spaces; after `--password` it is masked |
| B-44 | right: shown with `%2B`, masked with a plain `+` |
| B-45 | right: neither form is read as an assignment |
| "Of two `using` on one line only the first is read" | right |
| "for an `#if` after the argument in the same statement" | **too narrow**, see B-46 |

## RESPONSE.md

It was read after the code and before the programs were run. Its description of the fix holds, and so does its negative control in kind (its own generators were not repeated). "Also for an `#if` after the argument in the same statement" is the sentence that B-46 corrects.

## GitHub's checks

Of `e323ef7`, seen at 20:44 UTC. **Neither run had ended**, so this review does not know how they end.

| Run | State |
|---|---|
| 52607689206 (CI) | 7 of 11 jobs successful, 4 running |
| 52607738841 (short fuzz) | 1 of 41 jobs successful, 35 running, 5 waiting |

None had failed.

## Ledger

There is no `ledger-entries.toml` here. No gated file changed, so the entry proposed in [the last review](../2026-12-29-f087e3f/ledger-entries.toml) for `untrusted.rs`, and those of the earlier reviews, still hold as proposed. `dynamic.rs` has no gate.

## Limits of this review

- One AI reviewer. Only `scan` and what feeds it were read: `dynamic.rs` up to its tests, the C# part of `code.rs`, and in `imports.rs` and `lexical.rs` the functions that give places.
- The 59 gated paths were compared by hash only. The change does not touch what their approvals rely on.
- The generator is the reviewer's own and makes only the forms that it knows. Its files have at most four calls, and an `#if` in an `#if` at most once. No real C# project was scanned.
- Not run: `scripts/verify.sh`, the whole test suite, fuzzing, Windows, macOS.
- The held-out and independent corpus was not opened.

## Every gated path

For each, the hash was compared at `a26df37`, at `e323ef7`, in the package and with the last review. The report is that of the review that read the file.

| Path | Gate | SHA-256 | Verdict | Report |
|---|---|---|---|---|
| `crates/aegisq-core/tests/snapshots/classification.txt` | G-CRYPTO | `a51a108bf968b5895adda05c6907284d072759e9605bbda062a463cf2f16b151` | approved earlier, unchanged | [C1](../2026-12-26-328392d/C1-classification.md) |
| `crates/aegisq-core/tests/snapshots/spellings.txt` | G-CRYPTO | `0b5a41c9d0afbaf1b2490427b8cd63b3aa7fc6cda804f03cd20a57f0b425aebf` | approved earlier, unchanged | [C1](../2026-12-26-328392d/C1-classification.md) |
| `crates/aegisq-core/src/one_reading.rs` | G-CRYPTO | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | approved earlier, unchanged | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/document.rs` | G-CRYPTO | `4994776634d7a424366900b54a8555fa70bbd0729ef72903d6c2f74e46a9edfe` | approved earlier, unchanged | [U9](../2026-12-26-328392d/U9-policy-rules.md) |
| `crates/aegisq-discovery/src/material.rs` | G-SEC | `f78597efed241b0a81d6e8dd5cd3c52fe54076841a6c0609059f61bdebc78fd0` | approved earlier, unchanged | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-discovery/src/material/shapes.rs` | G-SEC | `522e4ca86796ab20e0e544b2016d305ae013575aa27a0150ffac58d8073d4154` | approved earlier, unchanged | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-core/src/untrusted.rs` | G-SEC | `9dccd3d2e7623e690424e5fe9cee7096218faa50b8313eba72fe955e7de254d2` | approved earlier, unchanged | [U1](../2026-12-29-f087e3f/U1-material.md) |
| `crates/aegisq-discovery/src/ast/mod.rs` | G-SEC | `a00fb7d43653cb5810ff310a8e312ea82e68cd4686fe5dee54ed1cb3e32aa304` | approved earlier, unchanged | [U2](../2026-12-28-c2c2a5e/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/process.rs` | G-SEC | `2947d0f7107269c0782c41c6a089586deacb4acddceebcc3a237bb29652d1abf` | approved earlier, unchanged | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/python.rs` | G-SEC | `7ec487810af9d5aafd52246503e7965b6923e3a79d63b8869e7291afdab55aeb` | approved earlier, unchanged | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/java.rs` | G-SEC | `95c853987e064e45dad4abd0bc7ece576183a31970889d27f839594dd4a0ed3c` | approved earlier, unchanged | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/go.rs` | G-SEC | `0b74d01c0453650593ef0a7e289b4daa3e145836381c0a32e700a4297fa4f4dd` | approved earlier, unchanged | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-discovery/src/ast/typescript.rs` | G-SEC | `fad70cd34821262edac53e69d67ea7d8ceb13bc1bf1960c480efd270812a1f60` | approved earlier, unchanged | [U2](../2026-12-26-328392d/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/ast/csharp.rs` | G-SEC | `0ca585336489d0564acc9f48c23f3927943255c66181e798899d22b04ceb93a7` | approved earlier, unchanged | [U2, U3](../2026-12-26-b6f67ba/U2-U3-archives-sources.md) |
| `crates/aegisq-discovery/src/ast/rust.rs` | G-SEC | `62ed77c5984a10dff3e5cecdb50736372efc812fff1f374f1f0c0215b2357f4b` | approved earlier, unchanged | [U2, U3](../2026-12-26-b6f67ba/U2-U3-archives-sources.md) |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | G-SEC | `803fecfb2a03c73ce7ce692b6f22b1e3a88d9ca05376cc1219da0607f6249345` | approved earlier, unchanged | [U2](../2026-12-29-a05e150/U2-syntax-analysis.md) |
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | G-SEC | `3338f7b6720f778ce0890029b82ebd64237da2262e6c1a8f8b42d257dba0af86` | approved earlier, unchanged | [U3](../2026-12-26-7691e3b/U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/archive.rs` | G-SEC | `c12fad3b26d2929a04252e27dc0868a4ee7fe1fe93fb28699dffbafa0224d1fd` | approved earlier, unchanged | [U3](../2026-12-26-7691e3b/U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/names.rs` | G-SEC | `fac6f4a8e3b469b2e68e843b9f9d95672b991f5da26e381d9d861504b7149d2e` | approved earlier, unchanged | [U3](../2026-12-26-7691e3b/U3-archives-images.md) |
| `crates/aegisq-discovery/src/binary/jar.rs` | G-SEC | `f934e5668ae6043433c15f122529aa6e05fd6a0876cc6ca3097572c62c318f64` | approved earlier, unchanged | [U2, U3](../2026-12-26-b6f67ba/U2-U3-archives-sources.md) |
| `crates/aegisq-discovery/src/binary/oci.rs` | G-SEC | `a2394dc48e3fd6fe4a0b7500a14635159e937120f1491c7197060f3ccfa8f137` | approved earlier, unchanged | [U2, U3](../2026-12-26-b6f67ba/U2-U3-archives-sources.md) |
| `crates/aegisq-discovery/src/kms/terraform.rs` | G-SEC | `3381b9195f319e39a895d25c896d53b6098f6b32e7c034d02d99fcac30006a46` | approved earlier, unchanged | [U4](../2026-12-27-51814f5/U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/terraform/values.rs` | G-SEC | `baaf2d421c4bcf3186d30640e2c1e1faa20bfb254f04204749ad956ad7b58277` | approved earlier, unchanged | [U4](../2026-12-26-b6f67ba/U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/kms/cli_json.rs` | G-SEC | `652a252eb073a72f13a66f28e37b67de66959cfead17f05663d1ca2aa7a9b651` | approved earlier, unchanged | [U4](../2026-12-26-328392d/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/expr.rs` | G-SEC | `bdb4c45b52812f4b910a5f6277c356bc6e4f918082add8e7b201571d988500e5` | approved earlier, unchanged | [U4](../2026-12-26-b6f67ba/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/template.rs` | G-SEC | `0ee11ae71f23145416e7c4117a5c00c29e901354f7733e8c11eee5951e416eb6` | approved earlier, unchanged | [U4](../2026-12-26-7691e3b/U4-terraform-kms.md) |
| `vendor/hcl-edit/src/parser/nesting.rs` | G-SEC | `da1bd3a49a442e1a09cde360f846f48c237954916858acb2dc89dcc46b5e0fad` | approved earlier, unchanged | [U4](../2026-12-27-51814f5/U4-terraform-kms.md) |
| `crates/aegisq-discovery/src/ai/mcp.rs` | G-SEC | `feac4aa4eb6bdb027f56bdd52a93bd75e2d05ccd7ec1bfab2c8e22171450ce55` | approved earlier, unchanged | [U5](../2026-12-28-c2c2a5e/U5-ai-discovery.md) |
| `crates/aegisq-discovery/src/ai/user_configs.rs` | G-SEC | `5000e67046abe1361231a0c566717df6759772f325923be0808b9097ccdf0d20` | approved earlier, unchanged | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-discovery/src/ai/callsite.rs` | G-SEC | `3964487a8b67e4059d9ad436ec43b13234d2c261add149cc1285c20fc17c6de2` | approved earlier, unchanged | [U5](../2026-12-26-7691e3b/U5-ai-discovery.md) |
| `crates/aegisq-probe/src/allow.rs` | G-SEC | `064b230892f4df0a6a839a77c82c9d43cd600d24bbe2f50d453890a8543a0028` | approved earlier, unchanged | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/lib.rs` | G-SEC | `294f40fc406fa6e2ccf8e96d2a3cf0f2fdaa34421f72a3801bcdab50cfc761ca` | approved earlier, unchanged | [U6](../2026-12-26-7691e3b/U6-probe.md) |
| `crates/aegisq-probe/src/tls.rs` | G-SEC | `ff6f21cac66f9d6db685167eb059518191652e369f92867f2e7d051f232e2606` | approved earlier, unchanged | [U6](../2026-12-26-7691e3b/U6-probe.md) |
| `crates/aegisq-probe/src/ssh.rs` | G-SEC | `8bf57ef2bcf4e44a57a5792a840e82350cc9db14baaa3271e4af46fa4ed790f4` | approved earlier, unchanged | [U6](../2026-12-26-328392d/U6-probe.md) |
| `crates/aegisq-probe/src/legacy.rs` | G-SEC | `6c0a764280566750a21c019909db9f51702b7f94b4bed4ecede7ae510bf21819` | approved earlier, unchanged | [U6](../2026-12-26-7691e3b/U6-probe.md) |
| `crates/aegisq-probe/src/tls12.rs` | G-SEC | `e0115714d9b402308f1e52ae0b33ad96dab14365aaec00b95051c9636a055e7b` | approved earlier, unchanged | [U6](../2026-12-26-328392d/U6-probe.md) |
| `crates/aegisq-probe/src/mask.rs` | G-SEC | `4b1ddd470e81654e3a925e5b863ae42ad24b8ac1864ba038b66eaab844883570` | approved earlier, unchanged | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-probe/src/socks.rs` | G-SEC | `6d79f20da7ecfdd3192cf07c4e8992575ba52a44fa436609150fb98d102c6b28` | approved earlier, unchanged | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/mod.rs` | G-SEC | `3c4f2dbb3cfc4815981aa5ea3ad67bbb0c621e6d7a3876c1e153ec3f0661916b` | approved earlier, unchanged | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/smtp.rs` | G-SEC | `c15abdaa1a4844e7f83ba888fe1b27a2a92748c9228f3a7a285ecf8a2406505a` | approved earlier, unchanged | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/ldap.rs` | G-SEC | `612b5a104660acb8e6caded52e2d806b3fadb626ac82104c17b98cfd9b78d226` | approved earlier, unchanged | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-probe/src/starttls/postgres.rs` | G-SEC | `bca6da0c9f6b0228ff01c7f0dfc42f08eb8092b1aff92f79402da7cf041a6122` | approved earlier, unchanged | [2026-12-24](../2026-12-24/SUMMARY.md) |
| `crates/aegisq-bench/src/acvp.rs` | G-SEC | `c2174ed05a9d6d343ad814af9d3798c895dfe00756d126eb9df7d210b8d2041f` | approved earlier, unchanged | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-report/src/diff.rs` | G-SEC | `522a5d1a7aeb3e50e0f9d32e8d508c0a2b0da1a656eb21e03eea79a4af2e6047` | approved earlier, unchanged | [U7](../2026-12-27-51814f5/U7-reports.md) |
| `crates/aegisq-report/src/json_in.rs` | G-SEC | `4f5bca27764ada134a27265b9c5dd5735b1ff5a8538c21a42749848c3058d580` | approved earlier, unchanged | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-bench/src/providers/external.rs` | G-SEC | `8346096cca2ff5c249d9bd2e67f84d7f1b3c290e7bd6e6ca3c924efff1943f9b` | approved earlier, unchanged | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-report/src/cbom_in.rs` | G-SEC | `4c9af549f192babe5a5190d032adc0e16e28c44a5e677dc162d16937d1dbc4e0` | approved earlier, unchanged | [U8](../2026-12-28-c2c2a5e/U8-reports.md) |
| `crates/aegisq-policy/src/rules.rs` | G-SEC | `681f15b9226be041a2028ec2a770fdcdc759c92ec0b5a77dbfc521697c81650e` | approved earlier, unchanged | [U9](../2026-12-26-328392d/U9-policy-rules.md) |
| `crates/aegisq-policy/src/beside.rs` | G-SEC | `3d2613f1f9b66096c187ef67a205791707c46b0a0d941e0061eb3d12b9d5ed82` | approved earlier, unchanged | [U9](../2026-12-27-51814f5/U9-policy-rules.md) |
| `crates/aegisq-core/src/recognised.rs` | G-SEC | `09a9bac2c8bd41c9f8ed4d7b8194bc4b2d5506f65a220d68470b550ead65a1fa` | approved earlier, unchanged | [U1](../2026-12-26-328392d/U1-material.md) |
| `crates/aegisq-policy/src/evidence.rs` | G-SEC | `d5490b45c64f08f439aa8f0f793d2efb4ca136b75ccf53cbebfe4426999492db` | approved earlier, unchanged | [U9](../2026-12-26-b6f67ba/U9-policy-rules.md) |
| `crates/aegisq-policy/src/data/format.rs` | G-SEC | `b9dcdb21e1a1b007d9d660554da639f22e2602564ba83309ef8d4ac568ba5665` | approved earlier, unchanged | [U10](../2026-12-26-328392d/U10-data-policy.md) |
| `crates/aegisq-policy/src/data/resolve.rs` | G-SEC | `66eec7c42f203d16fafcb1af5e8238425c93dc3ea7712ea46c0c2a0c57d37323` | approved earlier, unchanged | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/data/engine.rs` | G-SEC | `b79e916f03c89eca68ed111731cc4911831a8a0e0e798468cea7e03bef3fc3fb` | approved earlier, unchanged | [U10](../2026-12-26-328392d/U10-data-policy.md) |
| `crates/aegisq-policy/src/data/flowset.rs` | G-SEC | `2e5d6e05d74aef7390aeef7ed895ecfb9fe6c29c147c2705c61f6c8b4723aa6d` | approved earlier, unchanged | [2026-12-25-cfbac69](../2026-12-25-cfbac69/SUMMARY.md) |
| `crates/aegisq-policy/src/data/fixture.rs` | G-SEC | `8a242195baeec2a62947441cbcccd02c92a8738950558f4475e9b8e13929d977` | approved earlier, unchanged | [2026-12-25](../2026-12-25/SUMMARY.md) |
| `crates/aegisq-policy/src/data/replay.rs` | G-SEC | `e5dfcd5595a43c22eb93ffd2e66b51e9a11a85f3963ff5b84ccabece57cd67ea` | approved earlier, unchanged | [U10](../2026-12-26-328392d/U10-data-policy.md) |
| `crates/aegisq-report/src/attest.rs` | G-CRYPTO | `23bc865529323aa8e353a50013c425ceff74e89122a3580902d27d5b06e794c5` | approved earlier, unchanged | [C2](../2026-12-26-7691e3b/C2-attest.md) |
| `crates/aegisq-cli/src/cmd/attest.rs` | G-CRYPTO | `8fdec676b5636364886494a29b07b3e1820b5403443bc5dd7ec56d3d607fb764` | approved earlier, unchanged | [C2](../2026-12-26-328392d/C2-attest.md) |
