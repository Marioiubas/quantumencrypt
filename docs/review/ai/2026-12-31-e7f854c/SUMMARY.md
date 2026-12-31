# Independent AI review of the twenty-fifth candidate (e7f854c): summary

> **This is an AI review. No human reviewed anything recorded here.** Reviewer and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `e7f854c1f1f98c3622b131d59732475d42de491d05ba887cba475f9d69975170`, implementation digest `3ee6f16a033bfcb5a86f58835550a1c0642b3c45fd652e405531591177f9bc62`, 220 files, compared with `69b9e4f`. One reviewer, working alone, on 2026-12-31.
- **Result:** the check was **wrong, and no fault of the product is hidden**. The corrected check gave no false alarm here. **List A is empty.** List B has one new entry, B-50 (info): the exemption is slightly wider than its reason.
- **Gated paths:** all 59 are unchanged since the last review, and their approvals carry over by hash. None was read again as a review. None has changes requested, and none is "not reviewed".

## Is the long fuzz campaign worth starting now? Yes

Nothing found here needs a change of frozen code first. This is no statement about what the campaign will find.

## Pin

| Check | Result |
|---|---|
| `cargo xtask candidate` | 220 files match, digest as above |
| Digest, and all 220 hashes at `e7f854c` and at `7537e37`, with `git show` and `sha256sum` only | the same |
| `sha256sum -c docs/review/packages/dev2x-e7f854c.sha256` | 59 of 59 `OK` |
| The package of `69b9e4f` and the table in its review, against this package | the same 59 paths and hashes |

## 1. The change

**The only frozen file that differs is `crates/aegisq-discovery/src/fuzz.rs`.** The request for this review says that nothing else differs under `crates` and `vendor`. That is not quite so: `crates/aegisq-discovery/tests/cut_short.rs` differs as well (commit `62e435f`, the answer to B-48). It is an integration test, neither frozen nor gated, so the pin is not affected. It was reviewed too.

| File | SHA-256 | Gate |
|---|---|---|
| `crates/aegisq-discovery/src/fuzz.rs` | `42f4649053b1cb8583af644badca18c36cffcf5d674c1ce70ad83417c562e309` | none |
| `crates/aegisq-discovery/tests/cut_short.rs` | `c657506fef5af9f5f044a1966ee3563e0481e96ba76c52a111d836a55be31469` | none, not frozen |

- **In no command?** `fuzz` is a public, hidden module that is always compiled into the library. The `aegisq` program built here (`cargo build`) does not contain the text of the check, while it does contain a warning of `cli_json.rs` that was searched for in the same way. A release build was not made.
- **The new comment of `fuzz_scan_file`** is right: a panic in the syntax analysis is caught in `analyze_guarded` and counted in `syntax_fallbacks`, without the warning that the target looks for.
- **`cut_short.rs`** now sees such a panic. With one planted for each source that ends in `'`, 383 of 59,740 scans fail, the number that the last review gave. Without it, both tests pass. B-48 is answered.

## 2. Was the check wrong, or did it find a real fault?

**The check was wrong.** The two readings answer different questions, and both answers are right.

- **The scan** reads the class file, then the zip archive from its end, and then what lies between them as a file of its own (`jar.rs`, `scan_prefix`; the start is the end of the class file, `Claimed::end`). The export is there, and its key is reported.
- **`--kms-export`** says that the whole file is one export. It is read from the first byte (`cli_json.rs`, `scan_export`). The first byte is no JSON, so no key can be read. To search such a file for JSON further in would be a guess at what the user meant.

**The user is told**, in every way tried with the kept input (SHA-256 `7f715956059a890eff106950767c963d5f35fb5b70c137379db9084196d70f6d`, as `keys.json`):

| Command | Keys | What it says |
|---|---|---|
| `scan DIR` | 1 (RSA-2048) | complete |
| `scan --kms-export FILE` | 0 | "INCOMPLETE SCAN (evidence: inconclusive)", no file was analysed, 1 file could not be read, 1 warning |
| the same with `--fail-on-incomplete` | 0 | the same, exit 1 (without the option 0, as for every incomplete scan) |
| `scan DIR --kms-export FILE`, the file in the directory | 1 (RSA-2048) | incomplete, 1 file could not be read |

The last line matters most: a file that is named and turns out to be no export gets the ordinary rules as well, so **naming it loses nothing that the scan would have found**. By reading: both ways out of `scan_export` without a key set `unread` and give a warning. In the search below, that held in every exempt case in which the scan found a key and the export none.

## 3. Is the exemption as narrow as it can reasonably be?

**Nearly.** For all formats but one it hides nothing that could be compared.

- **Key stores, class files, ELF, PE, gzip:** their first bytes are no JSON, so the export has no key whatever follows. There is nothing to compare.
- **A zip archive behind an export** is not exempt, and rightly so: what comes before it starts at the first byte in both readings.
- **Tar is the exception.** A tar is recognised by `ustar` at byte 257 or by a checksum, not by its first bytes, so a text can be JSON from its first byte and still count as one. See B-50.

**Can it drift from the scan?** It calls the same functions as the scan (`jar::claim`, `sniff`, `oci::starts_with_zeros`), so a new format in one of these is exempt at once. The order and the list of the three are written a second time. If the scan gets a further reader that says where its format ends, the check does not know it and fails loudly, as it did this time. It would not go silent. Today the other readers in front of these (DER, OpenPGP, Windows keys) hand on nothing in between, so they need no exemption.

**Search for false alarms:** 492,147 files put together at random from 42 pieces, in two runs: exports of the three providers, cut, in UTF-16 with and without a mark, with NUL bytes; certificates, keys, key stores, class files, ELF, tar, gzip, zip and parts of them; most with a zip archive at the end, some with a byte changed. In 118,361 of them the scan found a key of an export in the file itself, 12,002 of these exempt. **No disagreement in the others.** (The second run also called the target itself, with the narrower condition of B-50.)

## 4. The new test and the corpus file

The test does what it says. Each line was tried in a copy:

| Change | Test |
|---|---|
| none | passes |
| the old check, without the exemption | **fails**, 1 against 0 keys |
| the export loses its last key | **fails**, at the file where the export comes first |
| the exemption also given for any zip archive in the file | **fails** |

So it still demands the comparison where the export comes first. The corpus file is what the comment says: a class file of 24 bytes, one AWS key, a zip archive of one file. It is made by hand. The input that the fuzzer found was not looked at.

## List A: needs a change of code before the campaign

None.

## List B: known limits, to be written down

### B-50: an export with `ustar` at byte 257 is no longer compared

**Info, new.** `crates/aegisq-discovery/src/fuzz.rs:804` and `:817-823`. It concerns the check, not the product.

`starts_as_another_format` is true for any file with `ustar` at byte 257, also for JSON that holds the word there in a string. The scan tries such a file as a tar, warns that it is none, and then reads it as JSON from its first byte, as the export does. Both readings give the same keys, and could be compared. The comment says that such a file "is none" as an export, which is not so here.

**Input:** two AWS keys, the second with a `Description` that puts `ustar` at byte 257. SHA-256 `9f3be5f1d26d23280fc3a3c01c1ca108e86b6f21d449be3b96c406a18cfa6673`. `scan` and `--kms-export` both report 2 keys.

**Shown:** with a planted fault that loses one key of a named export, the check passes for this file.

**Why it is on this list.** It takes one word at one place. The same export without it is still compared, and no real disagreement was found: in the search, every exempt file in which both readings found a key gave the same number.

**What to do**, only with the next change of `fuzz.rs` that is made for another reason: exempt a file only if the export also found nothing,

```rust
if !auto.is_empty() && !(named.is_empty() && starts_as_another_format(data)) {
```

With this the planted fault is found, all unit tests of `fuzz.rs` pass, and the search gave no false alarm (248,383 files). It is **not** a reason to reset the hours.

### Seen on the way, no finding

With a zip archive behind that same file (SHA-256 `6d273d89069aa0b5c2d14c1bfd7c1b58f530dee8c0d68e09b2b273fbee3cbb56`) it is the other way round: `--kms-export` reports the 2 keys, and the scan none. The scan says "not a readable tar archive", is incomplete, and exits 1 with `--fail-on-incomplete`, so it claims nothing false. It is old, and the check has never asked in this direction (it starts from what the scan found).

## The author's account

The first section of `fuzz/QUALIFICATION.md` came into view while the code was still being read, after `fuzz.rs`, `cli_json.rs`, `jar.rs` and `lib.rs`, and before `archive.rs` was read in full. Its description of the fault and of the correction holds, with the limit of B-50 for "a tar". Its numbers (1,493,744 files; 36,440 of 535,571 with a planted fault) were not repeated; the own search is a different one and points the same way.

## GitHub's checks

Fuzz run 52950542134, of `7537e37`, seen at 10:53 UTC: 1 of 41 jobs successful, 2 running, 38 waiting, `kms_json` among those waiting. This review does not know how it ends.

## Ledger

There is no `ledger-entries.toml` here. No gated file changed, so the entries proposed in [the review of `f087e3f`](../2026-12-29-f087e3f/ledger-entries.toml), and those of the earlier reviews, still hold as proposed. `fuzz.rs` has no gate.

## Limits of this review

- One AI reviewer, and a small scope: the change, and the code that decides what the two readings give.
- Read for this: the changed parts of both files, and in `cli_json.rs`, `jar.rs`, `oci.rs`, `elf_pe.rs`, `archive.rs`, `binary/mod.rs` and `lib.rs` the functions on the way of such a file. This is no new review of the gated files among them.
- The own search makes only the forms that it knows, up to four pieces and an archive. It is no substitute for the fuzzer.
- Planted faults and the search were in a throwaway copy. No product code was changed.
- Not run: `scripts/verify.sh`, the whole test suite, the fuzzer itself, Windows, macOS.
- The held-out and independent corpus was not opened.

## Every gated path

The hashes were compared at `e7f854c`, at `7537e37`, in both packages and with the last review. The report is that of the review that read the file.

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
