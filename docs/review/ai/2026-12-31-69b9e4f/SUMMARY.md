# Independent AI review of the twenty-fourth candidate (69b9e4f): summary

> **This is an AI review. No human reviewed anything recorded here.** Reviewer and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `69b9e4f06453d3e1b04e5c726f99c8b338966ff53b7e3636d2982e6fb3414d64`, implementation digest `be8e1fd6d9f7fa13e92b44cb42dd8fbf7239fc6ee45da5073d96614400f92410`, 220 files, compared with `a26df37`. One reviewer, working alone, on 2026-12-31.
- **Result:** the fault is **fixed**, and the fix changes nothing else. **List A is empty.** List B has two new entries, both info: B-48 (a gap in the new test) and B-49 (old).
- **Gated paths:** all 59 are unchanged since the last review, and their approvals carry over by hash. None was read again. None has changes requested, and none is "not reviewed".

## Is the long fuzz campaign worth starting now? Yes

Nothing found here needs a change of product code first. This is no statement about what the campaign will find.

## Pin

| Check | Result |
|---|---|
| `cargo xtask candidate` | 220 files match, digest as above |
| Digest from the list with `sha256sum` only | the same |
| `sha256sum -c docs/review/packages/dev2x-69b9e4f.sha256` | 59 of 59 `OK` |
| `crates`, `vendor`, `Cargo.toml`, `Cargo.lock`, `.cargo` at `69b9e4f` and `69ff3e1` | the same |
| Product code that differs from `a26df37` | `crates/aegisq-discovery/src/source/dynamic.rs` only: one line of code and one of comment in `is_literal`, three lines in a unit test |

| File without a gate (`crates/aegisq-discovery/`) | SHA-256 |
|---|---|
| `src/source/dynamic.rs` (changed) | `0192d46252ea3392786c1564605d885449199dad5b123c69172a65b1047c9abf` |
| `src/source/code.rs` (unchanged) | `01a973225b92a5be80cdb6aac90f5ccb8b2dcf4cffb7e52a97bf0d57ad7296c3` |
| `src/source/imports.rs` (unchanged) | `4dcb50cad4f97ed119df942acbb7f64d23c2228f57dc6df1712da491804c4bf9` |
| `src/source/lexical.rs` (unchanged) | `0f6b12aaa133fda1c1abeeddbc28ebd92eee6a177aa102a3a8c42ed5c0be0773` |
| `tests/cut_short.rs` (new, not frozen) | `e1fabd3a9676143cc3a58be860294dd27ad8cb7fd860389c08b7828335db9ec0` |

## 1. The change

`close == Some(arg.len() - 2)` became `close.is_some_and(|close| close + 2 == arg.len())` (`dynamic.rs:265`).

- **Same answer as before?** Yes. `arg` starts with a quotation mark of one byte, so its length is at least 1. From 2 on, both ask the same. Of length 1 there are two arguments, `'` and `"`: nothing follows the mark, so `close` is `None` and the answer is "no literal". Also compared by running both forms on all 22,222,222 arguments of a quotation mark and up to seven of ten characters (both marks, backslash, a letter, one of two bytes, `#`, `{`, `$`, space, line end): equal in all.
- **Can it overflow or panic itself?** No. `close` is an offset in `arg[1..]`, so `close + 2` is at most `arg.len() + 1`, and no text is near the largest number. `arg[1..]` cuts after a character of one byte.
- **Is "chosen at run time" right for a quotation mark alone?** Yes. The text is on the next line, and the rules do not read it, so the scan cannot say what it is. Its value would begin with a line end, which is no name of an algorithm.
- **In every language, syntax analysis on and off?** By reading, only Ruby gets there. `arguments` gives an argument only outside of quotation marks, so in a list with brackets a mark that does not close is never handed over; the call is then "goes on later", which is reported as chosen at run time too. Only `last_argument`, for Ruby without brackets, hands over what is left. Running agrees: all failures that the new test prints for the old code are in `a.rb`. Files with an open mark in C, C#, Java, Kotlin, JavaScript, TypeScript, PHP and Python give the note, in all four builds and both modes with the same output. Go and Rust have no such pattern (a known limit). Ruby has no grammar here, so the mode makes no difference to it.

## 2. The author's claims: both hold

`a26df37` and `69b9e4f` were built from separate folders, each with `cargo build` (checks arithmetic) and `cargo build --release` (does not). The old release program has the hash that the last review gives for `a26df37` (`3a344768…`).

Input, SHA-256 `c7ad04fbef93a1125934d6c7cf5501631151e512c4223c1df1cd147af33e47e3`:

```ruby
require "openssl"
d = OpenSSL::Digest.new "
MD5"
h = OpenSSL::Digest::MD5.new
```

| Program | Result |
|---|---|
| old, checked | 0 findings, "INCOMPLETE SCAN (evidence: inconclusive)", 1 file could not be read, a warning that names it |
| old, release | MD5 on line 4, "chosen at run time" on line 2, complete |
| new, checked and release | the same as old, release; the JSON reports are equal byte for byte |

- **Release not affected:** right. The report was the same for five files in both modes, and for `crates/` of this repository (299 findings).
- **Checked: never complete:** right in all that was tried. With `--fail-on high` or `--fail-on-incomplete` the old checked program exits 1. Without either option it exits 0, as every incomplete scan does. By reading: `guarded_for` in `lib.rs` counts each caught panic as a file not read. Note that the MD5 on line 4 is lost with it, as the author says.

## 3. More of the kind

**None found.**

- **Read:** `dynamic.rs` in full up to its tests. In `code.rs`, `imports.rs`, `lexical.rs`, `source.rs`, `protocols.rs` and `protocols/lexer.rs`, the places that a search for subtractions, sums and slices gives, each with the code around it that bounds it. This is no full reading of those files.
- **Run:** the new test with one sign and with two (1,260,060 scans, no fault). And an own search on 19 other files, among them Solidity, Scala, Groovy, `nginx.conf`, `sshd_config`, Apache, HAProxy, OpenSSL, Terraform and a notebook: cut at every character, with one of 30 signs, and with the rest of the file behind it or with one character replaced. 387,438 scans with one sign, and 969,678 with pairs of signs (one in twelve of all pairs). No panic, and no syntax analysis given up.

### The new test, `cut_short.rs`

- **Does it do what it says?** Yes, but for faults in the syntax analysis (B-48).
- **Does it fail without the change?** Yes. Both tests fail on the old code (88 of 59,740 scans; 3,145 inputs), and so does the new unit test, with "attempt to subtract with overflow". All pass on the new code.
- **What else it misses:**
  - Solidity, Scala, Groovy and TSX. Configurations, manifests and keys only as far as the kept fuzz inputs have them.
  - A sign in the middle with the rest behind it, unless `AEGISQ_CUT_SHORT` is set, and then only for the kept inputs.
  - Wrong numbers that do not panic. It sees a failure, not a wrong report.

## List A: needs a change of code before the campaign

None.

## List B: known limits, to be written down

### B-48: the new test does not see a fault in the syntax analysis

**Info, new.** `crates/aegisq-discovery/tests/cut_short.rs:96`, and its comment in lines 2 and 3.

The comment says that the scan counts a file with a panic as not read, "so the count shows it". That holds for the rules. A panic in the syntax analysis is caught before that, in `analyze_guarded` (`lib.rs`): the file is read with line rules only and counted in `syntax_fallbacks`, and the test does not look there. The second test does not see it either, since `fuzz_scan_file` (`fuzz.rs:543`) looks for a warning that this case does not give.

**Shown** with a planted panic in a copy, for each source that ends in `'`: both tests pass (59,740 scans, 0 failed). With the count added, 383 scans fail.

**No fault is hidden by it now:** with the count added and nothing planted, 59,740 and 1,260,060 scans pass. The scan does not claim too much either, since a fallback makes it incomplete. And the targets `ast_*` call the syntax analysis directly, without the guard.

**What to do.** In the test, `if stats.skipped_unreadable > 0 || stats.syntax_fallbacks > 0`. The test is not frozen, so this costs no hours. `fuzz.rs` is frozen; its comment "Here such a panic fails" can be made exact with the next change made for another reason. That is **not** a reason to reset the hours.

### B-49: a tab before the comma gives a note too many

**Info, old** (the same at `a26df37`). `source/dynamic.rs:361`, in `last_argument`.

`OpenSSL::HMAC.new k<TAB>, 'MD5'`, with a tab for `<TAB>`, is reported as HMAC-MD5, which is right, **and** as chosen at run time, which is not. With a space or nothing before the comma there is no note. The file tried has this line and the same one without the tab; its SHA-256 is `40261c72429ff64cfa192ce2b1e6db6f732aff34a68231332e33400ee8b58a72`.

**Cause.** What is left after the first argument starts with the tab, and only spaces and commas are taken off, so the argument begins with a comma. It is on the careful side: nothing is lost. If the code changes for another reason anyway: `trim_start_matches(|c: char| c == ',' || c.is_whitespace())`. This was not tried.

## The author's account

The first section of `fuzz/QUALIFICATION.md` was read after the code. Its description of the fault, of both kinds of build and of the fix holds. Its sentence that the new test "looks for more of the kind" is right with the limit of B-48. Its number of 27.7 million scans was not repeated.

## GitHub's checks

Fuzz run 52909056128, of `69ff3e1`, seen at 05:42 UTC: 1 of 41 jobs successful, 24 running, 16 waiting. None had failed, but **it had not ended**, so this review does not know how it ends.

## Ledger

There is no `ledger-entries.toml` here. No gated file changed, so the entry proposed in [the review of `f087e3f`](../2026-12-29-f087e3f/ledger-entries.toml), and those of the earlier reviews, still hold as proposed. `dynamic.rs` has no gate.

## Limits of this review

- One AI reviewer, and a small scope: the change, its callers, and a quick look for more of the kind.
- The 59 gated paths were compared by hash only. The change does not touch what their approvals rely on.
- The own search makes only the forms that it knows, and looks for panics, not for wrong reports.
- For the own search and the planted panic, copies of `lib.rs` and `ast/mod.rs` were changed to count panics and to plant one. The 81 unit tests of `source` were run in that copy too, and pass.
- Not run: `scripts/verify.sh`, the whole test suite, fuzzing, three signs in the new test, its deep mode for the kept inputs, Windows, macOS.
- The held-out and independent corpus was not opened.

## Every gated path

For each, the hash was compared at `69b9e4f`, at `69ff3e1`, in both packages and with the last review. The report is that of the review that read the file.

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
