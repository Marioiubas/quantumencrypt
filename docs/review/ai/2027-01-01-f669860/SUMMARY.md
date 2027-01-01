# Independent AI review of the twenty-sixth candidate (f669860): summary

> **This is an AI review. No human reviewed anything recorded here.** Reviewer and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `f6698601fe756e0687b6bf30c02e4af07b34cfe716be025d57e8f7ed86b27d70`, implementation digest `72fb836f85f27fcd0397b122b5d4bac3a6703c307a46ca9afda30c171ee4bfab`, 220 files, compared with `e7f854c`. One reviewer, working alone, on 2027-01-01.
- **Result:** the check of `data_policy` was **wrong, and no fault of the product is hidden**. No false alarm was found in either corrected check, by reading or by search. **List A is empty.** List B has three new entries, B-51 to B-53, all info, all about checks and tests and none about the product.
- **Gated paths:** all 59 are unchanged since the last review, and their approvals carry over by hash. None was read again as a review. None has changes requested, and none is "not reviewed".

## Is the long fuzz campaign worth starting now? Yes

Nothing found here needs a change of frozen code first. This is no statement about what the campaign will find.

## Pin

| Check | Result |
|---|---|
| `cargo xtask candidate` | 220 files match, digest as above |
| Digest, and all 220 hashes at `f669860` and at `25e5769`, with `git show` and `sha256sum` only | the same |
| `sha256sum -c docs/review/packages/dev2x-f669860.sha256` | 59 of 59 `OK` |
| The package of `e7f854c` and the table in its review, against this package | the same 59 paths and hashes |

## 1. The change

Confirmed: in the frozen implementation only the two `fuzz.rs` files differ. Neither is gated. Under `crates`, `vendor` and the root manifests the one other difference is the new integration test.

| File | SHA-256 | Gate |
|---|---|---|
| `crates/aegisq-policy/src/fuzz.rs` | `7fc74488f4994274efea99f8243d0454d3b7a4e51038de37846c01662557809c` | none |
| `crates/aegisq-discovery/src/fuzz.rs` | `513966a0a760f7552400dcd8b711bab0d8b3fe93f280662c7ee1d74bdabb0b8f` | none |
| `crates/aegisq-policy/tests/fuzz_checks.rs` | `88c71f45fd84aef3210034400461a3bd4164698a6803fe4d68fd249886069ec2` | none, not frozen |
| `fuzz/corpus/data_policy/regression-id-before-a-colon` | `0e837dda016b1e3da35c4abdd8850e8d445b661c5739bb15cc6eeeb85ec0fe56` | none, not frozen |

Outside the implementation, `xtask/src/fuzz_ledger.rs` and a test in `xtask/src/fuzz_campaign.rs` change one label, from "CPU-hours" to "recorded hours". The number is the same.

## 2. Was the check wrong, or did it find a real fault?

**The check was wrong. An error may name an entry by such an id.**

- **An id is a name that the user chose so that the entry can be found.** An error without it would say that some flow is wrong, and not which.
- **An id that is itself a credential never gets that far.** `parse` calls `refuse_credential_shapes` before anything else (`format.rs:1556`). It looks at the raw text, and at every decoded string and key. What stands in the error between the quotation marks has passed this.
- **Nothing else in the error comes from the file.** All the places in `format.rs`, `resolve.rs` (`beyond_org`) and `rules.rs` (`validate`) that write a quoted id and a colon were read. What follows is a fixed text, a key of the format, or the index of a list entry.
- **The shape needs all three parts:** `passwd`, a colon, and eight characters. The first comes from the id, the other two from AegisQ. No secret is involved.

A limit that is not new: a password without a form of its own, used as an id, is repeated in the error. Neither the old nor the new check sees it, and the comment at `CREDENTIAL_SHAPES` says so.

## 3. Is the exemption as narrow as it can reasonably be?

**Nearly, and narrow enough.** It needs one of seven fixed words, a valid id in quotes and a colon, and it takes away the colon only. All shapes are still looked for in the rest of the error.

**Can text of the input form the quoted name?** Yes, and that is the purpose: a valid id that has passed the refusal. **Can it form the words behind?** Not in the code of today. It would take a new error that quotes a value there, which is the fault that the check exists for.

**What it can no longer see** is a little more than the author writes. Each line was tried with both checks; the old one found them all:

| Error | New check |
|---|---|
| `flow 'db-passwd': correcthorse`, also with `.`, `_`, `-`, or more words behind | not seen (known to the author) |
| `flow 'db-passwd': correct[20261231]`, digits in brackets at the end | **not seen**, B-51 |
| `flow 'authorization': basic ` and a base64 text with capitals and digits | **not seen**, B-51 |
| `Correcthorse`, `correct1horse`, `correcthorse!`, `"correcthorse"`, `correcthorse,Battery` in the same place | seen |
| `flow 'x': outcome passwd: correcthorse` | seen |

## 4. False alarms that remain

**None found.**

- **By reading.** The shape needs eight characters without a space behind the colon. Every first word that AegisQ writes there has small letters, `.`, `_`, `-`, an index at the end and at most one `:`, `,` or `;`. The check accepts all of these. The one quoted id in front of a colon that is not exempt, `grant.limit 'aegisq.…': ids starting with`, is followed by a word of three letters, so it has no such form.
- **By search.** 164,477 documents: the example documents, with entries added that use more keys, ids that end in one of 16 names of secrets, and one or two changes each. They gave 6,197 different errors. 1,048 have the form of an assignment, and **none fails the new check**.
- **By hand.** 25 texts that the search did not reliably reach (`beyond_org`, the rules with the AI keys, and others), each with the seven words and five ids, inside the error of a parent policy. None fails.
- **The other check on the same input.** `check_fixture` still uses the plain shapes on a refused fixture file (`fuzz.rs:358`). That error names a case by its id too, but a comma or a bracket follows, never a colon. It is right as it is.

**Does `tests/fuzz_checks.rs` fail with the old check?** Yes: all three tests, and the new unit test. **Does it reach every error that names an id?** No, see B-53. Its numbers, 747 errors and 34 with the form of an assignment, were repeated and are right.

## 5. The stricter check of `kms_json`

**It is what the last review proposed**, word for word, and the comment now says it correctly.

**It can give no false alarm that was found.** By reading: the newly compared files start with JSON and count as a tar. If the tar is read, its keys belong to its members and are not counted. A zip archive behind it is opened with the whole file as already read, so no text between the two is read as an export. If the tar is not read, the scan reads the text from its first byte, as the export does.

**Search:** 1,983,876 files made of exports, real and damaged tar headers with a right checksum and JSON as the name of the first member, class files, zip archives, zeros and cut exports. Both reads found keys in 793,600. 93,584 of these are compared only since this change. **No disagreement.**

The new unit test does not show the change, see B-52.

## List A: needs a change of code before the campaign

None.

## List B: known limits, to be written down

None of these is a reason to reset the hours. Changes of `fuzz.rs` are for the next time that it changes for another reason.

### B-51: two more forms that the exemption hides

**Info, new.** `crates/aegisq-policy/src/fuzz.rs:267-272` and `:278`. `fuzz/QUALIFICATION.md` says that only one word of small letters is not seen, and "Any other form is found there". Two others are not: digits in brackets at the end of the word, because any number of digits counts as an index, and HTTP basic credentials behind an entry with the id `authorization`, because `basic` is a word of small letters and the shape needs the colon.

**Why it is on this list.** No error of today writes a value there.

**What to do:** correct the sentence in `QUALIFICATION.md` now; it is not frozen. Later, accept at most four digits as an index, and do not accept the word `basic`.

### B-52: the test for B-50 passes without the change

**Info, new.** `crates/aegisq-discovery/src/fuzz.rs:1166-1179`, `an_export_with_the_mark_of_a_tar_is_compared`. With the old condition put back, all unit tests of `fuzz.rs` still pass. The test shows that the file counts as a tar and that the export finds its key, but not that the two reads are compared. With a fault planted that reports the last key twice, it fails with the new condition and passes with the old one, so the condition itself works.

**What to do:** put the comparison in a function of its own that takes the two counts and the file, and ask that it refuses different counts for this file. An export of one key cannot show a lost key: nothing is left, and that case is exempt.

### B-53: `tests/fuzz_checks.rs` does not reach every error that names an id

**Info, new.** With ids and numbers made equal, it reaches 39 forms of such errors. The search above reached 147. Missing are, for example, all of `detector`, `match.detected`, `match.source` and `transform.categories` of a flow, most of `[[crypto.rule]]`, and the kinds of waiver other than `flow`. The examples do not have these keys, and the values do not include text that is too long or a list with too many entries.

**Why it is on this list.** The missing forms were tried here and give no false alarm. This extends coverage only.

**What to do:** add a document with these keys. The file is not frozen, so this costs no hours.

## The author's account

The first section of `fuzz/QUALIFICATION.md` was read after the code and its callers. It holds, except for the sentence named in B-51. Its trial with a planted fault that quotes a value was not repeated.

## GitHub's checks

Fuzz run 53100429510, of `25e5769`, was still running when it was looked at: 1 of 41 jobs successful, 16 running, 24 waiting, none failed. This review does not know how it ends.

## Ledger

There is no `ledger-entries.toml` here. No gated file changed, so the entries proposed in [the review of `f087e3f`](../2026-12-29-f087e3f/ledger-entries.toml), and those of the earlier reviews, still hold as proposed.

## Limits of this review

- One AI reviewer, and a small scope: the change, and the code that decides what the two checks see.
- Read for this: both changed parts, the new test, and the functions on the way of such an error or file in `format.rs`, `fixture.rs`, `resolve.rs`, `rules.rs`, `cli_json.rs`, `jar.rs`, `oci.rs` and `binary/mod.rs`. This is no new review of the gated files among them.
- The searches make only the forms that they know. They are no substitute for the fuzzer. Each ran for about a minute.
- Planted faults and searches were in a throwaway copy. No product code was changed.
- Not run: `scripts/verify.sh`, the whole test suite, the fuzzer itself, Windows, macOS.
- The held-out and independent corpus was not opened.

## Every gated path

The hashes were compared at `f669860`, at `25e5769`, in both packages and with the last review. The report is that of the review that read the file.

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
