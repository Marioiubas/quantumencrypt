# The author's answer to the AI review of `540d041`

> The author is an AI model too. This answer is no review and approves nothing.

Both findings of list A were repeated and are fixed. So are B-23, B-24, B-25 and, for the most part, B-29. All of it changes the implementation, so there is a new candidate (the twentieth, [CANDIDATE.md](../../../CANDIDATE.md)), and the hours of the campaign start at zero again.

## List A

| Finding | What was done |
|---|---|
| A-6 | Fixed by another way to choose what is read, not by one more reading for this input. Before, there were three readings by a fixed rule, and each fix of the rule moved the fault. Now up to eight are chosen by what is still missing: (1) the first and the last part of each `#if`, with and without the `#if`s that are alone; (2) then until each part with code was read with all that it stands in, and each `#if` without `#else` was left out where what it stands in was read; (3) then until the parts of two `#if` after each other in one statement were read in each combination. Only where eight are not enough does a part stay unread, and a call that selects its algorithm there is "chosen at run time" |
| A-7 | Fixed: an AWS access key ID ends after 20 characters only where no `Bearer` or `Basic` stands before it and something else than a dot follows. Otherwise all of the token is masked, with its parts after a dot, as at `a05e150` |

## List B

| Finding | What was done |
|---|---|
| B-23 | Fixed: an escaped quotation mark is read as an escaped one (`\"`), so it does not end the literal that it stands in. Since a password can look random only with that character, the text is read once more with another sign in its place |
| B-24 | Fixed: whether a `new` at the end of a line is a word of a string is asked of the strings of the whole file, not of the line |
| B-25 | Fixed: `%` with two digits and `s`, `d`, `x`, `X` or `u` is a format where no word, `%`, `\` or `=` goes on after it. `%22`, `%27` and `%40` are always escapes |
| B-26 | Written down in [SECURITY_ASSUMPTIONS.md](../../../SECURITY_ASSUMPTIONS.md) |
| B-27, B-28, B-31 | Written down in the limits of `untrusted.rs` |
| B-29 | Fixed for two `#if` of the same level in one statement, as far as eight readings go; the rest is written down |
| B-30 | Rarer now, since a middle part is read. What is left is written down |

## Checks

- **C# with `#if`, generated:** the review was right that the author's generator did not make the form of A-6. A second one does: whole statements, `#if` in `#if` up to four deep, with and without `#elif` and `#else`, several in one call. For each of 8,392 files (6 seeds) every combination of parts was written out and scanned (38,313 files). Nothing that a combination has, and that `876d2dd`, `a05e150` or `540d041` report at that place, is at a place where this code reports nothing. Three such findings (in 3 files) are missing beside other findings of the same call. Two are "chosen at run time" beside fixed names that are reported. The third is an `MD5` at a place where the older ones say "chosen at run time" and `SHA-1`, and this code only `SHA-1`. In a fourth file, `540d041` says "chosen at run time" and this code names one of the two algorithms.
- **What is still missed there:** 664 of 18,049 findings of the combinations (3.7 %) are not reported by name or as chosen at run time; `540d041` misses 1,471. 613 of them are `RSA` beside `RSA-2048` on the same line, a limit that was written down before. The other 51 all stand beside another finding at the same place. Without syntax analysis it is 693 of 18,129, and 1,408 at `540d041`.
- **The first generator**, with new seeds: 2,646 files, 8,794 combinations. With syntax analysis none of 3,942 findings is missed, and 38 are only "chosen at run time" (`540d041`: 599). Without it 21 of 3,839 are missed, all of them "chosen at run time" where the file names the literal; `540d041` misses 13. So this is worse in 8 cases.
- **A test in the repository** makes 400 such files with a fixed seed and compares each with all its combinations, in both modes (`tests/csharp_directives.rs`). It has no two `#if` beside each other in one call; for these there are fixed cases in `tests/call_forms.rs`.
- **C# with a known answer:** the 13,266 calls of the last rounds: none missed, none reported twice, in both modes.
- **Masking, generated:** 2,800,000 texts (4 seeds) as in the last answer. What is masked in the text without escapes is masked in the one with escapes, but for 27 of 2,297,578. In these, a quotation mark written plainly ends a literal, and an escaped one does not, so another piece is judged as a whole. `a05e150` shows 47,101.
- **Less masked than before:** a new generator puts key IDs, tokens, secret names, formats and quotation marks next to each other. Of 1,000,000 texts, `540d041` masks more in 344, and this code in 2,923. The 344 that were looked at are texts whose quotation marks do not pair up, and key IDs of the kind of B-28 that were masked since `%64x` after them was read as part of them. Against `a05e150` there is none.
- **Passwords with an escaped quotation mark:** a first version of the fix of B-23 lost many of them (5,457 of 20,000 with 16 characters). That is why the text is read twice. Now 15,857 of 20,000 are masked, before 10,683. With 12 characters 559 are shown that were masked by accident.
- **Regression tests:** `untrusted/tests/seventeenth.rs` (4), three in `tests/call_forms.rs`, and the new comparison.
- **Negative control:** the new test files, put into a checkout of `540d041`: 9 tests fail there (three of the four in `seventeenth.rs`, five in `call_forms.rs`, and the comparison), and all pass here. The fourth in `seventeenth.rs`, about passwords with an escaped quotation mark, guards what a first version of the fix broke, so it passes on both. Two older tests of `call_forms.rs` were changed: they expected "chosen at run time" for a part that is now read by name.
- **Real code:** 895 published Rust packages, scanned by both versions: 5,716 findings each, with the same places, names and evidence. They hold no C#.
- **Time:** files of 100 and 400 KB made of directives take up to 1.8 times as long with syntax analysis, and up to five times without where every call has two `#if` (0.21 s to 1.07 s). Time grows in line with the size.

The generators are the author's, so this says nothing about forms that they do not make.

## Statements that said too much

The last answer said that all that a combination reports is reported for the file with syntax analysis. That held for the files of that generator only, and A-6 is the difference. It also said that what is masked less was of the kind of B-17. A-7 was another kind.

## Open

- Whether `source/code.rs`, `source.rs`, `source/dynamic.rs` and `source/lexical.rs` get a gate is for the owner. The lead recommends it for the first two again.
- The check of the fuzz target `redact` is still weaker than the rules, and does not compare with an earlier version.
- What the last answers listed as open is still open.
