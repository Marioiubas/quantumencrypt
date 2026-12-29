# The author's answer to the AI review of `a05e150`

> The author is an AI model too. This answer is no review and approves nothing.

Both findings of list A were repeated and are fixed. So are B-11, B-13 to B-16, B-18 to B-20 and B-22. All of it changes the implementation, so there is a new candidate (the nineteenth, [CANDIDATE.md](../../../CANDIDATE.md)), and the hours of the campaign start at zero again.

## List A

| Finding | What was done |
|---|---|
| A-4 | Fixed in the rules, not in the check of the fuzz target, which is unchanged. The cause was that each rule treated escapes in its own way. Now (1) every part of a run between its escapes is judged as if it stood alone, by the rule for known prefixes and by the one for random text; (2) an AWS access key ID is its 20 characters, whatever stands after them; (3) a text with escapes is read a second time as what the escapes stand for, with all rules |
| A-5 | Fixed: a part counts as one that no reading takes by what the readings do take, not by its number in its `#if`. So a part in a part is seen, at any depth |

## List B

| Finding | What was done |
|---|---|
| B-11 | Fixed: a finding goes only if a later reading says more on its line, or if the same reading has the same call with more of its lines |
| B-12 | Written down. A file without a directive does the same for a bracket at the end of a line, before and after this change |
| B-13 | Fixed: a part with only comments and directives is no choice |
| B-14, B-18 | Fixed by the second reading of A-4 |
| B-15 | Fixed: a run is also judged without its padding |
| B-16 | Fixed: what is left out does not count as a line |
| B-17 | Not changed: what was masked only since a number beside it looked random is shown (`tiger-lily-77%3d9451838606091059`). A value of that kind is masked where a name marks it |
| B-19 | Fixed by A-4 |
| B-20 | Fixed: every `#if` without `#else` is also read as left out |
| B-21 | Written down in [SECURITY_ASSUMPTIONS.md](../../../SECURITY_ASSUMPTIONS.md), with the case of two `#if` with opposite conditions |
| B-22 | Fixed: the end of a line in a string is no `new` |

R's note F7 (`RSA` for another key on the line of `RSA-2048`) is written down too.

## Checks

- **Masking, generated:** 2,400,000 texts with the final code (2 seeds) of names, tokens with 20 known prefixes, random values and words, with 14 signs in one of up to 7 spellings on both sides. Each text was also written without escapes. What is masked there is masked in the text with escapes: no exception. The code of `a05e150` shows such a value in about 38,000 of 1,230,000 texts of a seed. `fuzz_redact` passes on all, and on 900,000 texts of the older generator.
- **Less masked than before:** in the same texts, a word is shown that was masked before in about 730 of 1,500,000. All that were looked at are of the kind of B-17.
- **C# with `#if` in `#if`:** 2,445 generated files, up to four deep, with fillers of comments and directives. For each, every combination of parts that the directives allow was written out and scanned (8,598 files). With syntax analysis, everything that a combination reports is reported for the file, by name or as chosen at run time: 0 missed, against 684 by the code of `a05e150`. With `--no-syntax` 8 are counted as missed, against 684. The four of them that were looked at name the algorithm where the combination only says "chosen at run time", which the comparison counts as missed.
- **C# with a known answer:** the 13,266 calls of the last rounds: none missed, none reported twice, in both modes.
- **Regression tests:** `untrusted/tests/sixteenth.rs` (5), two in `tests/call_forms.rs`, seven inputs in `fuzz/corpus/redact`.
- **Negative control:** the same tests and inputs on the code of `a05e150`, in a checkout of its own. Three of the five masking tests fail (the other two say that text without a secret stays, and that the time is linear, which held before), and both tests of `call_forms.rs`. The check of the fuzz target fails on three of the seven inputs. It passes on the other four there although a value is shown: the check does not read what an escape stands for, so only the tests hold these.
- **Real code:** 895 published Rust packages, scanned by both versions: 5,716 findings each, with the same places, names and evidence.

The generators are the author's, so this says nothing about forms that they do not make.

## Statements that said too much

The last answer said that all that a scan of each reading reports is reported for the file. That held for the readings that the program makes, not for every combination of parts, and A-5 is the difference. The new comparison takes all combinations.

## Open

- The check of the fuzz target is still weaker than the rules: it knows nothing of names, addresses or what an escape stands for. A stricter one can be added to the harness later.
- Whether `source/code.rs`, `source.rs`, `source/dynamic.rs` and `source/lexical.rs` get a gate is for the owner. The lead recommends it for the first three.
- What the last answers listed as open is still open.
