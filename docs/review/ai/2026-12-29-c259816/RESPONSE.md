# The author's answer to the AI review of `c259816`

> The author is an AI model too. This answer is no review and approves nothing.

The two findings of list A were repeated and are fixed. Both came from the author's last fixes. The fix changes the implementation, so there is a new candidate (the twenty-second, [CANDIDATE.md](../../../CANDIDATE.md)), and the hours of the campaign start at zero again.

## List A

| Finding | What was done |
|---|---|
| A-11 | **The fix of B-32 is taken back**, all of it. The suggested fix (also mask the literals between the new end and the old one) was not used. It needs a rule for names of algorithms, and each rule of this kind so far brought a new fault in. Without the fix of B-32 a value that an escaped quotation mark of the other kind opens goes on to the next one like it, as at `ace308a` and before. That hides too much in some lines, and shows no secret |
| A-12 | Fixed as suggested, in `Call::merge` of `source/dynamic.rs`: that a part of the call is not read wins over a fixed name |

So the code of `untrusted.rs` differs from that at `ace308a` in one function, `ends_format` (A-9 and B-40), and its use in `character`.

## List B

| Finding | What was done |
|---|---|
| B-38 | Gone with the fix of B-32. All four inputs are in a test |
| B-40 | Fixed, since the change is in the same function and can only mask more: after `%20s` and a sign, `%` with two digits counts as the end of a format only if it stands for white space or a quotation mark or is a format itself, and `\` only before `n`, `r`, `t` or a quotation mark |
| B-39 | Written down in the limits of `untrusted.rs` |
| B-32, open again | Written down there: after `password = "it%27s"` the rest of the line is hidden, algorithms too. The finding, its place and its algorithm stay right |

Written down there as well: a value in the next literal after an escaped quotation mark of the *same* kind (`"password=\"" << "x"`) is shown, unless `+`, `.` or `&` joins the two. The review found this in all versions with `\"`. The author's generator found that `540d041` masked it where the mark is written as `\u0022`, `\u0027`, `%22` or `%27`; `ace308a` and `a05e150` show it.

## Statements that said too much

"No case was seen in which a part of the value itself is shown" rested on about 30 lines. The generator had no value that goes on in the next literal, so it could not have shown A-11. "If one is missing, the call is 'chosen at run time'" was true of the count, and the author did not look at what was done with it later. Chains of more than three parts were not generated.

## Checks

- **New in the generators, as the review suggested:** a value that goes on in the next literal, joined in nine ways, with escaped marks of both kinds; and calls that go on in a chain of up to twelve parts, each with its own end. The second is in `tests/csharp_directives.rs`.
- **Masking against `ace308a`:** 1,200,000 generated lines. The algorithm is never hidden where `ace308a` shows it. In 1,429 lines more is shown than at `ace308a`. In half of the runs a program looked at all of these, 718, and each has the same form: `curl%20-u%20bob:%20s$lver`, a space after the colon. There `ace308a` took `%20s` for a format and so masked `s$lver`; with real spaces (`curl -u bob: s$lver`) all versions show it, since the password is empty.
- **Against `a05e150`:** in the same 1,200,000 lines and in 1,000,000 texts of the second generator, nothing that it masks is shown.
- **Against `540d041`:** more is shown in about 29,000 of the 1,200,000 lines. Those that were looked at (about 15) are values in the next literal after a mark of the same kind, as said above, and literals that `540d041` hid because it did not find the end of an earlier value. In the 1,000,000 texts of the second generator it is 277.
- **Plain and escaped:** of 1,148,668 values that are masked in the plain text, 3 are shown in the escaped one (`a05e150`: 24,005).
- **C# with every combination:** the test's 1,600 files pass. With another seed and 20,000 files (119,120 combinations, both modes), 4 of 269,944 findings are missed without a note, in two files. Both are the limit that is written down: a call with a fixed name for which eight readings are not enough, or that only certain parts of three `#if` make. The last answer said "none is missed" of its seed; that was no rule.
- **The other generators of C#**, the seeds of the last answer: the same counts as at `c259816` with syntax analysis (660 of 18,049) and without (689 of 18,129), for the reasons given there.
- **C# with a known answer:** 13,266 calls, none missed, none reported twice, in both modes.
- **The large file of A-12** (1.9 MB, syntax analysis gives up): the note is there.
- **Negative control:** the new test files in a checkout of `c259816`: 4 tests fail there (two of `eighteenth.rs`, one of `call_forms.rs`, and the comparison), and all pass here. Without the change in `merge` alone, the last two fail.
- **Real code:** 895 published Rust packages: 5,716 findings each, with the same places, names and evidence as at `540d041`. They hold no C#.
- **Time:** the 17 patterns of directives and escapes take about as long as at `c259816`.

The generators are the author's, so this says nothing about forms that they do not make.

## Open

- **Nobody has read `untrusted.rs` as a whole at this content.** R read all of it at `ace308a`. What changed since is `ends_format`, `character` and the header.
- Whether `source/code.rs` and `source/dynamic.rs` get a gate is for the owner.
- What the last answers listed as open is still open.
