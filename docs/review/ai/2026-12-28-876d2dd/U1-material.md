# U1: the masking rules (`untrusted.rs`), review of `876d2dd`

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `5b2fae8a5faa9084124a9b21ef22e356b7bdc2b7be960494eaaa046ea48da70b` | **changes requested** (A-1) |

Reviewers: R, V; adversary X. The change itself is right. What is asked for is older, and the same value of another kind of escape. If the author changes only the check in `fuzz.rs` and leaves this file as it is, a short look by a reviewer at that decision is enough; the file needs no new reading.

## Read, checked, not checked

Read: the difference, and how runs are formed, unescaped, judged and masked (line ranges in [R](reviewers/R.md) and [V](reviewers/V.md)). The rest of the file was not read again and rests on the review of [`51814f5`](../2026-12-27-51814f5/U1-material.md). Checked with about 900,000 generated texts by R and X together. Not checked: long fuzzing with libFuzzer.

## Answers to the questions

1. **Does anything that `c2c2a5e` masked stay unmasked? No.** The new condition is the old one *or* another (`untrusted.rs:5689`), and spans are only added. No text of X or R shows it either.
2. **Is needed text masked? A little, new:** see B-5. UUIDs, key ARNs, algorithm names and `file.c\u003a120` stay.
3. **Sixteen digits in a row, or a value of secret length, still shown?** No case of the first. **Yes for the second:** A-1.
4. **Time in the square of the length? None found,** in 420 units of R up to 320 KB and 8 of the lead up to 200 KB.

## A-1: a value next to `%2f`, `%2b` or `%3d` is shown, and the fuzz target fails on it

**High for the campaign, low to medium as a leak. Older.** `crates/aegisq-core/src/untrusted.rs:5689` and `crates/aegisq-discovery/src/fuzz.rs:60-66` (SHA-256 of both in the candidate's list).

`fuzz_redact` fails on each of these, in old and new, whatever the first byte (the lead tried all 256 for the first four, one for the others):

```text
3%2fgohixykdeytguu
0%2faaaaaaaaaaa1v0
-%2Bmd5aaaaa1//md5
x=gkaoqgaf7oeweuru%3d
a 12345678901234567890%2fn
(30909905930128728276298121562604%3dkey
api%2fv1%2fuser%2fkey%2fget%2fname%2fq7Xz2LpV9mKd4RtYb8Wz
```

R also reports `fuzz_scan_file` with `h = hashlib.md5(x)  # 12345678901234567890%2fn` as a Python file.

**Two causes:**

- **The rules.** A run is judged as a whole with its escapes read as `/`. `x=gkaoqgaf7oeweuru` gives `x=[REDACTED]`, but with `%3d` or `\u003d` after it the value is shown. Of random values of 16 characters that are masked alone, about 10% (small letters and digits) and 20% (base32) are shown with `%3d` after them; at 24 characters under 0.5%; none of mixed case or hexadecimal. A value given to a secret name (`token=…%3d`) stays masked.
- **The check.** It leaves out runs next to `\`, but not next to `%`, so it judges a piece that starts in the middle of an escape (`2fgohixykdeytguu`).

**Why before the campaign:** a target with a crash does not qualify ([QUALIFICATION.md](../../../../fuzz/QUALIFICATION.md)). X's generator hits this once in about 22,000 texts. The old candidate's `redact` stopped after three hours on the neighbouring fault. That the hosted run of 900 seconds passed says little.

**Suggested fix:** in `random_runs`, judge also each piece of 16 or more characters between escapes as it is written, as was done for hexadecimal digits. In the check, leave out a run that starts right after `%`. Add the inputs above to `fuzz/corpus/redact`. Compare what is masked then that was not before, since this can take more names and paths.

## B-5: more is masked after an escape (info, new)

The digits of `\u002f` count, so twelve digits after it are enough and the whole run goes: `account\u003d123456789012`, `rev\u003d1a2b3c4d5e6f`, `date%3d20240102030405`, `u=https%3A%2F%2Fweb.example.org%2Fweb%2F20210921155107%2Fdoc` (the end of the host goes too). It follows from the rule that no sixteen such digits are shown. To be written down.

## Dissent

None on the verdict. X calls A-1 medium, R high for the campaign.
