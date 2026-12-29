# U1: the masking rules (`untrusted.rs`), review of `a05e150`

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `b4af0f25444a74d1f26db0cc6f596bb5d2758a7e0aa4e6a06032cf367d4b9603` | **changes requested** (A-4) |

The change itself is right and does what it says for random values. It is not complete: the rule for tokens with a known prefix was left as it was, and the fuzz target now fails on that.

## Read, checked, not checked

Read: the differences to `876d2dd` and to `51814f5`, and how runs are formed, unescaped, judged and masked (line ranges in [R](reviewers/R.md) and [V](reviewers/V.md)). The rest of the file was not read again and rests on the review of [`51814f5`](../2026-12-27-51814f5/U1-material.md). Checked: about 2 million generated texts. Not checked: fuzzing with libFuzzer.

## Answers to the questions

1. **Is anything unmasked that `876d2dd` or `c2c2a5e` masked? Against `c2c2a5e`, no. Against `876d2dd`, rarely:** B-17. That was masked only because the digits of an escape made the run look hexadecimal.
2. **Is needed text masked? Nothing new found.** Digests, commit ids, UUIDs, versions, names, addresses and places stay as they were.
3. **Can a value beside an escape be shown?** A random one: none of 3,250 of R on either side of `%2f %2b %3d \u002f \u002b \u003d \/`. **A token with a known prefix: yes (A-4). A value after the name of a secret: yes (B-14). Before a plain `=`: yes (B-15).** A secret that one reading of a C# file masks: none shown in code that compiles.
4. **Time in the square of the length? None found,** to 1.6 MB.

## A-4: a token with a known prefix is shown beside an escape, and the fuzz target now fails on it

**High for the campaign, low to medium as a leak.** The leak is older; that the target fails is new. `crates/aegisq-core/src/untrusted.rs:974` (`known_tokens`) and `:1029` (`is_token`).

`fuzz_redact`, any first byte (the lead tried all 256):

```text
                                    old      new
a%2feyJhbGciOi7                     passes   fails
x a%3deyJhbGciOi/ y                 passes   fails
x a%3dAKIAIOSFODNN7EXAMPLE y        passes   fails
x a%2fAKIAIOSFODNN7EXAMPLE y        passes   fails
x a%2BAKIAIOSFODNN7EXAMPLE y        passes   fails
x AKIAIOSFODNN7EXAMPLE%2Fus y       fails    fails
```

(The key is the example of Amazon's documentation.) In a report, from a Python file:

| Line | Evidence |
|---|---|
| `hashlib.md5("a=AKIAIOSFODNN7EXAMPLE")` | `a=[REDACTED]` |
| `hashlib.md5("a%3DAKIAIOSFODNN7EXAMPLE")` | shown |
| `hashlib.md5("a\u003dAKIAIOSFODNN7EXAMPLE")` | shown |
| `hashlib.md5("next=/x?t=xoxb-hello-there-abcdef")` | `t=[REDACTED]` |
| `hashlib.md5("next=%2Fx%3Ft%3Dxoxb-hello-there-abcdef")` | shown |

**Cause.** `known_tokens` looks for a prefix at the start of a run and after `/ + - _`, but not after an escape, and it measures the token to the end of the run, not to the next escape. `between_escapes` asks only whether a piece is random or hexadecimal. Tokens that look random are masked by that; an AWS key ID, a short JSON web token and tokens made of words are not.

**Why before the campaign.** The check in `fuzz.rs` is right and now sees the piece after `%2f`, `%2b` and `%3d`. A target with a crash does not qualify. 231 of 600,000 texts of R's generator with token prefixes fail. Whether libFuzzer finds one in minutes or in days is not known; the shortest input has 15 characters.

**Attempt to refute it.** The check could be relaxed. It should not: the value is one that the rules mask alone.

**Suggested fix.** In `known_tokens`, also try the place after each escape, the one that a run starts in included, and end the token at the next escape, in one pass. Test each prefix with each escape on both sides, and add the inputs above to `fuzz/corpus/redact`.

## List B

- **B-14, low to medium, older.** The name of a secret is not seen before an escaped sign: `u?password%3Dhunter2hunter`, `{\"token\"\u003a\"hunter2hunter\"}` and `https%3A%2F%2Fuser%3Ahunter2hunter%40host.example%2Fx` are shown; with `=`, `:` and `@` they are masked. Random values are masked. The fuzz check cannot see this, and it is not written down. Best looked at with A-4, else to be written down.
- **B-15, low, older.** A value of one case is judged with the plain `=` after it: `x: 9qehtlrirkjryph03ufmo=` is shown, without the `=` it is masked. About 20% of random values of 16 characters (base32) and 10% (small letters and digits). The fuzz check leaves out runs before `=`.
- **B-17, info, new.** `6lglqbmp3vzhtxipchc7hqmd/release-notes\u003d20210921155107`: old masked all, new only the date. Without the escape old shows it as well.
- **B-18, info, older.** The digits of `%3a %20 %26 %252f \x3D \u0026 \57` join the value after them; R saw 0.2 to 0.5% of values shown.

## The check `unredacted` (`fuzz.rs`, SHA-256 `877b5bdfa280304126bdf7bae362e605396ff7d8efb9d092c046cbd7d569b2f8`)

**Still right.** It reports nothing that may be shown in 1,000,000 random texts of R, and it finds A-1 in the output of old. It does not see a value next to `\`, before `=`, or in a run with `-` or `_`, nor B-14, so clean hours say nothing about those.
