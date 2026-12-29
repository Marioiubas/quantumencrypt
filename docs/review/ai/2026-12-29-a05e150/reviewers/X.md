# X: adversary (review of `a05e150`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

X had the code and the questions, and neither RESPONSE.md nor the results of the others. The text below is X's own. "Old" is `876d2dd`, "c2c" is `c2c2a5e`. The keys and values are made up.

**Repeated by the lead:** the inputs of F1 (also through the real `fuzz_redact` with all 256 first bytes), F2, F3, F5, F7, F8, two of the four of F6 and its key size. All are as X says. The counts and the tried fix were not repeated. In the summary, F1 is A-4, F2 is B-19, F3 is A-5, F4 is B-13, F5 is B-20, F6 is B-21, F7 is B-11, F8 is B-22.

## X's report

Nothing panicked, hung or grew faster than linearly, and no call was reported twice. Two groups need a code change before a long fuzz campaign: **F1** (it makes `fuzz_redact` fail) and **F3** (a run-time choice that old reported is silently lost). F2 is a small fix in the same function as F1. The rest can be written down as limits.

"+" = syntax trees, "-" = line rules only. Values are made up.

### Findings

#### F1 - HIGH, fix before the campaign: known tokens next to an escape are shown, and the fuzz check fails on them
`crates/aegisq-core/src/untrusted.rs:972` `known_tokens`, `:1029` `is_token`. Tokens are only looked for at a run's start or after `/ + - _`, and AKIA/ASIA need exactly 16 characters up to the end of the *run*, escape included. `between_escapes` asks only `is_random`.

| input | new | old | c2c |
|---|---|---|---|
| `x AKIAPMWAKVIAWSYEBBLI%2f` | shown | shown | shown |
| `x docs%2fAKIAPMWAKVIAWSYEBBLI%2fget` | shown | shown | shown |
| `x %2feyJ7iufu969v` | shown | shown | shown |
| `x AKIAFDRGAAJBCIFAVNRY%3D9451838606091059` | `x AKIAFDRGAAJBCIFAVNRY%3D[REDACTED]` | `x [REDACTED]` | all shown |
| `x AKIAFDRGAAJBCIFAVNRY\u002f123456789012` | `x AKIAFDRGAAJBCIFAVNRY\u002f[REDACTED]` | `x [REDACTED]` | all shown |

- The last two rows are a **regression**: old masked the whole run.
- 200,000 random key ids per form, number shown: `K%2f` new 4,438, old 47,002; `%2fK` 2,446 / 10,489; `api%2fK%2fget` 4,384 / 200,000; `K\/` 4,553 / 46,937; `K\u002f` 4,501 / 47,121.
- `fuzz_redact` panics on new for all the `%` rows (old passes `%2feyJ...` and the `%3D94...` row). The check is right and the masking is wrong. My generator hit it 70 times in 2 M inputs.
- Seen in the release CLI (`cli/a.js`).
- Fix: in `known_tokens`, also start after each escape (and after the digits of one before the run), and also try `is_token` on the text up to the next escape. I tried this with F2's fix in my own clone (`fix/`): 0 shown of 1.2 M escaped ids, 0 alarms and 0 leaks in 700,000 generated inputs. I did not run the repository's tests on it.

#### F2 - MEDIUM, one-line fix: a value before `\/` is shown when another random value follows in the same run
`untrusted.rs:5772` in `between_escapes`, called from the path loop of `random_runs`. The loop splits at `/`, so the part ends in `\`. `escaped(&b[at..r.end])` cannot see the `/`, no escape is found, and the part is skipped.
- Input `x gkaoqgaf7oeweuru\/q7Xz2LpV9mKd4RtYb8Wz`
- new = old = c2c: `x gkaoqgaf7oeweuru\/[REDACTED]`; wanted: both masked (as with `/` or `%2f`).
- 778 of 200,000 random pairs (old 779); `%2f` and `\u002f`: 0. Seen in the CLI.
- The fuzz check cannot see it: `unredacted` skips every run beside a `\` (`fuzz.rs:46`; this also hides F1 with `\/` and `\u002f`).
- Fix: `escaped(&b[at..])`. Then let `unredacted` accept a following `\/` or `\u00xx` as the end of a whole run.

#### F3 - MEDIUM, fix before the campaign: a run-time choice in a nested part is lost, and the scan says complete
`crates/aegisq-discovery/src/source/code.rs:123-125`, `begins` / `middles`. Only the part's *own* branch is checked, so an `#if` inside a middle `#elif`, or a nested part that no reading takes, is not marked unread. As a left-out part now counts as one line, new reads past it to a literal and calls the choice fixed.
```
var h = HashAlgorithm.Create(
#if A
"SHA256"
#elif B
#if C
// c            (32 such lines)
S.Name
#endif
#else
"SHA512"
#endif
);
```
- new +/-: SHA-256, SHA-512, **no** run-time selection, `"complete": true` (CLI too).
- old and c2c: run-time selection reported. Without the comment lines old misses it too; c2c reports it.
- Same loss with `"MD5"` / `"SHA1"` in place of `S.Name`, and with the choice in an `#else` nested in the first part (`cs5/k1..k3.cs`).
- Not reading these parts is a known limit; being silent about it is not.
- Fix: a "middle" is any non-blank part that *no reading takes*, computed from the `taken` vectors of all readings.

#### F4 - LOW: false run-time selection when a middle part holds only a comment or `#pragma`
`code.rs:125` tests the raw text.
`HashAlgorithm.Create(\n#if A\n"SHA256"\n#elif B\n// nothing here\n#else\n"SHA512"\n#endif\n);` -> new also reports a run-time selection; old does not (c2c does). Fix with F3: test the text without comments and `#` lines.

#### F5 - LOW, limit or small fix: `#if` + `#elif` without `#else` is read as if one part were always taken
`code.rs:126`, `reading`: only an `#if` that is alone is also left out.
`var h = HashAlgorithm\n#if TRACE\n.Log(1)\n#elif DEBUG\n.Log(2)\n#endif\n.Create("MD5");` -> nothing in new, old or c2c. Fix: in the reading without lone `#if`s, also leave out every `#if` that has no `#else`.

#### F6 - LOW, limit: secrets that only an unread combination knows (same in old and c2c)
All show `hunter2xyzzy`:
- `Login(\n#if A\nuser:\n#elif B\npassword:\n#else\nname:\n#endif\n"hunter2xyzzy", MD5.Create());`
- `#if A\nvar password =\n#endif\n#if !A\nvar user =\n#endif\n"hunter2xyzzy"; var h = MD5.Create();`
- `password:` in the first part of one `#if`, the value in the last part of the next one (`cs3/sib.cs`)
- name and value both inside a middle part (`cs3/mid1.cs`)

The known limit speaks of *nested* parts only; siblings and the effect on masking should be added. The complementary pair `#if A .. #endif #if !A .. #endif` also hides a weak size: `new RSACryptoServiceProvider(\n#if A\n4096\n#endif\n#if !A\n1024\n#endif\n)` gives plain `RSA` in all versions.

#### F7 - LOW, limit: `retain` drops another key on the same line (line rules only for valid code)
`source.rs:1653`. With any `#if` in the file, `Use(new RSACryptoServiceProvider(size), new RSACryptoServiceProvider(\n4096));` gives new-: RSA-4096; old-: RSA and RSA-4096. Without an `#if`, new- reports both. With trees I saw it only in code that does not parse. Fix: drop only what a *different* reading replaced, or compare the call's place.

#### F8 - LOW, limit: text in a multi-line string that ends in "new" (line rules only)
`lexical.rs:1457`, `wraps`. `var t = @"Creates a brand new\nHMACMD5(key) object";` -> new-: HMAC-MD5; old-: nothing; with trees: nothing. Same for C# `"""` and JS templates (`new\nNodeRSA({b: 512})`). Old- already reported the same text on one line.

#### Older, unchanged
A key id with one `=` after it is shown (`x AKIAAVVWLYNIZWEKZK7N=`: 46,894 of 200,000 in all versions), and so is `gkaoqgaf7oeweuru=`.

### What held

| test | inputs | result |
|---|---|---|
| `mask_secrets`, `redact`, `redact_from` at random starts, differential, all escape spellings, multi-byte characters | 2.3 M | 0 panics; every printed leak was F1 or F2 |
| fuzz check on those outputs | 4.6 M | 91 alarms; all 70 on `redact` involve a token prefix (F1). No false alarm on a correct result |
| base64 keys with escaped `+ / =` | 1.2 M | 0 keys shown by new and masked by old |
| real words, paths and names of the repository joined by escapes | 1.5 M | 0 newly masked; UUIDs, versions and paths stay. 14-digit ids after `%3d` masked as before, now without their name |
| C# files with random `#if` trees, both modes, new against old | about 69,000 | 0 panics, 0 duplicates, 0 weak algorithms lost, 0 changes of "complete" |

- In nested generated files a run-time selection was lost 68 times in 12,285 files (two generator runs). The ones I looked at were unclosed calls, not valid code; looking for a valid form led to F3.
- I also compared each C# file with every consistent choice of its parts (up to 64). What was missed in the cases I looked at was F5, F6, a known limit, or code that does not compile.
- `new` at a line end in C#, Java, JS/TS, PHP, Ruby, C++, Rust, Go, Python, Kotlin: 26 hand-written files. No finding lost, none from line comments. New finds wrapped C# and JS calls that line rules missed before.

Nested, never closed and `#elif` chains were like the first row. With trees, some large files stop at the parser's own time limit and say incomplete, in both versions. Time, 100K / 400K / 800K, seconds (shared machine, other load; peak memory of new at most 233 MB):

| file | new+ | old+ | new- | old- |
|---|---|---|---|---|
| lone `#if` | .12/.27/.56 | .12/.26/.48 | .02/.07/.18 | .02/.07/.14 |
| calls around middle parts | .26/.82/1.58 | .18/.57/1.30 | .19/.69/1.63 | .15/.55/.99 |
| huge part in one call | .85/.92/1.07 | .83/.90/1.00 | .02/.10/.26 | .02/.06/.16 |
| calls on one line | .48/1.17/2.11 | .40/.84/1.33 | .38/.75/1.24 | .24/.45/.68 |
| `x = new` lines, PHP (worst language) | .27/.45/.67 | .08/.12/.16 | .08/.32/.62 | .01/.04/.09 |

`mask_secrets` on one line of 100K / 400K / 1.6M, 12 patterns: linear, at most 276 ms, up to 1.5x old. `Context` with four readings, 32,000 excerpts: 0.96 s (old, one reading: 0.54 s).

Not done: the repository's own test suite, a libFuzzer run, archives or notebooks holding C#, and files above 1.6 MB.

