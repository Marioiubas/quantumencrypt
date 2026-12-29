# R: reviewer (review of `a05e150`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

R had the code and the questions, and neither RESPONSE.md nor the results of the others. The text below is R's own. "Old" is `876d2dd`.

**Repeated by the lead:** the inputs of 1 to 5, both rows of 6, and 1 through the real `fuzz_redact` with all 256 first bytes. All are as R says. **Where the lead differs:** 2 and 3 are on list B ([SUMMARY](../SUMMARY.md), dissent). "Stops at once" in 1 is for the inputs given; how soon libFuzzer finds one is not known. In the summary, 1 is A-4, 2 is B-10, 3 is B-11, 4 is B-12, 5 is B-13, 6 is B-17, 7 is B-15 and B-18.

## R's report

**Result: fix 1 before a long fuzz campaign, because `fuzz_redact` stops on it at once. Fix 2 and 3 because they contradict stated claims. The rest can be written down as limits.** No panic of the scanner, time blow-up or false completeness found.

### Findings

#### 1. HIGH: a token known by its prefix is shown beside an escape, and `fuzz_redact` now stops on it. Needs a code change before the campaign.
Where: `untrusted.rs:972` `known_tokens` (with `is_token`, 1029), not updated along with `between_escapes`; seen by `fuzz.rs:61`.

`known_tokens` looks for a prefix only at the start of a run or after a raw `/ + - _`. It never looks after an escape, and it measures a token to the end of the run, not to the next escape. `between_escapes` asks only `is_random`/`has_long_hex`, which these values do not meet.

| CLI input (`a.py`, after `import hashlib`) | old and new output |
|---|---|
| `h = hashlib.md5("a%3DAKIAIOSFODNN7EXAMPLE")` | shown in full |
| `h = hashlib.md5("a=AKIAIOSFODNN7EXAMPLE")` | `a=[REDACTED]` |
| `h = hashlib.md5("next=%2Fx%3Ft%3Dxoxb-hello-there-abcdef")` | shown in full |
| `h = hashlib.md5("next=/x?t=xoxb-hello-there-abcdef")` | `t=[REDACTED]` |

`redact()` also shows `a\u003dAKIA…`, `a\/hvs.abcdefghijkl`, `AKIAIOSFODNN7EXAMPLE%2Fus`. In a string that is an `https://` address the URL rules hide it.

The leak is old, but it is exactly the "secret beside an escape" that this change is about. The stop is new. Real `fuzz_redact`, first byte `\0`, then:
- `x a%3deyJhbGciOi/ y`: old ok, new PANIC
- `x a%3dAKIAIOSFODNN7EXAMPLE y`: old ok, new PANIC
- `x a%2fAKIAIOSFODNN7EXAMPLE y`: old ok, new PANIC
- `x AKIAIOSFODNN7EXAMPLE%2Fus y`: PANIC in both

The check is right; the masking is wrong. Do not relax the check.
Fix: in `known_tokens`, also try the place after each `escaped()` (and after the escape digits at the start of a run), and end the token at the next escape. Keep it linear. Test every prefix with every escape on both sides.

#### 2. MEDIUM: a middle part whose content is inside a nested `#if` is not noticed. Small code change.
Where: `code.rs:123` (`begins`/`middles`). Only text directly in the middle branch counts; text in an `#if` inside it belongs to another branch.
```
var h = HashAlgorithm.Create(
#if A
"SHA256"
#elif B
#if C
S.Name
#else
"MD5"
#endif
#else
"SHA512"
#endif
);
```
Old and new: only SHA-256 and SHA-512. Without the inner `#if`, new also reports a run-time selection. So the MD5 and the run-time name are silently absent: the known limit "middle parts are not read" is normally signalled, here it is not. In one generated case the old program did report `?` and the new one reports nothing (its longer reading now completes the call).
Fix: a part is a middle if any branch around it is one (walk `around`, or carry a flag when branches are pushed).

#### 3. LOW-MEDIUM: the `retain` removes findings that the old program had. Code change preferred.
Where: `source.rs:1649-1656`, `says_more`. It works on whole lines, not calls, and also on what one reading found by itself.
```
class A { void F() {
#if X
int q;
#endif
a = new AesManaged(); b = "TLS_RSA_WITH_AES_128_CBC_SHA";
} }
```
Old: AES, AES-128-CBC, HMAC-SHA-1, RSA. New: no AES. Without the unrelated `#if`, new reports AES too. Same for `ECDsa.Create()` with `"ES256"`, and `new AesManaged()` with another object's `CipherMode.ECB`. 16 of 870 pairs of statements on one line differ. What is lost is always the less exact finding of a family that stays on that line, so no family vanishes; but "nothing the old program found is lost" is false.
Fix: remove a finding only if the more exact one is from another reading and at the same call; at least never remove for a pair from the first `scan_lines`.

#### 4. LOW: one call wrapped after `new` is reported twice. Limit, or small change.
Where: `lexical.rs:1468`. Scala, and Java with `--no-syntax`:
`val c = new\n  RSAKeyGenParameterSpec(1024, x)`
Old: RSA-1024 (line 2). New: RSA (line 1) and RSA-1024 (line 2). On one line: RSA-1024 only. Java with a tree did this before. C# `--no-syntax` `new\n ECDiffieHellmanCng(ECCurve.NamedCurves.nistP256)` goes from ECDSA-P256 to ECDH-P256 plus ECDSA-P256 (the ECDH is a gain).

#### 5. LOW: a middle part with only a comment makes a false run-time selection. Limit, or one-line change.
Where: `code.rs:125`. `#if A "SHA256" #elif B // c #else "SHA512" #endif` as argument (each on its line): old no `?`, new `?`. Fix: test the text without its comments. Similarly `HashAlgorithm\n#if A\n#elif B\n.Log()\n#else\n#endif\n.Create("SHA256")` now gives `?`; that one errs on the safe side.

#### 6. LOW: some text that 876d2dd masked is shown now. Limit.
Where: `untrusted.rs:5710`. `x 6lglqbmp3vzhtxipchc7hqmd/release-notes\u003d20210921155107`: old `x [REDACTED]/[REDACTED]`, new shows all but the date. The old mask was an accident: the escape's digits joined the date into "long hex". The same value before `/release-notes` without an escape is shown by both. 36 of 113,812 generated texts had such a value, 2 of them one that is masked alone. The strict answer to question (a) is therefore "yes, rarely".

#### 7. Old gaps, unchanged. Limits.
- One-case value followed by `=`: `x=gkaoqgaf7oeweuru=%2f` is shown (91 of 3,250 generated values); the same without an escape.
- `%3a %20 %26 %252f \x3D \u0026 \57` before a value: 0.2-0.5% of values are shown, since the escape's digits join the run. `\x2f \x2b \x3d &#x3d; &#x2f;` leaked none.

### Answers

- **1a** Rarely, see 6. **1b** No new masking of digests, commit ids, versions, UUIDs or paths found beside escapes; a word glued to a random value by `-`, `_` or a raw `/` goes with it, as without an escape. **1c** Random values beside `%2f %2b %3d \u002f \u002b \u003d \/`: 0 of 3,250 shown on either side or between (old: up to 1,957). Prefixed tokens: yes, see 1. Secrets in one reading of `#if` (nested, `#elif`, alone): none shown in 6,000 generated files (part of them with a password argument, both modes) plus hand-made cases; old showed them. **1d** Linear from 0.4 to 1.6 MB for 8 patterns, also with four readings.
- **2** Only that test changed. It takes the best of up to five runs under the same 2 s limit. A real slowdown still fails; an occasional one no longer does. Acceptable.
- **3** Apart from 2, 3 and 5 the claims held on 13,000 generated files, each compared with its own preprocessed readings, with and without syntax. Other misses were unclosed strings/comments or calls over more than 32 lines and directives. No call was reported twice in these files (but see 4).
- **3, growth** 15 directive patterns at 0.45, 0.9 and 1.8 MB: linear; new at most about 2 times old in time, memory similar (max 354 MB). One line with only differently sized RSA calls costs about 1 ms per finding in both (1.8 MB: old 92 s, new over my 100 s limit); the `retain` adds some (6,000 calls: 6.4 s to 7.7 s). This is your known limit.
- **4** No false alarm: 0 in 1,000,000 random texts; with token prefixes 231 in 600,000; I looked at the first 7, all finding 1. The check finds the old leaks (387 alarms in 100,000 texts masked by 876d2dd). It sees values after and before `%2f %2b %3d`, but is blind on both sides of every backslash escape (`\u002f`, `\/`, `\x2f`), before `=`, and for runs with `-` or `_`. A campaign says nothing about those.
- **5** No panic, no false "complete", no new false finding in comments or strings found.

### Verdict per file
- `untrusted.rs`: the change is right for random values, incomplete for tokens (1). Not a verdict on the whole file.
- `wrappers.rs`: ok. `helpers.rs`: ok (context passed through).
- `code.rs`: fix 2; 5 optional. `source.rs`: fix 3.
- `dynamic.rs`: ok; it inherits 2. `lexical.rs`: ok with 4 as a limit.
- `fuzz.rs`: ok; keep the check.

### Read, and not checked
Read: the whole diff of `crates`; `untrusted.rs` about 260-400, 640-900, 910-1045, 5480-5960, 6225-6479; `code.rs` 1-400; `dynamic.rs` 340-756; `source.rs` 1240-1420 and the changed parts; `lexical.rs` 599-665, 1440-1475; `fuzz.rs` 1-130, 460-500.
Not read: the rest of `untrusted.rs` (named values, URL, command and literal rules) and of `lexical.rs`. Not run: the repository's own tests, coverage-guided fuzzing, `aegisq-bench`. JSON output only. Completeness was reviewed in code, not tested by exhausting budgets.

### Unsure
- Whether AWS key IDs count as secrets for you; the program masks them elsewhere. Slack and Vault tokens do in any case.
- Whether 3 is partly intended for `new AesManaged()` with `Mode = ECB` on one line; for two separate objects it is a loss.

Scripts: `gen.py`, `esc.py`, `t2.py`-`t9.py`, `perf.py`, `p2.py`, `new/crates/zz` in this directory.

