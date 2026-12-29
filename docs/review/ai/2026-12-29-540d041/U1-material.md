# U1: the masking rules (`untrusted.rs`), review of `540d041`

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `8ca39c65b3228d34017b646648d6a3fddf7280f65ade33920802bf3346c4d3b4` | **changes requested** (A-7) |

The two new ideas, judging each part between escapes and reading the text once more decoded, are right and hold in every test. The new rule for AWS key IDs shows text that was masked before.

## Read, checked, not checked

Read: the differences to `a05e150` and to `51814f5`, the changed functions and what calls them (ranges in [V](reviewers/V.md), [R](reviewers/R.md), [X](reviewers/X.md)). **Not read again:** about 5,000 lines, mostly the rules for named values, commands and literals; they rest on the review of [`51814f5`](../2026-12-27-51814f5/U1-material.md). So this would not have been an approval of a file read as a whole. Not checked: other systems than Linux; libFuzzer by the reviewers.

## Answers to the questions

1. **Does anything stay unmasked that was masked? Yes: A-7.** Else only words of a path beside a masked value, and rarely a tail of about four characters of a run whose main part stays masked (R).
2. **Is needed text masked?** Digests, commit ids, versions, UUIDs, addresses and places are as before. **Not all formats with `%` are** (B-25), and an escaped quotation mark can hide the rest of a line (B-23). In both the evidence is shorter and the finding stays. Of about 200,000 real lines of the lead 97 changed; none that the lead saw lost the name of an algorithm.
3. **Are the places right? Yes.** Each escape becomes one character of one byte, so both ends are boundaries. No panic in about 2 million texts of the three, with overflow checks on.
4. **Can a value beside an escape be shown?** Not with the escapes that the rules know. Beside `%00`, `%E9` and octal ones: a key ID (B-28).
5. **Time in the square of the length? None found,** to 1.6 MB.

## A-7: what follows an AWS key ID in a credential is shown

**Medium, new.** `crates/aegisq-core/src/untrusted.rs:1133` (`known_tokens`). R-1, X-2, V-4.

For `AKIA` and `ASIA` the function now masks 20 characters and goes on before it looks for `Bearer` or `Basic`, and before the loop that takes in what follows a dot.

| Input | Function | `a05e150` | `540d041` |
|---|---|---|---|
| `Bearer AKIAIOSFODNN7EXAMPLE-tiger-lily-9` | `redact` | `Bearer [REDACTED]` | `Bearer [REDACTED]-tiger-lily-9` |
| `AKIAIOSFODNN7EXAMPLE.hunter2hunter` | `redact` | `[REDACTED]` | `[REDACTED].hunter2hunter` |
| `Authorization: Basic AKIAIOSFODNN7EXAMPLE/wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY` | `safe_identifier` | all masked | the 40 characters are shown |
| `CN=AKIAIOSFODNN7EXAMPLE.wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY12` | `safe_identifier` | `CN=[REDACTED]` | the 40 characters are shown |

The last one was repeated with a certificate: `scan k.crt --format json` shows the 40 characters in `subject` and `issuer`. (The keys are the examples of Amazon's documentation.)

**Attempt to refute it.** No format of AWS joins a key ID and a secret with a dot, so such input is made up, and random values are still masked by `redact`. But `safe_identifier` has no rule for random text, so nothing else stops it there, and keeping such text out of a report is all that this file is for.

**Suggested fix.** Use the 20 characters only where `bearer()` is false and no part of four characters or more follows after a dot; where `bearer()` is true, mask from the start of the run. R tried this in a copy: the class is gone in 219,000 texts. Add the four rows as tests. The fuzz target cannot see this.

## List B

- **B-23, low to medium, new (X-3).** `untrusted.rs:698` and `:726`. A decoded quotation mark pairs with a plain one: `var token = s.Replace("\u0022", ""); h = SHA1.Create();` becomes `var token = s.Replace("[REDACTED]"[REDACTED]`. The finding stays, its evidence does not show SHA-1. Same with `password = q.replace('%27', "'"); md = hashlib.md5(password)`. **Fix:** a span that starts at an escaped mark ends at the next plain one.
- **B-25, low, new (V-2).** `untrusted.rs:698`. `log.Printf("secret=%64x", sha256.Sum256(b))` and `print("key=%64s" % hashlib.md5(k).hexdigest())` lose their arguments in the evidence. **Fix:** do not take `%` with two digits before `s`, `d`, `x` and the like for an escape where the rest of the text has no other one, or as for B-23.
- **B-27, low, new (X-5).** `"\x89PNG\x0D\x0A\x1A\x0A", "image/png"`: decoded line ends join the literals, and `image/png` is masked. With `\r\n` this was so before.
- **B-28, low, older (V-3).** A key ID after `%00`, `%E9` or `\57` is shown. Only the octal one is written down.
- **B-31, info, older (R-4).** `safe_identifier` decodes nothing: `https%3A%2F%2Fuser%3Ahunter2hunter%40host.example%2Fx` shows the password. To be written down.
