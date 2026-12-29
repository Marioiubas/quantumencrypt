# X: adversary (review of `540d041`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

X had the code and the questions, not RESPONSE.md and no result of the others. The text below is X's own. "Old" is `a05e150`.

**Repeated by the lead:** the inputs of X-1 to X-5, X-2 also with a certificate of the lead's own: all as X says. The counts and the tried fix were not repeated. In the summary X-1 is A-6, X-2 is A-7, X-3 is B-23, X-4 is B-26, X-5 is B-27. **Where the lead differs:** X asks for a change for X-3 before the campaign, the lead has it on list B (see the dissent in the summary).

## Adversary X: review of the changes `a05e150` -> `540d041`

**Result: no panic, no failed fuzz invariant, no new quadratic time. Three regressions I would fix before a long campaign (X-1, X-2, X-3), two small ones that can be known limits (X-4, X-5).** Every "old/new" below was run on both versions. X-1, X-2, X-3 and X-4 were confirmed with the release binaries, X-5 at library level only.

| Id | Severity | New? | Natural input? | Before a campaign? |
|---|---|---|---|---|
| X-1 C# finding and run-time choice lost, scan says complete | medium | regression | yes | **code change** |
| X-2 what follows `AKIA....` after a dot is shown in names | medium | regression | crafted, but a real leak in the report | **code change** |
| X-3 an escaped quotation mark hides the rest of the line, with the algorithm | low to medium | regression | yes | **code change** |
| X-4 one call said twice with `--no-syntax` | low | regression | yes | known limit is fine |
| X-5 `\x0D\x0A` joins literals: `"image/png"` hidden | low | regression | yes, rare | known limit is fine |

### X-1 (medium): an `#if` alone is no longer read as left out when an `#elif` group is around or beside it

`crates/aegisq-discovery/src/source/code.rs:141`, `branches`, the third reading (`if closed.contains(&false) { readings.push(taken(true, false)) }`).

The old third reading left out only an `#if` with one part. The new one leaves out **every** group without `#else`, so also the `#elif` that the call stands in. "This part taken, the inner `#if` left out" is then read by nobody.

```csharp
class A { void F() {
#if NET6_0
var x = 1;
#elif NET48
var h = HashAlgorithm
#if TRACE
.Log(1)
#endif
.Create("MD5");
#endif
} }
```

| Input (all with and without `--no-syntax`) | Old | New |
|---|---|---|
| as above | MD5, critical, line 5 | **0 findings, "Coverage: complete"** |
| the same with `.Create(name)` | 1 run-time choice | **nothing, "complete"** |
| `#elif NET48` / `new RSACryptoServiceProvider(` / `#if TRACE` / `4096` / `#endif` / `1024);` | RSA-1024 | RSA, size lost |
| side by side: `HashAlgorithm` / `#if TRACE` / `.Log(1)` / `#endif` / `.Create(` / `#if NET8` / `"MD5"` / `#elif NET48` / `"SHA256"` / `#endif` / `);` | SHA-256 | **nothing** |

This contradicts `SECURITY_ASSUMPTIONS.md`: "an `#if` without `#else` as taken and as left out".

**Older, same cause, and more common:** a whole file in `#if NET48 ... #endif` with such an inner `#if` gives nothing in both versions.

**Fix (tried in a copy):** keep the three readings and add a fourth that takes the last part of every group, but leaves out an `#if` with one part and no `#if` inside it; skip it if it equals another reading. Four of the inputs above and the older whole-file case were run with it, and all are then right. In random files, those with a finding only the old version had fell from 28 of 17,865 to 14 of 30,976; the example left needs an `#if`/`#else` inside the inner `#if`. I did not measure its extra time or run the project's tests on it.

### X-2 (medium): the part after `AKIA....` and a dot is shown

`crates/aegisq-core/src/untrusted.rs:1133`, `known_tokens`, the branch `if hit.is_some() && ["AKIA", "ASIA"]...`: it `continue`s before the loop that takes the parts after a dot.

| Input | Old | New |
|---|---|---|
| `AKIAIOSFODNN7EXAMPLE.hunter2hunter` (`mask_secrets`) | `[REDACTED]` | `[REDACTED].hunter2hunter` |
| `CN=AKIAIOSFODNN7EXAMPLE.wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY12` (`safe_identifier`) | `CN=[REDACTED]` | `CN=[REDACTED].wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY12` |

End to end: a certificate with that subject, `aegisq scan -f json k.crt`. New prints the 40 characters in `subject` and in `issuer`; old prints `CN=[REDACTED]` in both. `safe_identifier` has no rule for random text, so nothing else catches it. In `mask_secrets` a random value is still caught, and only a word-like one shows.

Refutation tried: "key id, dot, secret" is no AWS format, so the input is crafted. It is still a secret that was masked and now reaches the report. In the two token fuzzers, the shortest example of every kind of lost secret had this shape; I did not keep the others.

**Fix:** if the token ends where its run ends (`r.start + k + 20 == r.end`), go on to the dot loop as before; use `rest` only otherwise.

### X-3 (low to medium): a decoded quotation mark pairs with a real one

`untrusted.rs:698`, `character` (decodes `%22`, `%27`, `\x22`, `\u0022`) with `secret_spans` (line 726). Inside a literal the decoded mark ends it, the pairs shift by one, and the value of the secret name runs to the end of the text.

```
var token = s.Replace("\u0022", ""); h = SHA1.Create();
old: var token = s.Replace("[REDACTED]", ""); h = SHA1.Create();
new: var token = s.Replace("[REDACTED]"[REDACTED]
```

The evidence of the SHA-1 finding no longer shows SHA-1 (the finding itself stays). Same with `password = q.replace('%27', "'"); md = hashlib.md5(password)` and `apiKey = unescape("%22"); cipher = crypto.createCipheriv("aes-128-cbc", ...)`. With several lines in one text, all lines after it go too. It needs a secret name before the call; `password.replace("\u0022", "")` is not affected. The unescaped form is not the same case: there the marks really pair that way.

**Fix:** a span of the decoded text that began at an escaped mark must end at the next mark that is written plainly; or decode marks only where the text around them is in no plain literal. Not tried.

### X-4 (low): one call reported twice with `--no-syntax`

`crates/aegisq-discovery/src/source.rs:1671`, the `retain` in `scan_source_full`: it asks whether one evidence starts with the other. That fails if the first line has a comment, or is longer than the 160 characters shown.

```csharp
var r = new RSACryptoServiceProvider( // size
#if A
#endif
2048);
```

Old: RSA-2048. New: RSA and RSA-2048. The default mode is right. A file without `#if` gives both in both versions, so this is the older behaviour coming back. **Fix:** compare the place of the match, not the evidence.

### X-5 (low): decoded line ends join literals

`"\x89PNG\x0D\x0A\x1A\x0A", "image/png"`: old unchanged; new `"\[REDACTED]\x0D\x0A\[REDACTED]\x0A", "[REDACTED]"`. Found in Go's `sniff_test.go`. The spelling with `\r\n` was already masked so in the old version. Known limit.

### What held

| Attack | Cases | Result |
|---|---|---|
| Tokens x escapes x contexts, old against new, and `fuzz_redact` | 405,775 | no panic, no failed invariant; lost: X-2 |
| Dense mix of escapes, tokens, multibyte and broken UTF-8, same checks, and `safe_identifier` | 458,291 | same; one more hit was the plain word `secret`, no loss |
| Plain text (digests, UUID, MAC, IPv6, printf, regexes, paths) x escapes | 216,191 | about 5.6 % masked more, nothing less; the shortest examples are crafted joins |
| Algorithm and media names x escapes | 461,646 | about 11,000 names newly hidden; the shortest examples are mostly names glued together |
| Real source lines (C headers, Python, Go, Node, crates; held-out sources left out by name) | 6.9 M read, 1.6 M judged | 52 masked more, 0 less; none a needed algorithm name |
| Time of masking, 51 shapes, 12.5 -> 200 KB | 51 | in proportion; at most 0.4 s, with checks on |
| C# old against new | 34,974 files | X-1 |
| C# against all 64 choices of symbols, each preprocessed and scanned alone | 5,295 files | no false finding that is new; misses are X-1 and older limits |
| C# of random pieces (CR, CRLF, NUL, BOM, no last line end), release binary, both modes | 6,000 files | no internal fault, same findings |
| C# time and memory: up to 40,000 groups, nesting 40,000 deep, 80,000 `#elif` | 16 shapes | same as old within noise |

- **Findings on one line:** 8,000 on one line take 15 s in both versions, so the `retain` adds nothing you can see. The growth is a little more than in proportion, and older.
- **Newly masked, no fault of this change:** `https://example.org?email=user%40example.com` now hides the host too, as the unescaped address always did. A key fingerprint written with `%3A` is hidden, as with `:`.
- **Masking twice:** about 2 % of outputs change when masked again, about half of them only in the new version. The fuzz target does not assert this, and the examples I read only mask more.
- **Extra run-time choices:** some are reported for a call whose name is known, because a part in its chain is unread. Too many rather than too few, as documented.
- **Directives in comments and in verbatim or raw strings:** `MD5.Create()` there is reported in both versions.
- **Secrets in C# evidence:** the only hits were `Login(password:⏎x,⏎x,⏎"hunter2xyzzy", ...)`, where the shown text is not the password's value. Same in old.

### Not tried

- libFuzzer with coverage; the counts above are from my own generators.
- Masking inputs over 200 KB (400 KB was asked for).
- `oneline3` at the largest size, and `crlf` at 40,000 groups: my time limit stopped them.
- C# files with more than six symbols against the full set of choices.
- Helper following (`experimental-helpers`), notebooks, archives and container images.
- Whether X-2 reaches other fields than a certificate's subject and issuer.

The harness is in `h/` (seeds are arguments), the trial fix for X-1 in `fix/`, raw results in `*.txt`.
