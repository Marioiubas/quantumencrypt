# R: reviewer (review of `540d041`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

R had the code and the questions, not RESPONSE.md and no result of the others. The text below is R's own. "Old" is `a05e150`.

**Repeated by the lead:** the inputs of R-1 (three of four rows, and end to end), three of R-2 and the one of R-3: all as R says. The counts and the tried fixes were not repeated. In the summary R-1 is A-7, R-2 is A-6, R-3 is B-30, R-4 is B-31. **Where the lead differs:** R saw no loss from `wraps`; the lead has one (B-24). R says that all format strings are as before; those of B-25 are not. **Note R's disclosure** at the end: about 40 lines of earlier review files were printed by accident.

## Review R: `540d04163e3c` against `a05e15049370`

**Verdict: not yet.** I do not approve `untrusted.rs` as it stands. There are two regressions, both small to fix. R-1 shows text that was masked before. R-2 loses a finding that the old program reported. Both reproduce with the two release binaries. Apart from these I found no crash, no unbounded time, and no other loss that matters.

| ID | Severity | Place | Fault | Change before the long fuzz campaign? |
|---|---|---|---|---|
| R-1 | medium | `aegisq-core/src/untrusted.rs:1133-1137` | What follows an AWS key ID in a credential was masked, is now shown | **Yes** (masked before, shown now) |
| R-2 | medium | `aegisq-discovery/src/source/code.rs:132-143` | A call in `#if`/`#elif` without `#else`, with a lone `#if` in it, is lost silently | **Yes**: "nothing the old program found is lost" is false |
| R-3 | info | `code.rs:145-147`, `source/dynamic.rs:546` | `?` also where the unread part names a fixed algorithm | No, wording only |
| R-4 | info, older | `untrusted.rs:224` (`safe_identifier`) | Identifiers are not decoded | No, known limit |

### R-1: the rest of a credential after an AWS key ID is shown

`known_tokens` now masks exactly 20 bytes for `AKIA`/`ASIA` and continues with the rest of the run. Two things are lost by that:

- **Bearer/Basic.** The `hit` wins over `bearer()`. The rest is then judged with the key ID before it, no longer the word `Bearer`.
- **Dotted parts.** The loop that takes in parts after a dot is skipped.

| Input | Function | Old | New |
|---|---|---|---|
| `Bearer AKIAIOSFODNN7EXAMPLE-tiger-lily-9` | `mask_secrets`, `redact` | `Bearer [REDACTED]` | `Bearer [REDACTED]-tiger-lily-9` |
| `AKIAIOSFODNN7EXAMPLE.hunter2x` | `mask_secrets` | `[REDACTED]` | `[REDACTED].hunter2x` |
| `AKIAIOSFODNN7EXAMPLE.wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY` | `safe_identifier` | `[REDACTED]` | `[REDACTED].wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY` |
| `Authorization: Basic AKIAIOSFODNN7EXAMPLE/wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY` | `safe_identifier` | all masked | the 40 characters are shown |

- **End to end:** for `h = hashlib.md5(b"Bearer AKIAIOSFODNN7EXAMPLE-tiger-lily-9")`, the JSON evidence was `Bearer [REDACTED]` and is now `Bearer [REDACTED]-tiger-lily-9`.
- **Worst case:** `safe_identifier`, since it has no rule for random text. It is used for certificate names and for messages to stderr (`cmd/mod.rs:348`).
- **Against it:** a token that starts with a key ID is unusual. In `mask_secrets` a random rest of 16 or more characters is normally still masked by rule 5, and `Authorization:` before it still masks all.
- **Fix:** use the 20-byte rule only if `bearer()` is false and no dotted part of 4 or more characters follows. If `bearer()` is true, mask from the start of the run. In a private copy this masks every `mask_secrets` case above, and the class is gone in 219,000 generated inputs, with no panic or invariant failure. Time stays linear.
- **Tests to add:** the four rows. The fuzz target cannot see this, because it does not compare with an older version.

### R-2: a call in `#if`/`#elif` without `#else` is lost

```csharp
class A { void F() {
#if NET48
x();
#elif NET6_0
var h = HashAlgorithm
#if TRACE
.Log(1)
#endif
.Create("MD5");
#endif
} }
```

- **Old:** `A.cs:5 MD5`, critical, with and without syntax analysis. **New:** nothing at all, not even `?`. With `#else` in place of `#elif NET6_0` both report it.
- **Also lost:** `.Create(name)` at the same place (`?` before); `new` / `#if TRACE` / `Traced<` / `#endif` / `RSACryptoServiceProvider(512)` (RSA-512 before); and RSA-1024 of `(`, `#if BIG`, `4096 +`, `#endif`, `1024)`, where only RSA-5120 is left.
- **Cause:** the old last reading took the last part of every group and left out each `#if` that is alone. The new third reading leaves out every group without `#else`, so also the `#elif` part. No reading now has "last part of an open group, lone `#if` left out". `middles` stays empty because each part is read by some reading.
- **Fix:** one more reading, only if the file has both a lone `#if` and a group of several parts without `#else`: the last of each group, lone ones left out. The number of readings stays constant (at most 4). In a private copy this brings back all cases above and the generated ones of this kind, with no measurable cost in time or memory. Correct the comment of `branches` too.

### R-3 (no code change needed): `?` for a part that is not read

`Create(` with `"SHA256"` / `"SHA256"` / `"SHA384"` in `#if`/`#elif`/`#else` gives `?` beside both names, although nothing is chosen at run time. The same holds, now at any depth, for unread parts that only repeat a known name. This errs on the safe side and follows from the design. The documentation should say "not all read", not "chosen at run time".

### R-4 (older, coverage only)

`safe_identifier("https%3A%2F%2Fuser%3Ahunter2hunter%40host.example%2Fx")` shows the password, as before. `mask_secrets` now masks it. The module text says only `mask_secrets` decodes, so this is documented by omission. One sentence under "Limits" would do.

### Task 1: what held

- **Masked before, shown now.** About 490,000 generated texts (escapes of every kind and broken ones, multi-byte and invisible characters, quotes, addresses, tokens), old against new, byte by byte. Besides R-1, only path words or a `/` beside a masked value come back (`%2Fsecret/[REDACTED]`), and rarely a tail of about four characters (`/zuu5`) of a run whose main part stays masked. That is how runs without escapes are already treated.
- **Values beside an escape.** 1.2 million random base64 values of 16 to 43 characters, in 6 settings: new is never worse for one value, and shows fewer in total.
- **Text a user needs.** 78,124 distinct real source lines with `%` or `\`: 19 changed, 0 lost, 0 invariant failures. The changes I looked at were addresses in addresses (`urn:…%7Cdyn%3D…`) and one string of `%41%42…`. Format strings with `%3d` and `%20s`, Windows paths, regular expressions, digests and `sha256%3A…` are as before. New masking of harmless values of an encoded query (`scope%3Dopenid`) matches the plain form.
- **Places and boundaries.** I read `Decoded::whole` and the padding rule: each escape becomes one ASCII byte, so both ends fall on boundaries. No panic, with overflow checks and debug assertions on.
- **Invariants of `redact.rs`.** Length, unsafe characters and `unredacted`, on `redact`, `redact_from` and `Context::redact` (first line only): no failure. Its corpus: nothing lost.
- **Time.** 23 repeated patterns from 4 to 256 KB: linear, at most about 4 times the old time (175 ms for 256 KB at most). The loop over `rest` is linear.

### Task 2: what held

- **Valid calls against an oracle.** 9,000 calls of `HashAlgorithm.Create` with nested choices up to depth 4, each configuration worked out by the generator: no algorithm missed without a `?`, no run-time choice missed, no wrong algorithm, no panic. A part without code is no choice: confirmed; the old false `?` there are gone.
- **Mixed code against preprocessed files.** 12,500 generated files, each compared with the new program on every configuration (over 130,000 files). The losses against old were R-2, plus one in line-rules mode only: a `?` for a `Create(` that is never closed, in broken code. I do not count that one.
- **Older misses, unchanged:** two lone `#if` of which only one is taken, and parts taken in a combination that no reading has. This is a known limit of a fixed number of readings.
- **The `retain` logic.** Read, and tested by the above: no finding was dropped wrongly. It compares all findings of one line with each other, but 2,000 on one line take 3.2 to 4.3 s with `#if` or without; that cost is elsewhere and older.
- **Time and memory.** Depth 12,000, 12,000 `#elif`, 12,000 groups, empty groups, unclosed `#if`, stray `#else`, calls never closed: 4 times the input gives at most about 4.5 times the time, at most 1.9 s and 111 MB. Where I ran the old program too, it was about the same.
- **`wraps`.** `new` at the end of a line, with quotes earlier on it (JavaScript, Java, C#, with and without syntax analysis): same findings in both.

### Scope

- **Read fully:** both diffs of `untrusted.rs` (the last lines of the one since `51814f5` only as part of the newer diff), its changed functions and their callers, the diff of `aegisq-discovery/src`, `Code::branches` to `add`, `scan_source_full`, `scan_lines`, `fuzz_redact`, `unredacted`.
- **Not read:** the rest of `untrusted.rs` (about 5,000 lines, such as `named_values` and `code_literals`, unchanged here), and most of `lexical.rs`. **So a whole-file approval can only rest on earlier reviews for those parts.**
- **Not done:** no libFuzzer run, no run of the project's own test suite, no labelled corpus.
- **Harness:** library tests used private copies of `aegisq-core` with `secret_spans` made public. Fixes were tried only in copies. Nothing in the product was changed.
- **Disclosure:** my first set of real lines was collected with too wide a pattern and took in Markdown files under `docs/review`, which can include the `RESPONSE.md` I was told not to read. About 40 lines were printed. Those I traced came from reviewers' files and a `SUMMARY.md` (including the a05e150 round), none from `RESPONSE.md`; I did not trace every line. I deleted the set and repeated the test without the repository. Neither R-1 nor R-2 comes from it.
