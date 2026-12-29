# U3: C# with `#if` (no gate), review of `540d041`

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

No path here has a gate, so there is no verdict and no ledger entry. "Old" is `a05e150`.

| Path (`crates/aegisq-discovery/src/`) | SHA-256 |
|---|---|
| `source.rs` | `a2ca88d6d09fbe08c45370c01f59438a0527b2d27758f5c5246f2f99449a4cbd` |
| `source/code.rs` | `66fff5dfb341034ce8e0267b543b125d39d748c86cfd717a249225e1148f693b` |
| `source/lexical.rs` | `deb6f0de28d6d85c3d23a4fc42c37999c080d31790b46fc95a38f8ec78b03b0c` |

`code.rs` was read whole, of the others what changed and what it calls. Details: [R](reviewers/R.md), [X](reviewers/X.md), [V](reviewers/V.md).

## The claims

| Claim | Result |
|---|---|
| A call whose choice is in a part that no reading takes is reported as made at run time, at any depth | **holds** as worded, to depth 9 by hand and 4 in generated files. **But** a choice in parts that are each taken by some reading, and never together, is lost silently (A-6, B-29) |
| A part without code is no choice | **holds** |
| An `#if` without `#else` is read as taken and as left out | **not always**: A-6 |
| A finding is dropped only if a later reading says more, or the same reading has the same call with more of its lines | **holds**; it can now stay where it should go (B-26) |
| Nothing that `a05e150` found is lost | **no**: A-6, B-24 |
| Time and memory in proportion | **holds**: to 800 KB, 61,000 `#if` in each other, 80,000 `#elif`; about as old |

## A-6: a call in an `#elif` part is lost if it has an `#if` alone in it, and the scan says complete

**Medium, new.** `source/code.rs:141-143` (`branches`, the third reading). R-2, X-1; missed by the lead.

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

| Input (the same with and without `--no-syntax`) | `a05e150` | `540d041` |
|---|---|---|
| as above | MD5 | **nothing, "complete"** |
| with `.Create(name)` | choice at run time | **nothing, "complete"** |
| `new` / `#if TRACE` / `Traced<` / `#endif` / `RSACryptoServiceProvider(512);` in the `#elif` | RSA-512 | **nothing** |
| `new RSACryptoServiceProvider(` / `#if TRACE` / `4096` / `#endif` / `1024);` in the `#elif` | RSA-1024 | RSA without its size |
| no nesting: `HashAlgorithm` / `#if TRACE` / `.Log(1)` / `#endif` / `.Create(` / `#if NET8` / `"MD5"` / `#elif NET48` / `"SHA256"` / `#endif` / `);` | SHA-256 | **nothing** |

**Cause.** The old last reading left out only an `#if` that is alone and took the last part of each other one. The new one, made for B-20, leaves out every group without `#else`, and so the `#elif` part with the call in it. No reading is left that takes that part and leaves out the inner `#if`. Each part is taken by some reading, so `middles` says nothing.

**Why list A.** A weak algorithm that the last candidate reported is lost with no sign, in the default mode, in code of an ordinary shape, against what `SECURITY_ASSUMPTIONS.md` says ("an `#if` without `#else` as taken and as left out"). R and X found it without each other.

**Attempt to refute it.** With `#else` in place of the last `#elif` both programs report it, so it needs a group without `#else`. That is common in code for several frameworks.

**Suggested fix.** One more reading: the last part of each group, with each `#if` that is alone left out. Only where a file has both an `#if` alone and a group of several parts without `#else`. R and X each tried this in a copy: all the inputs above are right again. The number of readings stays at most four. Also put the inputs above, and `#if NET48 … #endif` around such a call (lost in both, X), in the tests.

## List B

- **B-24, low to medium, new (V-1).** `source/lexical.rs:1468`. `var p = @"c:\"; var c = new` / `#if X` / `#endif` / `HMACMD5(key);` loses `HMAC-MD5`, in both modes; with `--no-syntax` also without a directive, and in JavaScript after a template over two lines. `in_text`, added for B-22, reads one line and knows no verbatim string and none that began before. It is what is left of B-4 of the review of `876d2dd`. It needs `new` at the end of a line, such a string on that line and, by default, a directive next. **Fix:** ask the reading (`string_at`), not the line.
- **B-26, low, new (X-4).** `source.rs:1671`. With `--no-syntax`, `new RSACryptoServiceProvider( // size` / `#if A` / `#endif` / `2048);` gives `RSA` and `RSA-2048`. **Fix:** compare the place of the call, not the evidence.
- **B-29, low, older (V-5).** A choice that only a combination of two `#if` after each other has is not reported. `SECURITY_ASSUMPTIONS.md` says so for sizes and secrets; it should say it for calls and choices too.
- **B-30, info (R-3).** A part that no reading takes gives "chosen at run time" also where it holds a fixed name. This is on the safe side. The words should be "not all read".
