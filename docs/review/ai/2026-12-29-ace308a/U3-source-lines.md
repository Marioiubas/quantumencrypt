# U3: C# with `#if` (no gate), review of `ace308a`

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

No path here has a gate, so there is no verdict and no ledger entry.

| Path (`crates/aegisq-discovery/src/`) | SHA-256 |
|---|---|
| `source/code.rs` | `c3aa4efb6b6456613efb55d7ee8277c9e9a86dd2fe0148af99e64f850d011833` |
| `source/lexical.rs` | `0f6b12aaa133fda1c1abeeddbc28ebd92eee6a177aa102a3a8c42ed5c0be0773` |

`code.rs` was read whole by R, of `lexical.rs` what changed. Details: [R](reviewers/R.md), [X](reviewers/X.md), [V](reviewers/V.md).

## The claims

| Claim | Result |
|---|---|
| Up to eight readings; each part with code once with all that it stands in; each `#if` without `#else` left out once | **holds** in what was read and generated |
| The parts of two `#if` after each other in each combination, as far as eight go | **holds**; where eight do not do, see A-10 |
| A call whose choice is in a part that no reading takes is reported as made at run time | **holds** as worded. A choice in parts that are each read, but not together, is not reported (A-10, B-33) |
| A part without code is no choice | **holds** |
| Nothing that the older programs found is lost without anything reported at its place | **holds** for named algorithms. A note "chosen at run time" can go while weaker algorithms at that place are still not named: A-10 |
| Time and memory grow with the size of the file | **no**: A-8 |

This way of choosing is much better than the old one: 25,693 combinations of the lead and most of about 160,000 of X miss nothing.

## A-8: time in the square of the number of `#elif`

**Medium, new.** `source/code.rs:358` (`pair`: `!has.contains(&None)`). R-A2.

Input: `#if A`, `x`, then N times `#elif` and `x`, then N times an empty `#elif`, then `#else`, `#endif`.

| Size | `540d041` | `ace308a` | who |
|---|---|---|---|
| 560 KB, both modes together | 0.5 s | 2.8 s | lead |
| 1.1 MB | 1.3 s | 10.8 s | lead |
| 2 MiB (the default limit of a file) | 2.2 s | 58 s | R |

**Cause.** Where the `#if` has an `#else`, `has` begins without `None`, and for each empty part all entries before it are searched.

**Attempt to refute it.** The size of a file is limited, so one file ends after about a minute. But a scan reads many files, the claim is that time grows with the size, and a slow input is what the fuzz campaign counts as a fault.

**Suggested fix (tried in a copy).** One flag for each `#if`, whether it has such an entry. The 1.1 MB file then takes 1.2 s. Add the pattern to a time test.

## A-10: "chosen at run time" is gone, and the algorithms it stood for are not named

**Medium, new.** `source/code.rs:150` (`middles`) and `:469` (`choices`, the return at `READINGS`). X-A3.

```csharp
class A { void F(string name) {
var h =
#if S0
Foo0
#elif S1
Foo1
#else
HashAlgorithm
#endif
.Create(
#if S0
"SHA1"
#elif S1
"MD5"
#else
"SHA256"
#endif
);
} }
```

| Program | At line 8 |
|---|---|
| `540d041`, `a05e150` | SHA-256, and chosen at run time |
| `ace308a` | SHA-1 and SHA-256. **Nothing about MD5** |

With `#elif` in place of `#else` only SHA-256 is left, without a note, and SHA-1 and MD5 are both missing. With four and five parts the same happens in most places.

**Cause.** Two `#if` of three parts have nine combinations or more. After eight readings some are left in `pairs`. Each part was taken by some reading, so `middles` has none of them.

**Attempt to refute it.** That eight readings can be too few is a known limit, and `SECURITY_ASSUMPTIONS.md` says that such a call "can still be missed". But the program knows here that it did not read all, the older ones said so, and now the reader is told that the call is decided. RESPONSE.md says that where eight are not enough the call is "chosen at run time". It is not. In all 72 forms something was still named at the place.

**Suggested fix (tried in a copy).** `choices` also gives the parts that are left in `pairs`, and `middles` takes them in. Of the forms whose algorithms are fixed names, 42 of the results (a form in one mode) miss a name silently without the fix, and none with it. The price: the note also comes where all names are reported, so one case of `call_forms.rs` (`two_groups_of_directives_in_a_call_of_csharp_are_read_together`) then fails. The author may narrow the rule, for example to the parts whose text no reading of that call reports.

## List B

- **B-33, low (R-B2).** A part that is read only while the rest of the call is left out is no unread part: in R's example, `.Create(` in one `#if` and `"SHA1"` three deep in another, `540d041` says MD5 and chosen at run time, `ace308a` and `a05e150` only MD5. To be written beside "that only certain parts … make".
- **B-36, low, older (X-B3).** With `--no-syntax`, `#else // MD5.Create()` is reported as MD5. Not repeated by the lead.
- **B-37, low, new (X-B4).** In several languages a call after a line with `"… new` that has no closing mark is reported. This is no valid code. Not repeated by the lead.
