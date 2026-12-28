# U3: C# with `#if` (no gate), review of `876d2dd`

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

| Path | SHA-256 | Opinion |
|---|---|---|
| `crates/aegisq-discovery/src/source/code.rs` | `1d67a6fce5abff6ef8170620b4e3ec8b5b1b0fa5bdaec8e52052e08463a26621` | no change needed before the campaign |
| `crates/aegisq-discovery/src/source.rs` | `35ea82645f78dee2e9f4d19bfbdd3d9317983fff86c7e86dea3e73c447a547b6` | **changes requested** (A-3) |
| `crates/aegisq-discovery/src/source/dynamic.rs` | `fc3d27a717e5dddff674376ce7f1ce6f444459f88089223f783c21e9a1fcd577` | **changes requested** (A-2) |

These files have no gate, so there is no ledger entry. Reviewers: R, V; adversary X. C# inputs stand in `class A { void F() { … } }`; `⏎` is a line end.

## The claims

| Claim | Result |
|---|---|
| Nothing that `c2c2a5e` found is lost | **Findings: held** in 11,000 files of the lead, 80,000 fragments of R and 259,835 files of X. **Runtime selections: no** (A-2) |
| No call is reported twice | **No**: with and without its size (B-1). No exact duplicate |
| A call with a directive between its parts is found in the first and in the last part | **Yes, nearly**: of 30,920 calls new misses 850 and old 13,058 in the default mode. See B-2, B-3 and B-4 |
| What a part leaves open hides nothing after it | **Yes** for what comes after the `#endif`. In a middle part it can (B-6) |
| Time and memory grow with the size | **Yes**: 15 shapes of the lead, 24 of R, 25 of X |

## A-2: a call whose algorithm is chosen at run time is no longer reported

**Medium, new.** `crates/aegisq-discovery/src/source/dynamic.rs:308-313` (`Call::merge`). Found by R, X and the lead, each alone.

```csharp
var h = HashAlgorithm.Create(
#if NET8_0_OR_GREATER
    "SHA256"
#else
    Settings.HashName
#endif
);
```

| Between `Create(` and `);` | Old | New |
|---|---|---|
| `#if` `"SHA256"` `#else` `name` `#endif`, or the two swapped | runtime selection | SHA-256, **no selection** |
| `#if` `#else` `name` `#endif` | runtime selection | **nothing at all** |
| `#if` `"SHA256"` `#elif` `"MD5"` `#else` `"SHA512"` `#endif` | runtime selection | SHA-256 and SHA-512, **no selection**; MD5 is not named |

The same in both modes, and the scan says complete. `merge` lets `Fixed` win. That is right for two readings of the same text, where one knows more, but not for two parts that exclude each other. In the second row a scan that said "unknown" now reads as clean, which is what C16 of [COMPLETENESS_MATRIX.md](../../../COMPLETENESS_MATRIX.md) was made to prevent.

The third row goes beyond the written limit on middle parts: MD5 may be missed, but the report no longer says that something is open.

**Suggested fix:** merge the readings of the parts by themselves first, and let a value win over `Fixed` there. A call that spans an `#if` with more than two parts stays a selection. `Fixed` from the tree wins only for the same argument (a constant that it followed).

## A-3: the added readings show a secret that the default mode did not show

**Medium to low, new in the default mode; the cause is older.** `crates/aegisq-discovery/src/source.rs:1676` (`Context::new(text)`), and the same in `dynamic.rs`.

```csharp
var password =
#if DEBUG
"swordfish42"; var h = SHA1
#else
"hunter2xyzzy"; var h = SHA1
#endif
.Create();
```

- **Old:** no finding in the default mode. With `--no-syntax` it shows the value.
- **New, both modes:** the first value is masked; line 6 gives the evidence `"hunter2xyzzy"; var h = SHA1.Create();`.

The context is read from the text with all parts in it. The `;` of the first part ends the assignment, so the second value has no name.

**The older form,** in both modes, old and new:

```csharp
Login(password:
#if DEBUG
"swordfish42", MD5.Create());
#else
"hunter2xyzzy", MD5.Create());
#endif
```

In C with `#ifdef` the same. It needs a value that does not look random, with the call on its line; the usual layouts that R tried are masked.

**Suggested fix:** make a second context from the text of each reading, whose offsets are the same, and mask what either of them marks, for every finding and selection of the file. The form in C can stay a written limit.

## List B: known limits

- **B-1, low, new in the default mode.** `source.rs:1291` (`covers`). `new RSACryptoServiceProvider(⏎#if A⏎#endif⏎2048);` gives `RSA` and `RSA-2048` on one line; `ECDSA` does the same. `--no-syntax` did so before. Counts are too high by one. The words "none is reported twice" in RESPONSE.md are not right for this. Fix: drop the finding without a size.
- **B-2, low, older.** `code.rs:114-119`. An `#if` without `#else` is always read as taken. `HashAlgorithm⏎#if TRACE⏎.Log("x")⏎#endif⏎.Create("MD5");` gives nothing, and `RSA.Create(⏎#if BIG⏎2048 +⏎#endif⏎1024);` gives RSA and RSA-3072, never RSA-1024. Fix: the last reading leaves such a part out.
- **B-3, low, older.** `code.rs:230`. Thirty lines of comment in the part that is left out hide the call; 29 do not. The blanked lines count.
- **B-4, low, older.** `new⏎#if A⏎#endif⏎ HMACMD5(k)` is missed. Without the directive the tree finds it and `--no-syntax` does not. All misses that the lead split by name (378) have this form.
- **B-6, low, older.** `#if A⏎say """ now⏎#elif B⏎var g = CryptoConfig.CreateFromName(⏎"MD5");⏎#else⏎int q;⏎#endif`: a whole call in a middle part is hidden by what the part before leaves open. `--no-syntax` finds it.
- **B-7, low, new in the default mode.** False findings: `log(@"⏎#if A⏎#endif⏎", "MD5.Create() failed");`, and a comment with only `#if X` in it inside another `#if`. The written limit names `#else` and `#endif` in comments; it should name strings and `#if` as well.
- **B-8, low, new.** The budget of `dynamic.rs:462` is shared by all readings. After 400 lines of 20 nested calls, three `HashAlgorithm.Create("SHA256")` are called runtime choices (8,003 for 8,000). This errs on the safe side.
- **B-9, low, older, only with `--no-syntax`.** `x = F(password⏎#if A⏎#endif⏎= "hunter2hunter", MD5⏎.Create());` shows the value: the reading of lines joins the directives into the text (`password#if A#endif= …`). Nobody writes a call this way.

`SECURITY_ASSUMPTIONS.md:60` says "a directive between the parts of a call hides nothing, nor does what a part leaves open". B-2, B-3, B-4 and B-6 are exceptions that it should name.

## The time test, `signs_in_time.rs`

**Slightly weaker, and acceptable.** A line over the limit now fails only if four times the length takes more than six times as long. So a line that is linear but very slow passes, and so does one where the square is less than about 45% of the time, or that grows less than about n^1.3. In return it no longer fails for many findings. A second, much higher limit whatever the growth would close the first gap.

## Dissent

- **A-3:** X calls the older form high and wants it fixed first; R calls it low and would accept a written limit. The lead puts it on list A because it is a value that the default mode did not show before, and a change is needed anyway.
- **B-2:** X says medium.
- **A-2:** none.
