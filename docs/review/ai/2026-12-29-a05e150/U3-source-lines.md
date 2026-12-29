# U3: C# with `#if` (no gate), review of `a05e150`

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

No path here has a gate, so there is no verdict and no ledger entry. "Old" is `876d2dd`, "older" is `c2c2a5e`.

| Path (`crates/aegisq-discovery/src/`) | SHA-256 |
|---|---|
| `source.rs` | `b1d28933dcd2038f6808de2b83bcaf44217b9a5f91a21e0f690713a41584515e` |
| `source/code.rs` | `4615ac4a50038cf24e030c298600b08b83762ef82ab376a357da242db93601d0` |
| `source/dynamic.rs` | `9042ebd4c88980ff2a545770d723a0ae08294284e2439520e658a74b9d040ef0` |
| `source/helpers.rs` | `9edef1385c9d760de678819b6c4970a9238f52f7c1dfbb8c7c014a4b929c0059` |
| `source/lexical.rs` | `0e83066ad8efd350592e1959310bbfcc35f0d1cee3dd317806315a7fbd008e5a` |

Read, run and not checked: [R](reviewers/R.md), [X](reviewers/X.md), [V](reviewers/V.md).

## The claims

| Claim | Result |
|---|---|
| What each reading has is reported | **holds**, in about 28,000 generated files of R and the lead against each reading written out, but for calls with more than about 16 directives in them (B-16) |
| Readings that differ in the algorithm are a choice at run time | **holds** for the inputs of A-2 and other spellings; **not** for a part that no reading takes because of a second `#if` in it (A-5) |
| A part without `#else` is read as taken and as left out | **holds**; an `#if` with `#elif` and no `#else` is not read as left out (B-20) |
| No call is reported twice | **holds** for `#if`; **not** for `new` at the end of a line (B-12) |
| Nothing that was found before is lost | **not quite**: B-11 |
| Time and memory in proportion | **holds** to 1.9 MB; with `#if`, new takes at most about twice as long. Lines that end in `new` take up to about seven times as long in PHP with `--no-syntax`, still in proportion (0.62 s for 800 KB) |

A-2 and A-3 are fixed for all their inputs, and for `# if`, `CryptoConfig`, `NetworkCredential`, other hashes and long parts.

## A-5: a choice at run time in a part that no reading takes is lost, and the scan says complete

**Medium. Left over from A-2.** `source/code.rs:123-125` (`begins`, `middles`).

A part that no reading takes is noticed only if it is itself a middle part. An `#if` in a middle part, or the last part of one `#if` in the first of another, is not. In both modes, neither of these gives a choice, and the scan says complete. The name, and on the right `MD5`, is not reported:

```csharp
var h = HashAlgorithm.Create(        var h = HashAlgorithm.Create(
#if A                                #if A
#if B                                "SHA256"
"SHA256"                             #elif B
#else                                #if C
name                                 S.Name
#endif                               #else
#else                                "MD5"
"SHA512"                             #endif
#endif                               #else
);                                   "SHA512"
                                     #endif
                                     );
```

| Input | `c2c2a5e` | `876d2dd` | `a05e150` |
|---|---|---|---|
| both above | choice reported | not reported | not reported |
| the right one with 32 lines of comment before `S.Name` and no `#else` in the inner `#if` (X's F3) | choice reported | choice reported | **not reported** |

**Why list A.** It is the same loss as A-2, which was on list A, in another spelling, and the last row is **new**: a part left out now counts as one line, so the call is read to its end and taken as decided. `docs/SECURITY_ASSUMPTIONS.md:60` says that such a call "is reported as not decided where a middle part has some of it". R, X and the lead found it without each other.

**Attempt to refute it.** That the piece itself can be missed is written down. That nothing tells the reader is not. Such code is rare.

**Suggested fix.** Take `middles` from the readings: each part with text, comments aside, that is out in all of them. That also ends B-13.

## List B

- **B-11, low, new.** `source.rs:1649-1656`. The step that removes `RSA` beside `RSA-2048` (B-1) looks at the line, not at the call. With an `#if` anywhere in the file, `a = new AesManaged(); b = "TLS_RSA_WITH_AES_128_CBC_SHA";` loses `AES`; without the `#if` it is there. The more exact finding of the family stays, so no family goes. With `--no-syntax`, `RSA` of another key on the line goes in the same way (F7 of [X](reviewers/X.md)). **Fix:** remove only what another reading added, for the same call.
- **B-12, low, new.** `lexical.rs:1468`. `val c = new⏎  RSAKeyGenParameterSpec(1024, x)` gives `RSA` on line 1 and `RSA-1024` on line 2 (Scala; Java with `--no-syntax`).
- **B-13, low, new.** `code.rs:125`. A middle part with only a comment gives a choice that is none. It errs on the safe side.
- **B-16, low, older.** `code.rs:260`. A call with more than about 16 directives in it is not read to its end: `RSA` without its size. The written limit speaks of lines of comments.
- **B-20, low, older.** `code.rs:126`. An `#if` with `#elif` and no `#else` is never read as left out: `HashAlgorithm⏎#if TRACE⏎.Log(1)⏎#elif DEBUG⏎.Log(2)⏎#endif⏎.Create("MD5");` gives nothing.
- **B-21, low, older.** What only a combination that is not read knows: `Login(⏎#if A⏎user:⏎#elif B⏎password:⏎#else⏎name:⏎#endif⏎"hunter2xyzzy", MD5.Create());` shows the value, and so do `#if A … #endif` and `#if !A … #endif` one after the other. The same pair around `4096` and `1024` gives `RSA` without a size. The written limit speaks of calls and of one `#if` in another only.
- **B-22, low, new with `--no-syntax`.** `lexical.rs:1457`. A string over several lines with `new` at the end of a line: `@"Creates a brand new⏎HMACMD5(key) object"` gives `HMAC-MD5`.

All are rare. Since list A starts the hours again anyway, the lead would fix B-11 and B-13 in the same change.
