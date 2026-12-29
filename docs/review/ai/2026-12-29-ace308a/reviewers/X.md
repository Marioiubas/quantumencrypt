# X: adversary (review of `ace308a`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

X had the code and the questions, not RESPONSE.md and no result of the others. The text below is X's own. "New" is `ace308a`, "old" is `540d041`; `S` is a temporary folder that is not kept.

**In the summary** X's A1 is A-9, A2 is B-32, A3 is A-10, B1 is B-34, B2 is B-35, B3 is B-36 and B4 is B-37. **Repeated by the lead:** three rows of A1, the fault of A2 with inputs of the lead's own (also end to end), A3 with 72 further forms, one row of B1, and B2. Not repeated: the counts, B3, B4. **Where the lead differs:** X rates A1 "high", the lead "medium", since the text must have its spaces written as `%20`; X has A2 on list A, the lead has it on list B (see the dissent in the summary). X writes in A2 that `&page=2` after an address is lost by the change; the lead's run shows it masked in all versions.

ADVERSARY X, ace308acb415 against 540d041 (old), a05e150 and 876d2dd. All secrets are made up. There are three list A findings, each checked against the real binaries, and four list B findings. S = S.

## List A (code change needed before the campaign)

## A1. High: `%NNs/d/x/X/u` read as a printf format shows secrets that 540d041 masked
**Place:** crates/aegisq-core/src/untrusted.rs, `character()`, the "`%64x` and `%20s` are formats" arm.

**Cause:** "no word goes on" is only tested with `is_run_byte`. A secret that starts with s, d, x or u and then a symbol (`! # $ @ ,`) after `%20` therefore counts as a format. The space is not decoded, so the name or option before it is not recognised.

| Input | new | old |
|---|---|---|
| `--password%20x!tiger-lily` | shown in full | `--password%20[REDACTED]` |
| `login%20--password%20s$tiger-lily%20--user%20bob` | shown in full | masked |
| `docker%20login%20--password%20d@tigerlily` | shown in full | masked |
| `proxy_set_header%20X-Api-Key%20s#tigerlily%3B` | shown in full | masked |
| `mysql%20-u root %2d%70s#Xk4pLw2Qv db` | shown in full | masked |

- a05e150 and 876d2dd also show the first three and the unescaped-space form of the header line. So this is a regression against 540d041 only.
- `openssl%20enc%20-k%20s!3cret-tiger` is still masked, but the mask now swallows the `%20`.

**Fix (tried in a copy):** call it a format only if what follows the letter (after any dots) is the end, white space, a quotation mark, or one of `, ; : ) ] }`. Every shown secret I re-ran with it was masked. All 91 `untrusted` unit tests pass, including the B-25 one.

## A2. Medium-high: an escaped quotation mark of the other kind in a masked literal hides the rest of the line, including the algorithm
**Place:** untrusted.rs, `Decoded::of` (pushes `\` before the mark), then `written_spans`, the `escaped_quotes` branch.

**Cause:**
- `"it%27s"` becomes `"it\'s"`. `escaped_quotes` blanks the outer `"` and keeps `'`.
- `code_literals` then reads `'s ; h = md5(x)` as a literal that never ends.
- The cap only looks for a plain quote of the same kind (`'`). There is none, so the span runs to the end of the line.
- Raw `\'` already did this in old. The change extends it to `%27`, `\u0027`, `\x27`, `%22` and so on. It is the B-23 class again, for mixed kinds.

| Input | new | old |
|---|---|---|
| `password = "it%27s"; h = md5(x)` | `password = "[REDACTED]` | `password = "[REDACTED]"; h = md5(x)` |
| `String apiKey = "tiger\u0027lily"; MessageDigest.getInstance("MD5")` | `String apiKey = "[REDACTED]` | algorithm kept |
| `{"password":"it\u0027s","alg":"RS256","bits":2048}` | `{"password":"[REDACTED]` | alg and bits kept |
| `throw new E("password: can\u0027t"); MD5.Create()` | rest hidden | rest kept |
| `c = AES.new(b"\x1b\x27\x93\x6c\xda\x31\x18\x51\xa6\xf7\x96\xff\xd5\x19\x8c\x02", AES.MODE_ECB)` | `c = AES.new(b"[REDACTED]` | `…", AES.MODE_ECB)` |

- a05e150 and 876d2dd both agree with old on every row I ran on them (876d2dd not on rows 1 and 2).
- **It reaches the report:** cs-new on a Python file with the AES line gives `AES-ECB [h = AES.new(b"[REDACTED]]`. The evidence no longer shows why. A C# line with `"it%27s"; var h = MD5.Create()` does the same.
- **Not rare:** by calculation, a random 32-byte key written as `\x..` has a 0x22 or 0x27 byte in about 22% of cases. Two real `let seed = b"\x…"` lines from local source corpora lost their tail.
- **Unquoted values too:** `Server=x;Password=tiger%27lily;Encrypt=yes` loses `;Encrypt=yes`, and `https://x.org/?token=tiger%27lily&page=2` loses `&page=2`.

**Fix (sketched in a copy):** end each span from that branch at the end of the plain literal it starts in, whichever kind of quote that is.
- It restored every quoted case above, and the 91 tests pass.
- A literal that ends in the escaped mark (`"tiger-lily-%27"`) still needs `<` instead of `<=` at the boundary.
- Unquoted values need their own cap.
- I did not fuzz this sketch for new leaks.

## A3. Medium: a C# call that was reported as undecided is now reported as decided, with algorithms missing
**Place:** crates/aegisq-discovery/src/source/code.rs, `branches` (`middles`) and `choices` (returns at `READINGS`).

**Cause:** `middles`, the only source of `Choice::Unread`, holds parts that *no* reading takes. When `choices` stops at eight readings with `ifs[n].pairs` not empty, every part has been read once, so nothing is marked. The unread combinations vanish silently. Two `#if` are enough:

```
class A { void F() {
var h =
#if A
MyHash
#elif B
OwnHash
#elif C
HashAlgorithm
#endif
.Create(
#if D
"SHA256"
#elif E
"SHA1"
#elif G
"MD5"
#endif
);
} }
```

| Version, syntax mode | Output |
|---|---|
| new | `8:MD5` only |
| old and a05e150 | `8:?` and `8:MD5` |

C with D (SHA-256) and C with E (SHA-1) are combinations the compiler can see, and nothing reports them. With `--no-syntax`, new gives MD5 and SHA-256 without `?`; old also had `?`.

A second case is three `HashAlgorithm.Create(` alternatives followed by `"MD5"` / `"SHA1"` / `"MD5"`. Line 8 loses its `?` and SHA-1 is not reported there.

**Overlap with the known limit:** you listed "eight readings aren't enough" as known, and the doc says such a call "can still be missed". What is new is that a report which existed is gone. That is false completeness, so I put it in A.

**Fix:** after the loop, add the start of each part of an `#if` whose `pairs` are not empty (and of its `before`) to `middles`. I did not try this.

## List B (a written limit or coverage extension is enough)

- **B1. Low: tail of an unquoted value after an escaped quote.** Old masked it whole.
  - `curl%20-u%20bob%3Atiger%27lily%20https%3A%2F%2Fx.org` gives `…bob%3A[REDACTED]%27lily%20…`. The same happens with `mysql%20-p…`, `openssl%20enc%20-k…`, `--password%20…`, and `{"cmd":"mysql\u0020-ptiger\u0027lily\u0020db"}`.
  - Cause: `\'` ends the value in one pass, and `|` is a shell separator in the other.
  - Only happens when the spaces are escaped too, and such a command is no valid shell. The header's limit for `-p tiger\'lily` covers it, but it should name the escaped forms. A sign other than `|` might close it.
- **B2. Low:** `AKIAIOSFODNN7EXAMPLE.json:12` now loses `.json`. Old kept it; a05e150 and 876d2dd did not. This follows from the rule for parts after a dot.
- **B3. Low, not new:** with `--no-syntax`, `#else // MD5.Create()` is reported as MD5. Old and 876d2dd do the same.
- **B4. Low:** in Java, JS, Kotlin, Scala, Groovy and C#, `wraps` now reports a call after a line with an unclosed `"… new`, which is no valid code. On valid code all the differences I found were improvements (`@"c:\"; … new`, `/"/; y = new`, text blocks).

## What did not break

**Masking**
- About 175,000 raw fuzz lines (tokens, all escapes, wide and invisible characters, stray backslashes) and about 233,000 structured lines went through the real `fuzz_redact`. There were 0 panics and 0 "not redacted" failures.
- Non-idempotent results: 1,877 for new, 1,952 for old, so not worse.
- Leaks against old were only A1, B1, and lines with mismatched or half-escaped quotes (`{"token\u0022:"x"`), which I judged unrealistic.
- 4,726 real source lines with escapes: 13 differ, all explained above or by the AWS rule.
- Time: 44 repeated units and tails, up to 400 KB (one about 400–490 KB), all linear. The worst was 0.72 s; the ratio to old was at most about 2.1.

**C#**
- About 34,800 generated files with about 160,000 expansions, compared in both modes with three old versions. They covered nesting three deep, BOM, CRLF, lone CR, `# if`, empty and comment-only parts, and strings, raw, verbatim and interpolated text.
- With at most 8 combinations per file (14,273 files), no valid file lost a finding. The remaining misses were split multi-line strings or unbalanced calls.
- With more combinations, misses that old had were all of the A3 or documented kind.
- Another 5,008 files had directives deleted, duplicated or stray (`#endif`, `#else`, `/*`, `"""`). No named finding was lost, and there were no panics.
- Nine large shapes, most up to 0.9–2.0 MB: 96,000 nested `#if`, 144,000 `#elif`, 96,000 empty `#if`, many pairs, unclosed. All were linear. The worst was 5.4 s (old 6.4 s) and memory stayed under 310 MB.
- The largest sequential shape, 2.2 MB, was not scanned by either version, so sequential `#if` is measured only to 1.1 MB (36,000).

**Other languages**
- 67,200 scans over 14 languages plus 27 hand cases. The only named findings lost were 7 scans of nonsense text with unbalanced `"""`.

## Files (all under S/X/)
- Fuzzers: `h/src/bin/` — `m`, `r`, `f` for masking; `c`, `c2`, `c4` for C#. They are built in `S/th/release`, with arguments seed and seconds (plus the most combinations for C#).
- Inputs: `a.txt`, `b.txt`, `c.txt`, `d.txt`, `g.txt`, `v.cs` (A3), `ev.py` and `ev.cs` (A2 end to end).
- Patch sketch: `src/fix/crates/aegisq-core/src/untrusted.rs`. It still has debug prints and is not for merging.

The checkouts were not modified, and nothing under docs/review was read.
