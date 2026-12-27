# U3: source lines (no gate)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `51814f58459c8dfa985eb94c313ce973f59638e5b9ebd71bca26752f473594af` ("new"), compared with `6edadcd` ("old") and `b6f67ba` ("older"). Reports: [SA](reviewers/SA.md), [SX](reviewers/SX.md) (adversary), [V](reviewers/V.md) (lead).

## Verdict

| Path (no gate) | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/source/lexical.rs` | `649d8c014a1130dfbaf21015905232cae4f761dd448a416ba33e37ed9e525737` | **changes requested** | none | list A: SX-1 = SA-1 medium (new). A2: SA-3 low. List B: SX-3, SX-4, SA-4, SA-5 low; SX-5 info |
| `crates/aegisq-discovery/src/source.rs` | `feaf61a91b97ab0196e322bf8cfe371af557660981ef540c8eef1e41108c846d` | **approved**, the change only | none | none |

The files under `ast/` are unchanged and were approved earlier.

## Read and checked

Both read the difference and most of `lexical.rs`: SA 1-420 and 930-1510, SX 1-420 and 860-1505. SA ran 18,000 generated programs and 574 systematic PHP files, SX 190,000 generated programs, new against old or older, with and without `--no-syntax`. No panic.

## List A

### SX-1 = SA-1, medium, new: a weak call in a PHP page is lost
`lexical.rs:88` (`in_page`), used at about `:112`.

| Input (one line of a `.php` file) | new | old | older |
|---|---|---|---|
| `Order&nbsp;#<?php echo md5 ($x); ?>` | nothing | MD5 | MD5 |
| `  Order (#<?= md5 ($id) ?>)` | nothing | MD5 | MD5 |
| `.a { background:url(//cdn.x/<?= md5 ($v) ?>.png); }` | nothing | MD5 | MD5 |

The scan says "complete", and `scan --fail-on low` goes from exit 1 to 0 (repeated). `openssl_encrypt($a,` with `"des-ede3-cbc", $k)` on the next line loses 3DES in the same way.

**Cause:** where the line has no tag, page text before `#` or `//` with a `$`, or one that ends in `;`, `{`, `}`, `(`, `)` or `,`, is taken for code for certain. So `<?` no longer ends the comment, and `code()`, which would see the `?>` or the call, is not asked. This came with the fix for SX-2 of the last review.
**Fix:** return `None` there, so that `code()` decides. Better: carry from line to line whether `<?php` is open; then nothing is guessed, and SA-4 goes too. Not built.
**Severity:** the same kind of loss was called high last time. It is medium here because the call needs a blank before its bracket or must be wrapped (`md5($x)` is found), and the page text must be of this kind.

## A2: small, in the same candidate

**SA-3, low.** `lexical.rs:1301-1309` (`open_comment`). An apostrophe in an earlier comment of the line hides that a later one goes on. Kotlin `foo(` / `  a, /* we` / `  don't care */ b); val h = MessageDigest./* a` / ` */getInstance("MD5")`: MD5 in old and older, nothing in new. The shorter `foo(/* don't */); val h = …` is lost in old too. **Fix:** use `in_text` here, as `Comments::track` does, but not for JavaScript.

## List B

- **SX-3, low, new, `--no-syntax` only.** `lexical.rs:1303-1306` (`in_class`). JavaScript: a `/` earlier in the line and an open `[` count as a regular expression. The default mode finds the call.
- **SX-4, low, older.** `lexical.rs:1453`. A line that ends a block comment and has a `//` comment of its own hides what is joined after it.
- **SA-4, low, new.** `// see <?php md5($x);` in a comment of PHP code is reported. The safe side.
- **SA-5, low, older.** An empty line inside a wrapped name (`MessageDigest.` / empty / `getInstance("MD5")`) hides the call in all three.
- **SX-5, info, older.** A quotation mark or a second `/*` inside a comment of the same line.

## Old findings

SX-2 = SA-3: **partly**; what was reported is found, and the fix brought SX-1 above. SX-3: **fixed** as reported; SA-3 above is left. SX-4: **fixed**. SX-5: **fixed** as reported; the fix brought SX-3 above. SA-5: gone.

## Not checked

`lexical.rs` 420-860 (SX) and what else the reports leave out; real PHP applications; Windows.
