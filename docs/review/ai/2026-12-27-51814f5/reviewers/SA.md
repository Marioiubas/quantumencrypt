# Reviewer SA: nesting.rs, terraform.rs, mcp.rs, lexical.rs, source.rs
> AI review. No human reviewed anything recorded here.

Pin 51814f58459c ("new"), against 6edadcd ("old") and b6f67ba ("older"). The first `old`/`older` programs were a build error; every comparison below was run with the corrected ones (three different SHA-256 checked first).

## Read
- `vendor/hcl-edit/src/parser/nesting.rs` whole; `parser/expr.rs` 540-720; `visit.rs` whole; the equality of all expression types and of `template/mod.rs` up to `Template`; `expr/object.rs` 1-330; `vendor/README.md` whole.
- `kms/terraform.rs`: the diff, and 1840-1920. Everything before `mod tests` is byte-identical to old (compared by script). The rest was not read again.
- `ai/mcp.rs` 1700-2330 and the diff. The rest was not read.
- `source/lexical.rs` 1-420, 930-1510 and the diff; `source.rs` 1590-1870 and the diff. The rest was not read.

## Ran
- 87 `.tf` files with an object in 29 places of a key (two such keys, first only, second only); 28 files near the limit for 14 kinds of key; 11 realistic or nested files. All in the three programs.
- 296 MCP configurations through `scan --ai` and `policy check`, in the three programs.
- 18,000 generated programs (PHP, Kotlin, Java, C, JS, Ruby), each with and without `--no-syntax`; 574 systematic PHP files; about 75 by hand. The losses against old were reduced by script.
- 26 patterns of long or repeated text at 250 KB and 1 MB, three programs.
- Not run: `uvx`. Starting a local package with it was refused by the permission rules of my session. SA-2 rests on the published source of uv instead.

## Verdicts
| File | Verdict | sha256 |
|---|---|---|
| `vendor/hcl-edit/src/parser/nesting.rs` | approve | `da1bd3a49a442e1a09cde360f846f48c237954916858acb2dc89dcc46b5e0fad` |
| `crates/aegisq-discovery/src/kms/terraform.rs` | approve (only tests changed) | `3381b9195f319e39a895d25c896d53b6098f6b32e7c034d02d99fcac30006a46` |
| `crates/aegisq-discovery/src/ai/mcp.rs` | changes requested (SA-2) | `5ab944f8f40d803278548b5d8d66cc5633694bc35612534748b12284b3aa24eb` |
| `crates/aegisq-discovery/src/source/lexical.rs` (no gate) | changes requested (SA-1, SA-3) | `649d8c014a1130dfbaf21015905232cae4f761dd448a416ba33e37ed9e525737` |
| `crates/aegisq-discovery/src/source.rs` (no gate) | approve, the change only | `feaf61a91b97ab0196e322bf8cfe371af557660981ef540c8eef1e41108c846d` |

## Old findings
| Id | State | Tried beyond the original |
|---|---|---|
| SA-1 = SX-1 (parser, withheld) | fixed in cause: two keys with an object are never compared | 29 places for the object: two such keys refused, one as second key refused, one as first key read |
| SA-2 = SX-6 (`for` in a template) | fixed | also in a heredoc, in the body, in `if` and `else` |
| SA-4 = SX-8 (address with a variable) | fixed | no-break space, control character, line end inside, `wss${X}`, `h${X}`, `%URL%`, `--sse`, `--sse=`, `--config-url` |
| SX-7 (directory as package) | **partly**: SA-2 below | 43 spellings with uvx, `--from`, `pipx --spec`; some with `uv tool run`, `--with` |
| SX-2 = SA-3 (PHP page) | **partly**: what was reported is found; SA-1 below is a new loss | 33 page texts with 8 forms of call |
| SX-3 (apostrophe in a comment) | fixed as reported; SA-3 below is left | the next call on the same line |
| SX-4 (comment after the dot) | fixed | two comments, `// see (old`, `/* // */` |
| SX-5 (JS `/[/*]/`) | fixed as reported | |
| SA-5 (time of many `<?`) | gone | 1 MB in 0.13 s (old 0.26 s) |

## Findings

**SA-1, medium, new, list A. lexical.rs:77-91 (`in_page`), used at :112.** PHP in a page is lost when the page text before `#` or `//` has a `$`, or ends in `(`, `)`, `,`, `;`, `{` or `}`, and has no tag on that line. The call must have a blank before its bracket or be wrapped. The scan says complete.
- `  Order (#<?= md5 ($id) ?>)` on its own line: old and older MD5; new nothing. `scan --fail-on low` goes from exit 1 to 0. PHP 8.3 runs the call (checked).
- `.a { background:url(//cdn.x/<?= md5 ($v) ?>.png); }` in a style block: the same, exit 1 to 0.
- `  Total $5, #<?php echo openssl_encrypt($a,` / `  "des-ede3-cbc", $k); ?>`: old and older 3DES; new only "selects its algorithm at run time", exit 1 to 0.
- Also `Red, #<?= md5 ($v) ?>`, `Section 1) # <?php echo md5 ($id) ?>`, `var a = 1; // <?php echo md5 ($v) ?>` in a script block. With `md5($id)`, without the blank, all are found.
- Cause: those signs give a certain "code" (`Some(false)`), so `code()` is not asked. Old asked it always and saw the `?>` behind.
- Fix: return `None` there, so that a `?>` or a call behind the tag still decides. Better: carry from line to line whether `<?php` is open; then nothing has to be guessed.

**SA-2, medium, older (all three the same), list A. mcp.rs:1771-1787 (`pypi_spec`).** SX-7 is closed for names of directories, not for a directory that is named like a version.
- `uvx --from "good @ 1.2.3" good`, `uvx "good @ 1.2.3"`, `uvx --from "good[x] @ 1.2.3" good`, `uv tool run --from "good @ 1.2.3" good`, `uvx --with "good@1.2.3" good==1.0`, with `good` approved: recorded as `pkg:pypi/good@1.2.3`, **pinned**, no note; `policy check` exits 0.
- By uv's source (0.11.32, `commands/tool/mod.rs`, `Target::parse`) `name@version` is a version only if what stands before the `@` is a valid name, and a blank makes it invalid. The text is then a PEP 508 requirement, where what follows `@` is a location: the directory `./1.2.3`. `--with` never goes through `Target::parse`. This is the branch in which the last review saw `uvx` build `./evildir`. **Not run by me** for this form.
- The new test at mcp.rs `a_word_after_an_at_that_is_no_version_is_no_package` holds the wrong reading in place: `("good @ 1.2.3", true)`.
- Fix: take `@version` and `@latest` only with no blank before or after the `@`, and only for the command and `--from` of uvx; for `--with` and pipx every `@` is a location. Change the test.

**SA-3, low, list A with SA-1 (a small change). lexical.rs:1301-1309 (`open_comment`).** An apostrophe in an earlier comment of the line hides that a later comment goes on.
- Kotlin: `foo(` / `  a, /* we` / `  don't care */ b); val h = MessageDigest./* a` / ` */getInstance("MD5")`: old and older MD5, new nothing. **New** in this form.
- `foo(/* don't */); val h = MessageDigest./* a` / ` */getInstance("MD5")`, the same with `EVP_md5 /* a` / ` */ ();` in C and `md5 /* a` / ` */ ($x)` in PHP: older finds it, old and new do not. So it came with 6edadcd.
- Cause, from reading: `in_quotes` knows no comments, so `don't` opens a string. `Comments::track` was changed to `in_text` for PHP for this reason. Fix: `in_text` here too, but for JavaScript. Not built or tried.

**SA-4, low, new, list B. lexical.rs:77-91, 1029-1037.** A comment line that starts a line of PHP code is reported as a call: `<?php` / `// see <?php md5($x);` / `$z = 1;`. New MD5 on line 2; old and older nothing. It errs on the safe side, but a gate fails for a comment. The state proposed in SA-1 would end it.

**SA-5, low, older, list B. lexical.rs:1470-1472.** A blank line ends a wrapped name: `val h = MessageDigest.` / empty / `getInstance("MD5")` (Kotlin), `x = EVP_md5` / empty / `();` (C). None of the three finds it alone. Old and older found it after a call with a bracket or an apostrophe in a comment, because they counted the brackets wrongly. Nearly all C, Kotlin and Java losses in my generated programs that I reduced are this. One line in the limits is enough.

**SA-6, info, new, list B. nesting.rs:179.** Valid Terraform with a call that has an object in it, as any key but the first, is refused now: `Name = "x"` then `(lookup({ dev = "a" }, var.env)) = 1`. Old and older read it. It is rare, the file is counted as not analysed, and vendor/README.md says so.

**SA-7, info, new, list B. mcp.rs:1967 (`exact_pep440`).** `uvx good@v1.0`, `good@1.0RC1`, `good@1!2.0`, `good@1.0-1` lose their name and fail the policy; before they passed as not pinned. PEP 440 allows these spellings. The safe side.

## Checked without a finding
- `has_object` against the struct definitions: every child expression is visited. `collection_expr` was the only one missing, and the override adds it.
- First key: `0 * 2` is 0, and `usize::MAX + 1` saturates, so it costs nothing. From the second key on `usize::MAX` stays and is over the limit.
- What a later key without an object is compared with: an object only meets another kind there, which ends the comparison at once. All other equality walks both trees once.
- The counter is not part of a checkpoint and there is one `Input` for a file: going back in the text does not reset it.
- Slowest file near the limit: 2.3 s for 128 KB (chains of operators), the same in all three.
- 1,000 objects of 60 keys, `for` expressions, `jsonencode`, `"${var.o}:sub"`, `(var.a)`, `(aws_x.y["k"].arn)` as keys: read as before.
- The tests in terraform.rs show what they say. The keys in the second pair of `nested` are refused at the second key, so it is no measure of cost.
- MCP: nothing that failed the policy in old or older passes in new. Usual headers, ports, tokens and directories beside a good address still pass. `--name h${X}` now fails (rare, safe side). A zero-width character before `${URL}` passes in all three; by the URL standard such a text is no address.
- npm: `good@npm:evil@1.0.0`, `good@file:evil`, `good@github:e/x`, `good@workspace:*` fail in all three; `good@evildir` is a tag there.
- Generated programs: against old, new finds 302 more PHP, 36 C and 26 Kotlin calls and loses 42, 7 and 12 (default mode); Java, JavaScript and Ruby do not differ there. The PHP losses that I reduced are SA-1 and SA-5, but for a few with several comments that I did not follow up.
- A line that starts in a comment maps back to the right line and excerpt. No panic, no growth faster than the size.

## Not checked
Whether uv really builds a directory `1.2.3` (not run); pipx; `.tf.json`; memory; Windows; PHP applications (four `.php` files on this machine); Solidity, Scala and Go by hand; the parts of mcp.rs, lexical.rs, source.rs and terraform.rs not listed under Read. No fix was built.
