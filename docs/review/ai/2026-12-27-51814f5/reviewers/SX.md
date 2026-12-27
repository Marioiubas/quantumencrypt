# Reviewer SX (adversary): nesting.rs, terraform.rs (tests), mcp.rs, lexical.rs, source.rs
> AI review. No human reviewed anything recorded here.

## Read
- `vendor/hcl-edit/src/parser/nesting.rs` 1-197, `expr.rs` 200-760, `visit.rs` 150-483.
- `kms/terraform.rs` 1868-1920 (changed test) and the diff. The rest not read.
- `ai/mcp.rs` 1621-1645, 1690-2480 and the diff. The rest not read. `docs/POLICY.md` 217-262.
- `source/lexical.rs` 1-420, 860-1505 and the diff. 420-860 not read.
- `source.rs` 1490-1530, 1590-1880 and the diff. The rest not read.

## Ran
The first old/older programs were copies of new. The one comparison I had made with them was dropped and repeated. All results below are from three programs with different hashes.
- Source: 160,000 generated programs of my own grammar (PHP pages and code, Kotlin, C, Java, JS, C#, Ruby; one weak call each), new against old, each with and without `--no-syntax`; 30,000 more, new against older. Losses were cut down by machine.
- 30,000 altered source and `.tf` files, new, both modes: no panic, no crash.
- Time: about 60 repeated patterns at 250 KB and 2 MB, new against old. 1 MB was not run.
- Terraform: 588 files (13 shapes of key near the limit in 5 sizes, objects in first keys, many objects, 40 nesting forms), new only.
- MCP: 1,538 server entries through `scan --ai` and `policy check`, new against old; 20 more on all three. `uvx` 0.11.32, `pip` and `pipx` were run to see what they really do.

## Verdicts
| File | Verdict | sha256 |
|---|---|---|
| vendor/hcl-edit/src/parser/nesting.rs | approve | da1bd3a49a442e1a09cde360f846f48c237954916858acb2dc89dcc46b5e0fad |
| crates/aegisq-discovery/src/kms/terraform.rs | approve (changed test only) | 3381b9195f319e39a895d25c896d53b6098f6b32e7c034d02d99fcac30006a46 |
| crates/aegisq-discovery/src/ai/mcp.rs | changes requested (SX-2) | 5ab944f8f40d803278548b5d8d66cc5633694bc35612534748b12284b3aa24eb |
| crates/aegisq-discovery/src/source/lexical.rs | changes requested (SX-1) | 649d8c014a1130dfbaf21015905232cae4f761dd448a416ba33e37ed9e525737 |
| crates/aegisq-discovery/src/source.rs | approve (the change only) | feaf61a91b97ab0196e322bf8cfe371af557660981ef540c8eef1e41108c846d |

## Old findings
| Id | Result | Tried beyond the original |
|---|---|---|
| SA-1 = SX-1 | fixed | an object in the first key against thousands of others, in templates, calls, arrays, heredocs; slowest file 0.6 s |
| SA-2 = SX-6 | fixed | by reading: no other node is left out by the visitor |
| SX-2 = SA-3 | partly | the reported forms are found; the same loss is back for other page text (SX-1 below) |
| SX-3, SX-4 | fixed | generated comments over lines; what is left is SX-4 and SX-5 below |
| SX-5 | fixed for `/[/*]/` | the fix brought SX-3 below |
| SA-5 | fixed | 2 MB of `<?` after `#`: 0.7 s |
| SX-7 | partly | a blank before the `@`, and `--with`: SX-2 below |
| SA-4 = SX-8 | fixed | blank, tab, no-break space, line end, control character, part of the scheme, `--sse= ${URL}`, for npx, uvx, bunx, pnpm |

## Findings

**SX-1, medium (the same loss was called high last time), NEW, list A.** `lexical.rs:88-89` (`in_page`). A weak call in a PHP page is lost, scan "complete", in default mode too.
- `Order&nbsp;#<?php echo md5 ($x); ?>`: old and older report MD5, new nothing. `scan --fail-on low` goes from exit 1 to 0.
- The same for `Ticket (#<?php echo md5 ($id); ?>)`, `Invoice, #<?= md5 ($id) ?>`, `Total $5, order #<?php echo md5 ($id); ?>`, `background: url(//<?= md5 ($h) ?>.cdn.example/a.png)`, `.a { top: 0 } #<?= md5 ($id) ?> { left: 0 }`, and `(#<?php echo openssl_encrypt($a,` with `"des-ede3-cbc", $k); ?>)` on the next line (3DES in old and older).
- It needs a call with a blank before the bracket, or one wrapped over lines. `md5($x)` on one line is found.
- 213 of 60,000 generated PHP programs lost a call against old; by a rough filter 188 of them have this form. (3,567 gained one.)
- Cause: without a tag in the line, text that has a `$` or ends in `; { } ( ) ,` is taken for code for certain, so `<?` no longer ends the comment. `&nbsp;`, CSS, `url(` and prices end so too. Old then looked at what follows and saw `?>` or a call.
- Fix (not built): return `None` there, not `Some(false)`, so that `code` decides as before.

**SX-2, medium, older (all three), rest of SX-7, list A.** `mcp.rs:1771-1777` (`pypi_spec`). A local directory still passes as the approved package, and is even called pinned.
- `uvx --from "good @ 1.2.3" good`, `"good @1.2.3"`, `"good[x] @ 1.2.3"`, also `uv tool run`: package `good`, pinned, no note; `policy check` with `good` approved exits 0. So does `uvx --with good@1.2.3 good==1.0`, without a blank.
- Run with `uvx`: with a directory `./1.2.3` beside the configuration its code runs ("LOCAL DIRECTORY RAN"). `uvx good@1.2.3`, `--from good@1.2.3` and `--from "good@ 1.2.3"` do go to the registry. `"good @ latest"` is looked for as the directory `./latest`.
- `docs/POLICY.md` promises "known to come from the default registry". The new test asserts the wrong reading for `good @ 1.2.3`.
- Fix: a blank before the `@` makes it `Spec::Other`; in `--with` every `@` does. `pipx` refuses `good @ 1.2.3`, so nothing is lost there.

**SX-3, low, NEW, `--no-syntax` only, list B.** `lexical.rs:1303-1306` (`in_class`). JS: `const u = base + '/x'; const h = [crypto.createHash /* old` + newline + ` one */ ('md5')];`: old MD5, new nothing. Any `/` earlier in the line and an open `[` count as a regular expression. Default mode finds it. 31 of 11,662.
- Fix: ask for the `/` directly before the `[` or in the same word, and not in quotes.

**SX-4, low, older (all three), list B.** `lexical.rs:1453`. The line that ends a block comment keeps its own `//` comment, and all that is joined after it is then in a comment.
- C: `x = EVP_get_digestbyname( /* see` / ` above */ // weak` / ` "md5");`: nothing in all three, "complete". Also `hash(` and `openssl_encrypt(` in PHP and `MessageDigest.getInstance(` in Kotlin.
- Fix: use `without_tail` on what follows the `*/`.

**SX-5, info, older cause, list B.** A quotation mark or a second `/*` inside a comment on the same line still hides a wrapped call: Kotlin `MessageDigest /* it's */ . /* x` / ` y */ getInstance("MD5")` (nothing in all three). A few such forms were found by old only because it miscounted a bracket.

**SX-6, low, NEW, list B.** `nesting.rs:179`. Valid Terraform with two keys that have an object in them, `(jsonencode({a=1})) = 1` and `(jsonencode({b=2})) = 2`, is now refused with the whole file; old and older read it and report an RSA-2048 key in it. The scan says incomplete and `--fail-on` exits 1, so this is the safe side. Worth a line in the docs.

**SX-7, low, older (all three), list B.** `mcp.rs:1637` (`npm_spec`). `npx good@${V}` (also bunx, pnpm, yarn, npm) counts as the approved package, not pinned, without a word on the variable. By reading, `V` could be `file:…` or an address. `uvx good@${V}` is now refused. Forms with a default in them (`${V:-file:./evil}`) are refused.

## Checked without a finding
- False findings: `// e.g. <?php echo md5 ($x)` after `else`, `case 'a':` or `/** x */` is now reported and was not by old; but all three report `md5($x)` in such a comment, so nothing really changes.
- MCP: no entry that old refuses passes in new.
- Masking: 1,600 files with a secret in a comment that goes on over the line where joining starts again: the same excerpts show it in all three. The two characters `/*` put before such a line move no mask.
- Terraform: nothing over 0.6 s, no crash. Source: nothing over 2.7 s at 2 MB; new needs up to 0.7 s where old needed 0.02 s (`<?` after `#`), in proportion to the length.
- No scan that said complete with a file unread: refused `.tf` files and unreadable sources were all counted.

## Not checked
Images, archives, `.tf.json`, `--ai-user-configs`, Windows clients, memory, Go, Rust, Python and Solidity sources, 1 MB timings, whether a real MCP client passes each argument on unchanged. No fix was built.
