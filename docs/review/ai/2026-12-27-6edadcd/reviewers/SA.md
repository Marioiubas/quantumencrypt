# Reviewer SA: nesting.rs, terraform.rs, mcp.rs, lexical.rs

> AI review. No human reviewed anything recorded here.

Candidate 6edadcd, compared with b6f67ba.

## Verdicts

| File | sha256 | Verdict |
|---|---|---|
| `vendor/hcl-edit/src/parser/nesting.rs` | `299110c434ed9a1825fcf90f272e5fbbd04065c53e69531ac78dd67915bbb789` | changes requested (SA-1, SA-2) |
| `crates/aegisq-discovery/src/kms/terraform.rs` | `8390a14e86844b5dbd457de5b24ef707be65cc588bf744cb53088ca1fec348dc` | approve (SA-6 is a note on the test) |
| `crates/aegisq-discovery/src/ai/mcp.rs` | `0a8d69bb4d9196d46bd4fbff71dfcde37283b1cccf08758d778a8af91cccaf4e` | changes requested (SA-4, older) |
| `crates/aegisq-discovery/src/source/lexical.rs` (not gated) | `793a00974ba4e491b239ed3e6da6e147006f5a2a1ee9cace3af74e5e355acec6` | changes requested (SA-3) |

## Read

nesting.rs whole; expr.rs 200-800 (callers, `object_items`); visit.rs 60-520; expr/object.rs 1-420 and the equality of the map under it; vendor/README.md item 4. terraform.rs: the diff and the test at 1876-1907. mcp.rs 1880-2380, 2660-2800, 3560-3600. lexical.rs 1-420, 570-625, 1085-1465; source.rs 1730-1850.

## Ran (both programs, same input)

- 17 generated `.tf` inputs, and a search for the largest object read, for five kinds of key.
- 35 MCP configurations, all launchers; five of them through `policy check`.
- About 110 small PHP, Kotlin, Java, C and JS files by hand; 18,000 random ones (Kotlin, PHP, C; four seeds) with comments, quotes and brackets around a wrapped call.
- Real sources: `/usr` (6,420 places with a finding in each program), `/opt` (5,018) and `~/.cargo/registry/src` (40): no finding differs. Coverage and warnings are the same, but for six large JavaScript files in `/opt` where old ran out of its time for syntax analysis on the loaded machine. They hold almost no PHP and no Kotlin, so this says nothing about SA-3.
- Time of 19 PHP files of up to 1.9 MB.

## Findings

**SA-1, high, older (old does the same), list A. nesting.rs:166-172.** The new charge for a key with an object in it, `(key_len / 8)^2`, is not an upper bound of the work: for one form of key the comparison costs far more. A very small `.tf` file was not finished after 60 s in both programs. The comment ("every member with every other, at each level") and vendor/README.md item 4 ("costs the square of its length") are therefore false. The form, the numbers and the cause are **withheld here by the lead**, because the published crate, software of others, has the same behaviour; the owner gets them. Fix: compute the cost by a walk over the key that follows the equality code as it is, saturating, or refuse a key that Terraform could not turn into text. The fuzz target `hcl` can reach this as a hang.

**SA-2, medium, new code (the hole is older), list A. nesting.rs:138-150, visit.rs `visit_for_template_expr`.** `has_object` misses an object in the collection of a `for` in a template: `visit_for_template_expr` visits the names and the body, never `collection_expr` (visit_mut.rs:393 does). The equality code does compare it. Example: 12 keys `"%{ for x in {…} }%{ endfor }"`, each with an object of 20x20x20 members (854 kB): new reads the file; the same objects as plain keys are refused. So the charge is avoided by wrapping the key. Fix: visit `collection_expr`. Every other kind of expression is reached: list, conditional, call, operators, index, parenthesis, heredoc, interpolation, `if`, for expression with its intro and condition.

**SA-3, medium, new, list A. lexical.rs:75-88 (`comment_end`).** Findings that old reported are gone, the scan says complete, and `scan --fail-on low` exits 0 where old exits 1. After `#` or `//` in the text of a page, `<?` now ends the comment only if `?>` follows on that line, or if a name is followed *directly* by `(`.
- `<td bgcolor=#ffffff><?php echo sha1 ($x);` with `?>` on the next line: old SHA-1; new nothing at all, no run-time selection either. The same for `md5 ($id)`, `hash_hmac ("md5", $x, $k)`, and `hash (` with `"md5", $x) ?>` on the next line. A space before `(` is legal and a common older style.
- `<p>Order # <?php echo openssl_encrypt($a,` / `"des-ede3-cbc", $k); ?></p>`: old 3DES; new only "selects its algorithm at run time" (`of_page` is false because a space follows `#`). The gate passes.
- `<p>Order # <?php echo md5 ($id);` / `?></p>`: old MD5; new nothing.
Fix: allow white space between the name and `(`; and decide "in a page" by whether code is open there (`<?` or `?>` seen last), not by the byte after `#`. If that is too much, treat `<?` as the end of the comment whenever a `(` follows, as the safe side.

**SA-4, medium, older (old does the same), list A (one word). mcp.rs:2164 and `is_variable`.** An address that was not read is silent when white space stands before the variable and another address is there. `npx` with `["mcp-remote@1.0.0", " ${URL}", "https://good.example"]`, and `["supergateway@1.0.0", "--sse= ${URL}", "--cors=https://good.example"]`: no asset for the unread address, and `policy check` with both names approved passes (exit 0) in old and new. Without the space new fails it (exit 1), which is right. `is_address` drops leading white space because clients do; `is_variable` does not. Fix: trim in `is_variable` as in `is_address`.

**SA-5, low, new, list B. lexical.rs:78-81.** The look at up to 256 bytes after each `<?` is no square, but costs much: a PHP file of 1.9 MB of lines `f(#<?<?<?…` (600 pairs each) takes 14.8 s, old 0.24 s; half the size takes about half the time. Lines over 2,000 bytes are cheap. Fix if wanted: look once for the last `?>` of the line, and stop at the next `<?`.

**SA-6, info, new, list B. terraform.rs:1894-1905.** Only this test changed. It proves that such a file is now refused. It does not prove that expensive files are: its input (30 keys, 8x8x8x8) took old 0.3 s, so it is no example of the cost its comment names.

**SA-7, info, new, list B. nesting.rs:171.** Keys that are expressions without an object cost twice as much as before, so some files that were read are now refused (counted as not analysed, with a warning). Largest object read, old / new: `"${var.name_prefix}-service-name-00001-x"` 1,747 / 1,235; `(aws_iam_role.service_role_00001.arn)` 1,832 / 1,295; a 70-byte key with two variables 1,329 / 952. Names (5,793) and plain strings (4,096) are unchanged. It can meet a large generated map; it is visible, and vendor/README.md says sixteen times.

**SA-8, info, new, list B. mcp.rs:2060-2063.** npm names are exact, so `mcp.remote`, `mcp_remote`, `@Smithery/cli` are other packages than the bridges but now get the note that the package only connects to another server, which nobody knows of them. It errs on the safe side: it only adds an unread address. No bridge was missed: `mcp--proxy`, extras, `--from`, `pipx --spec`, `uv tool run` are all known.

**SA-9, low, older (old does the same), list B. lexical.rs, `joined`.** In Kotlin, a string over several lines with `(` and then `/*` in it hides the wrapped call after it, if a comment stands in that call. `val q = """`, `   (src/*`, `   )"""`, `val d = Cipher.getInstance( /* x */`, `   "DES")`: neither program finds DES, neither counts a run-time selection, and both say complete. Without the `(`, new finds it and old does not.

## Answers without a finding

- `has_object` costs no square: it stops at an object, so a node is visited only for the nearest key around it.
- The charge is not undone when the parser goes back: the state is no part of a checkpoint.
- Without an object in it, every kind of key is compared in time linear in its length.
- Removing `one ||` acts only for a bridge and only after the launcher's own arguments. It is the same for npx, bunx, npm exec, pnpm, yarn, uvx, uv tool, pipx and `cmd /c`: `--name=$X` with an unknown name now counts as an address that was not read. This also flags `--debug=${D}` or `--log=${DIR}/x` beside a good address: a false alarm on the safe side. `docker` (with a digest) and `uv run` do not change.
- `open_brackets`: calls with `)` in a comment, `f( /* ) */` and `"md5")` on the next line, are now found in Kotlin, Java, C and PHP. On the 18,000 random files new found 499 more and lost 12. One loss that I could reduce to valid code is PHP `f( /* a`, `b) */ # <?php`, then a wrapped call; it is too rare for a finding of its own. Eight others are in Kotlin.

## Not checked

The cause of the other lost random files, one by one; PHP applications (none on this machine); Ruby, Solidity and Scala by hand; other parts of mcp.rs.
