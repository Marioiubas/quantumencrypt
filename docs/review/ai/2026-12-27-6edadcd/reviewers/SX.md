# Reviewer SX: nesting.rs, terraform.rs (test), mcp.rs, lexical.rs
> AI review. No human reviewed anything recorded here.

## Read
- `vendor/hcl-edit/src/parser/nesting.rs` 1-187; `expr.rs` 593-640; `visit.rs` 60-560; the equality of `expr/object.rs`, and of the map it uses (vecmap-rs 0.3.1, `keyed/impls.rs` 155-168).
- `kms/terraform.rs` 1840-1910 only (the changed test and those around it).
- `ai/mcp.rs` 1130-2860 (one part of about 80 lines before `walk` was cut from my view), `docs/POLICY.md` 217-262, the MCP paragraph of `docs/SECURITY_ASSUMPTIONS.md`.
- `source/lexical.rs` 1-1450. Not its callers, so causes in the calling loop are from reading `joined` alone.

## Ran (old and new program on the same input unless noted)
- Terraform: 27 shapes of key near the limit (operators, lists, templates, calls, indexes, attributes, heredocs, objects; new only), and more forms with objects.
- MCP: 41 server entries through `scan --ai` and `policy check`, each result by its line. `uvx` 0.11.32 and `new URL` of Node for what the launchers really do.
- Source: 109,600 generated programs in 8 languages (one weak call each, comments and strings with brackets, quotes and tags around it): 46,400 with `--no-syntax`, 63,200 without it. No false finding in either program. 98 calls that old found and new does not, for the causes SX-3, SX-4 and SX-5 as far as I looked at them (about 20 files).
- Time: 22 repeated patterns in PHP, Kotlin, C, JS at 250 KB and 1 MB: at most 2.1 s, growth in proportion, old and new alike.
- Panics: 13,554 altered source and `.tf` files and 400 altered MCP files, new only: none.

## Verdicts
| File | Verdict | sha256 |
|---|---|---|
| vendor/hcl-edit/src/parser/nesting.rs | changes requested | 299110c434ed9a1825fcf90f272e5fbbd04065c53e69531ac78dd67915bbb789 |
| crates/aegisq-discovery/src/kms/terraform.rs | approve (test only; it lacks SX-1 and SX-6) | 8390a14e86844b5dbd457de5b24ef707be65cc588bf744cb53088ca1fec348dc |
| crates/aegisq-discovery/src/ai/mcp.rs | changes requested | 0a8d69bb4d9196d46bd4fbff71dfcde37283b1cccf08758d778a8af91cccaf4e |
| crates/aegisq-discovery/src/source/lexical.rs | changes requested | 793a00974ba4e491b239ed3e6da6e147006f5a2a1ee9cace3af74e5e355acec6 |

## Findings

**SX-1, high, older (old the same), list A.** `nesting.rs:163-172`. The limit on the work of comparing object keys does not hold for one form of key: a very small file is charged next to nothing and keeps the scan busy for longer than any limit in time, with no note.
- The input, the times and the cause are **withheld here by the lead**, because the published crate, software of others, has the same behaviour. The owner gets them.
- Fix: refuse a key that Terraform could not turn into text, or charge what the comparison really costs. The comment at the charge and `vendor/README.md` point 4 are not true for this form.

**SX-2, high, NEW, list A.** `lexical.rs:75-88` (`comment_end`). PHP: a space or a comment between a function's name and its bracket hides the call after an opening tag. With and without `--no-syntax`; the scan says complete.
- `<font color=#ff0000><?php echo md5 ($x);` + newline + `?></font>`: old line 1 MD5, new nothing.
- Also lost: `... <?php echo hash ('md5', $x);`, `... <?php openssl_sign ($d, $s, $k,` + newline + `OPENSSL_ALGO_SHA1);`, `<a href=//x.y><?php echo md5 ($x);`, `<h1>C# <?php echo md5 ($x);`. Each is found as `md5(`, `hash(`.
- Cause: `code` asks for a letter directly before `(`. PHP allows a gap, and the module's own head says that no rule has to allow for one.
- Fix: allow spaces and comments before the `(`; better, take a comment for page text whenever no `<?php` was open before it.

**SX-3, medium, NEW, list A.** `lexical.rs:1203-1208`, called with `inside = false` at 1370. C, Kotlin and PHP by default; Java and C# with `--no-syntax`. The scan says complete.
- Input (C): `foo(` / `  a, /* we` / `  don't care */ b);` / `x = EVP_get_digestbyname( /* it's` / `  old */ "md5");`. Old: line 5 MD5. New: nothing. The same with `MessageDigest.getInstance` (Kotlin) and `hash` (PHP). With `"` for the first apostrophe one is enough in C.
- Cause, from reading: the first call now ends where it should, so the text is joined again from its last line, `don't care */ b);`. That line starts in a comment, but its first line is always read as code: the apostrophe opens a string, its bracket does not count, and the next call is read in the wrong state.
- Fix: carry `inside` in `Joined` beside `open`, and give it to the first line.

**SX-4, medium, NEW for a lone bracket and older without one, list A.** `lexical.rs:1371-1379`. Kotlin by default, Java and C# with `--no-syntax`.
- `val h = MessageDigest. /* see (old */` + newline + `getInstance("MD5")`: old line 2, new nothing. With `/* old */`: both nothing. All "complete".
- Cause: the quick test asks whether the line ends in `.`, with the comment still on it. `joins` takes the comment away, but is not reached. Old got there only because it counted the bracket in the comment.
- Fix: use `without_comment` in the quick test.

**SX-5, low, NEW, `--no-syntax` only, list A with SX-3.** `lexical.rs:1207`. JS: `foo(/[/*]/);` + newline + `const h = crypto.createHash( /* a` + newline + ` b */` + newline + ` 'md5');`: old line 2, new nothing. `/*` in a regular expression is taken for an open comment (`inside`), and the bracket of the next line no longer counts. The doc comment allows for this only in the line itself.

**SX-6, low, older for this form (KX-1 in another place), list A with SX-1.** `nesting.rs:138-150`, `visit.rs` `visit_for_template_expr`. `has_object` does not see an object in `"%{for x in {...}}x%{endfor}"`: the visitor skips `collection_expr`, which equality does compare. 50 such keys of 700 members (241 KB): accepted after 2.0 s; the same objects as plain keys are refused after 0.07 s. I found no form over 3 s apart from SX-1. Fix: visit `collection_expr`.

**SX-7, medium, older, list A.** `mcp.rs:1751-1778` (`pypi_spec`). A local directory counts as the approved package.
- `uvx --from "good @ file:evildir" good`, `uvx --from "good @ evildir" good`, `uvx good@evildir`, `pipx run --spec "good @ file:evildir" good`: package `good`, not pinned, `policy check` with `good` approved passes. Old the same.
- `uvx` builds `./evildir` for the first three (run). `pipx` was not run. `docs/POLICY.md` promises "known to come from the default registry".
- Fix: after `@`, only a version or `latest`; else `Spec::Other`, as `npm_spec` does.

**SX-8, medium, older, list A.** `mcp.rs:2149-2168`. The address of a bridge is a variable with something before it, and another address is there: silent and approved.
- `npx mcp-remote@1.0.0 " ${URL}" --resource https://good.example/`; `supergateway@1.0.0 "--sse= ${URL}" --cors=https://good.example` (KR-2 with a space); `mcp-remote@1.0.0 "https${X}:evil.example/sse" --resource ...`. `new URL` drops the space. `mcp-remote@1.0.0 --no-auth " ${URL}"` needs no other address (line 2149).
- Fix: trim before `is_variable`; after a bridge, count a text with a variable in it as an address unless the flag before it is known to take a value.

**SX-9, medium, older, list A or B.** `mcp.rs:2719`. A bridge that is a container image is not known as one: `docker run -i supercorp/supergateway@sha256:<64 digits> --sse ${URL}` and `mcp-proxy@sha256:<64 digits> ${URL}`, image approved: pinned, approved, no note at all. The npm package with the same arguments is refused. Fix: compare the last part of the image's name, without tag and digest.

## Limits seen, no fault
- An object with more than about 1,000 to 1,300 interpolated keys of 40 to 60 characters is now refused by calculation (old: about 1,700). It is reported as not analysed.
- `supergateway --stdio "npx -y evil"` is approved, as `SECURITY_ASSUMPTIONS.md` says.

## Not checked
Images and archives, `.tf.json`, Windows clients, `--ai-user-configs`, memory, the callers of `joined`, the rest of `terraform.rs`; whether a client passes on an argument with a space before the variable; no fix was built or tried.
