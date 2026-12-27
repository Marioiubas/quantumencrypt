# U3: source lines (no gate)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `6edadcd89b45b1300cdddece6585d4f21763fe262724ff4a622ca6cbc8620b46`, compared with `b6f67ba` ("old"). Reports: [SA](reviewers/SA.md), [SX](reviewers/SX.md) (adversary), [V](reviewers/V.md) (lead).

`crates/aegisq-discovery/src/source/lexical.rs`, SHA-256 `793a00974ba4e491b239ed3e6da6e147006f5a2a1ee9cace3af74e5e355acec6`, has no gate, so it has no verdict that counts for one. **Both reviewers ask for a change.** The gated files of U3 are unchanged and were approved earlier.

All findings below are losses with the scan "complete". The lead repeated SX-2 to SX-5, SA-3 and SA-5.

## List A

### SX-2 = SA-3, high, new: PHP in a page is lost when a blank stands before the bracket
`lexical.rs:75-88` (`comment_end`). In default mode.
Input: `<font color=#ff0000><?php echo md5 ($x);` with `?>` on the next line. Old: MD5 on line 1. New: nothing, and `scan --fail-on low` goes from exit 1 to 0. Also `<h1>C# <?php echo md5($x);` with a blank before the bracket, `<a href=//x.y><?php echo hash ('md5', $x);`, and `<p>Order # <?php echo openssl_encrypt($a,` with the cipher on the next line (3DES before, now only a choice at run time).
Cause: after a `#` or `//` in the text of a page, `<?` ends the comment only when a letter stands directly before `(`, or `?>` follows on the line.
**Fix:** decide by whether PHP was open there: outside `<?php … ?>` a `#` is no comment. If that is too much, allow blanks before the bracket and take `<?` for code in doubt.

### SX-3, medium, new: an apostrophe in a comment over two lines hides the next wrapped call
`lexical.rs:1203-1208`, called at `:1370`. C, Kotlin and PHP by default.
Input (C): `foo(` / `  a, /* we` / `  don't care */ b);` / `x = EVP_get_digestbyname( /* it's` / `  old */ "md5");`. Old: MD5. New: nothing. Kotlin the same.
**Fix:** keep "inside a comment" with the open brackets when joining starts again. SX-5 (low, JavaScript with `--no-syntax`) goes with it.

### SX-4, medium, new for a comment with one bracket: `MessageDigest. /* see (old */` and `getInstance("MD5")` on the next line
`lexical.rs:1371-1379`. Kotlin by default. Without the bracket the old program missed it too.
**Fix:** use `without_comment` in the quick test for a line that ends in `.`.

## List B

SA-5, low, new: a PHP file of 1.9 MB with 600 `<?` in each line takes 14.4 s (0.2 s before); it grows with the length only. SA-9, low, older: a Kotlin text over several lines with `(…/*` in it. From the lead: `//see <?php foo(1)` in code still ends the comment (older).

## Old findings

SX-2 and SX-3 of the last review: **fixed** for what was reported; each fix brought one of the losses above. JavaScript with `--no-syntax`: not done, as the author says.

## Checked without a finding

109,600 generated programs in 8 languages (SX) and 18,000 (SA): no false finding, no panic. `/usr`, `/opt` and the crates of the registry: the same findings before and after, but there is almost no PHP and Kotlin in them.
