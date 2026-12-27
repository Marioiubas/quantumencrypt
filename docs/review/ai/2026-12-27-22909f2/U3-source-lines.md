# U3: source lines (no gate)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `22909f2eacc2af5237e9392199fb362bd864a867c3d18e63b1f296ffcb9c21b9` ("new"), compared with `51814f5` ("old") and `6edadcd` ("older"). Reports: [A](reviewers/A.md), [X](reviewers/X.md) (adversary), [V](reviewers/V.md) (lead). Exit codes and results are given as new / old / older.

## Verdict

| Path (no gate) | SHA-256 | Verdict | Open findings |
|---|---|---|---|
| `crates/aegisq-discovery/src/source/lexical.rs` | `e372a91fea12d048d8019544a65190e37f8e14df2bbd3203f39b0ae3ded70326` | **changes requested** | list A: X-1 (new), A-4, A-6 medium. A2: X-2 (new), A-5 low. List B: X-5, X-6 low (new, `--no-syntax` only), X-9 and the rest of A-7 low |

## Read and checked

A and X both read the file whole. X ran 66,000 generated programs, A about 30,000 small files; for 3,000 PHP files A took the true calls from PHP's own tokenizer. No panic. 1.2 MB took at most 1.7 s.

Every finding below: the scan says "complete" and nothing is reported. The lead repeated each one.

## List A

### X-1, medium, **new**: a second `/*` in a wrapped comment loses the call
`lexical.rs:1306-1317` (`open_comment`).

```php
$h = md5 /* as in src/*.php
 */ ($x);
```

MD5 in old and older, nothing in new; `scan --fail-on low` goes from exit 1 to 0. The same in C: `x = EVP_md5 /* see /usr/include/openssl/*.h` and ` */ ();`, and for an address such as `http://x/*.html`. C and PHP in both modes, Java and C# with `--no-syntax`. `php -l` accepts the PHP. With the bracket before the comment (`hash( /* src/*.php`) the call is still found.

**Cause:** the fix for SA-3 asks `in_text` about what stands before the **last** `/*`. That one is inside the comment, so the answer is "in a text", and the comment counts as closed.
**Fix:** read the line once from the left and ask whether it ends in a block comment. Not built.
**Severity:** as SX-1 of the last review: a call that was found is lost in silence, but it must be wrapped between its name and its bracket.

### A-4, medium, older; one form came with `51814f5`: a quotation mark of the page hides a wrapped call of PHP
`lexical.rs:1421` (`joined`), `:1245`, `:1306`.

```php
<a href="<?php echo hash(
 'md5', $x); ?>">
```

Nothing in all three. Also `<p>it's <?php echo hash(`, `<input value="<?php echo md5(`, and `openssl_encrypt($a,` with `'des-ede3-cbc'` on the next line. On one line, or without the mark, the call is found. `Accept: text/* <?php` with a wrapped `hash(` two lines on is found by older only.

**Cause:** the line is read as PHP from its first byte, so the page's quotation mark opens a string.
**Fix:** blank the text of the page before the line is joined. Not built.
**Why list A:** `href="<?php …` is ordinary PHP, the tool knows the call, and `SECURITY_ASSUMPTIONS.md` names only `#` and `//` as a limit.

### A-6, medium, older: after a line `//****`, lines that start with `*` are taken for a comment
`lexical.rs:1061-1080` (`Comments::track`).

```c
//**************
// title
//**************
void g(const EVP_MD **o){
    *o = EVP_md5();
}
```

Nothing in all three. In `//***` the second slash and the star are read as `/*`; the comment then stays open to the next `*/`. Only lines that start with `*` are lost (`x = EVP_md5();` is found). Go and Rust: with `--no-syntax` only.
**Fix:** look for `//` and `/*` from the left, whichever comes first. Not built.

## A2: small, in the same candidate

- **X-2, low, new against old; older misses it too.** `lexical.rs:77-121`. `$h = hash( //see <?php foo();` with `'md5', $x);` on the next line: MD5 in old, nothing in new. It came with the fix for SX-1. It needs a comment inside an open call, no space after the sign, and `<?php` with a call in it. X calls it medium and puts it on list A; the lead calls it low, because such a comment is rare.
- **A-5, low, older.** `lexical.rs:1045`. `/* <?php echo md5($x); ?> */` at the start of a line: PHP runs the call. A calls it medium; the lead low, since the code is in what its author commented out.

## List B

- **X-5, low, new, `--no-syntax` only:** after a `*/`, the `//` in `/\//g` cuts the line. **X-6, low, new against old, `--no-syntax` only:** `/ [/*]/` opens a comment. The default mode finds both.
- **X-9, low, older:** an empty line between the name and `(` ends the call. `SECURITY_ASSUMPTIONS.md` says it for names wrapped at dots only.
- **Part of A-7, low:** an odd number of quotation marks in a Kotlin raw string or a Ruby regular expression.
- `Total $5, # <?php echo openssl_encrypt($a,` wrapped: a written limit.

## A remark on the cause

This is the third candidate in a row in which a fix in this file lost calls that the one before found. X-1, A-4, A-5, A-6 and X-2 have one root: several functions guess, each in its own way and from one line, whether a place is page, comment, string or code. One reader that goes from the left, and carries "page or PHP" and "in a block comment" from line to line, would replace them. That is worth more than five more single fixes.
