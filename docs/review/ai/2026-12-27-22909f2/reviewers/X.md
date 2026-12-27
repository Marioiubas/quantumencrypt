# Adversary X: 51814f5 → 22909f2

> AI review. No human reviewed anything recorded here.

## Read

Commit 22909f2, and the whole diff `51814f5..22909f2 -- crates`.

- `crates/aegisq-discovery/src/source/lexical.rs` 1–1745 (all)
- `crates/aegisq-report/src/cbom_in.rs` 780–1160, 1356–1640 (of 2120)
- `crates/aegisq-discovery/src/ai/mcp.rs` 126–232, 560–1830, about 1960–2900 (of 4281)
- `crates/aegisq-policy/src/rules.rs` 690–760, `docs/POLICY.md` 60–265, `docs/STABILITY.md` 160–182, `examples/policies/cnsa-2.0.toml` 1–90

## Ran

Three release programs: new = 22909f2, old = 51814f5, older = 6edadcd.

- Sources: a generator with its own grammar, 66,000 programs in PHP (pages and code), C, Kotlin, JavaScript and Solidity, with and without `--no-syntax`. 12,000 and 24,000 of them were run with new and old, 30,000 with all three. Losses were reduced and grouped by cause. The X-1 and X-2 examples were checked with `gcc -fsyntax-only`, `javac` or by running `php`; X-5 and X-6 with `node --check`.
- CBOM: 17,680 keys (34 names and sizes, 8 material types, 32 kinds of `algorithmRef`, with and without `bom-ref`) under 12 deny rules and the three packs; `diff --fail-on-new` for 25 pairs and one of 6,000 random key changes; certificates and protocols that refer to such keys (a few by hand); time and memory with up to 100,000 keys.
- MCP: npm 10.9.9, pnpm 10.28.0, bun 1.4.5, uv 0.11.32, in throwaway directories with dummy packages and a dummy registry on 127.0.0.1. About 65,000 random launch lines through the three programs.
- Robustness: 24,000 mutated sources in both modes, 1,500 mutated CBOMs (3,000 runs), about 6,000 mutated MCP lines in five report formats plus AIBOM and feed.

## Verdicts

| file | verdict | sha256 |
|---|---|---|
| `crates/aegisq-discovery/src/source/lexical.rs` | changes requested (X-1, X-2) | `e372a91fea12d048d8019544a65190e37f8e14df2bbd3203f39b0ae3ded70326` |
| `crates/aegisq-report/src/cbom_in.rs` | approve the change; X-7 is a known limit (the file was read in part) | `9e96659f7774861cd37122d5385c5393be7ed8c6aec3de77ddb9839c8d43cd83` |
| `crates/aegisq-discovery/src/ai/mcp.rs` | changes requested (X-3, X-4, both older than this change) | `d041a5804cd0c6c2783d799241971b8d56036fe82abd0b6c3c4579400fb0921c` |

## Findings

### X-1: a second `/*` in a wrapped comment loses the call. Medium/high, NEW, list A

`lexical.rs` 1306–1317 (`open_comment`).

```c
const void *x = EVP_md5 /* see /*
 note */ ();
```

| input | new | old | older |
|---|---|---|---|
| C, above, both modes | nothing, "complete" | MD5 line 2 | MD5 line 2 |
| PHP `$h = md5 /* as in src/*.php⏎  */ ($x);`, both modes | nothing, "complete" | MD5 line 3 | MD5 line 3 |
| Java `Cipher /* src/*.java⏎ */ .getInstance("DES")`, `--no-syntax` | nothing | DES | DES |
| C# `MD5.Create /* as in src/*.cs⏎ */ ()`, `--no-syntax` | nothing | MD5 | MD5 |

The C (with a warning), PHP and Java inputs are valid; there was no C# compiler to check that one. A path with `/*.php` in a comment is ordinary text. Java and C# are found in the default mode.

Cause: the question is asked of the last `/*` of the line. That one is inside the comment, so `in_text` is true and the comment counts as not open.
Fix: walk the line once with `quoted(…, comments)` and ask whether it ends inside a block comment; or ask about the first `/*` that is not closed.

### X-2: a PHP comment that names an opening tag and a call ends too early. Medium, NEW against old (older misses it too), list A

`lexical.rs` 77–121 (`in_page`, `comment_end`).

```php
$h = hash( //see <?php foo();
 'md5', $x);
```

New: nothing, "complete". Old: MD5 line 4 of the file. Older: nothing. Both modes. PHP runs it and prints an MD5. The same with `#<?php foo();`, `md5 //<?= foo()⏎ ($x)` and `openssl_encrypt($a, //not "<?php echo(1)"⏎ 'des-ede3-cbc', $k)`. With a space after `//` or `#` it is found.

Cause: no space after the sign makes `of_page` true, `in_page` has no answer when the line ends like code, and then any call after the tag ends the comment.
Fix: where the comment is inside an open bracket of code on its line, or a known callee stands before it, take it as code. If a page cannot be told from code, read the line both ways: a duplicate is better than a loss.

### X-3: `npx good@.evil` passes as the approved package. Medium/high, older (all three), list A

`mcp.rs` 1621–1645 (`npm_spec`). Policy: `approved_mcp_servers = ["good"]` and a deny rule for `approved = false`.

| line | all three programs | npm 10.9.9 |
|---|---|---|
| `npx -y good@.`, `npx -y good@.evil`, `npm exec -y good@.evil`, `npx -y -p good@.evil good` | package `good`, approved | runs the local directory |
| `npx -y good@evil.tar-gz`, `npx -y good@evil.tar_gz` | package `good`, approved | runs the local archive |

`good@evil.tgz` is refused correctly. The lines are not shown as pinned.

Cause: npm takes a version that starts with `.`, or that ends in `tgz`, `tar` or `tar` + any character + `gz`, as a file. `npm_spec` only knows `.tgz`, `.tar.gz` and `.tar`.
Fix: accept as a version only a semver range or a tag of `[A-Za-z0-9][A-Za-z0-9-]*` and similar; refuse a leading `.` and `tar.gz` with any character for the dot.

### X-4: `uvx good@1.2.3+a.` passes as approved and pinned. Medium/high, older (all three), list A

`mcp.rs` 1986–1992 (`exact_pep440`), used at 1783 and 1795.

| line | all three programs | uv 0.11.32 |
|---|---|---|
| `uvx good@1.2.3+a.`, `uvx good@1.2.3+a..b`, `uvx good@1.2.3.dev1+.` | approved, `pinned: true` | runs the local directory of that name |
| `uvx good@99999999999999999999999`, `uvx good@1.0a99999999999999999999` | approved, `pinned: true` | runs the local directory of that name |
| `uvx --from good@1.2.3+a. good` | approved, `pinned: true` | runs the local directory of that name |

`uv tool run good@1.2.3+a.` gets the same answer from the three programs; the real tool was run as `uvx`.

Cause: the expression accepts a local label with empty parts and numbers of any length. uv does not read these as a version and falls back to a path.
Fix: label `[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*`, and every number outside the label must fit `u64`.

### X-5: `//` in a regular expression after `*/` cuts the line. Low, NEW, list B

`lexical.rs` 1461–1465 (`joined`). JavaScript, `--no-syntax` only:

```js
foo( /* a
 */ s.replace(/\//g, "_"), crypto.createHash(
 "md5"));
```

New: nothing. Old and older: MD5. The default mode finds it in all three.
Cause: the rest after `*/` now goes through `without_tail`, which takes the `//` of the expression as a comment.
Fix: use the reader of regular expressions there too.

### X-6: a class with `/*` in some regular expressions. Low, NEW against old (older misses it too), list B

`lexical.rs` 1308–1312 (`in_class`). JavaScript, `--no-syntax` only:

```js
foo(/ [/*]/);
const h = crypto.createHash //x
 ("md5");
```

New: nothing. Old: MD5. Older: nothing. The same for an expression with `;` or a quote before the class. The default mode finds it.
Cause: such an expression is not taken as one, so `/*` opens a comment.
Fix: decide by what stands before the first `/` (operator, `(`, `,`), not by what is in the expression.

### X-7: a quantum-safe own name is dropped without a word. Medium, older (all three), list B

`cbom_in.rs`, `own_algorithm_of_key`. A public key `ML-KEM-512` with `algorithmRef` to a library component, or to itself, under `cnsa-2.0.toml --as-of 2036-01-02`: exit 0, no violation, no warning about the key, in all three programs. Without the `algorithmRef` the pack reports `cnsa2-ml-kem-1024-only`. The same for `ML-DSA-44`, `SLH-DSA-SHA2-128s` and `X25519MLKEM768`, and for certificates and protocols that refer to the key. `diff --fail-on-new info` from `ML-KEM-1024` to `ML-KEM-512` on such a key also exits 0. A reference to nothing, or an empty one, does make the report incomplete (exit 1).

`docs/STABILITY.md` says that such a name is left out, so this is a stated limit. It should be put right all the same: the packs have rules for exactly these names.
Fix: keep the own name as a second finding with status `unknown`, or at least give a warning with the number of names left out.

### X-8: time for keys with a size and many names. Low, older, list B

- 20,000 keys with a size that refer to one component with about 42 algorithm names (5 MiB): 21 s new, 22 s old, 28 s older, 139 MiB. About 1 ms a key.
- 5,000 keys that carry the many names themselves (2 MiB): 6.5 s new, 6.6 s old, 0.3 s older.
- Keys without `bom-ref`: up to 5 times slower than old (2,000 keys with 50 places each: 4.3 s against 0.9 s), because each is worked out again for each use.

The time should grow with the number of keys, by the code; it was not measured at a second size. Memory is as in old, except about 25 MiB more for 20,000 plain keys without `bom-ref`. Fix: remember `named` and `with_size` by (name, size).

### X-9: a blank line between the parts of a call. Low, older (all three), list B

`EVP_md5⏎⏎()` in C, `MessageDigest⏎⏎.getInstance("MD5")` in Kotlin, `sha1/*⏎⏎*/($x)` in PHP: missed by all three where no bracket is open. A few generated programs are found by old or older only by a wrong count of brackets.

### X-10: an approved package with another command. Low, older (all three), list B

`uvx --from good@1.2.3 ls`, `npx -p good@1.0.0 -y ls` and `bunx -p good@1.0.0 ls` are approved and pinned, while the tools run `ls` from the PATH. The report has a note about the command name, and the policy does not use it.
Fix: count a command that is not the package's name as not approved, or let a rule ask for the note.

## Checked without a finding

- No MCP line that old refused and new passes, and none that became pinned, in about 65,000. New is stricter: `good@%31` and versions with a space are refused now.
- Flags after the package (`npx`, `bunx`, `pnpm dlx`): the real tools hand them to the program, as AegisQ reads it. `npm exec` with flags after the package is refused, which is right. Every `uv run` form tried is refused.
- CBOM: under the packs, the rules that hit in old and not in new are all on keys without `bom-ref`, whose size now counts; in the six such key forms compared one by one, a stricter "weaker key" rule hits in its place. A finding of status `unknown` beside a key without `bom-ref` and without `algorithmRef` is gone, and the key's own finding is there. In the random `diff`, every change to a worse status was flagged by new, except from quantum-safe to hybrid names under X-7. No new false alarm seen.
- PHP pages (`image/*`, `*/*`, `it's`, `$5, #`, CSS colours): the calls are found by all three.
- Lexical time: 17 hostile files of 0.9 MB, at most 0.6 s.
- No panic. No control or direction characters in any output. No secret in an output, except a word that stands in the place of the package name, which cannot be told from one.

## Not checked

- pipx (not installed) and yarn dlx (yarn 1 has none): only AegisQ's reading. pip refuses `good@1.2.3`, so the "pinned" of `pipx run good@1.2.3` is not confirmed.
- `cbom_in.rs` and `mcp.rs` outside the lines above; container launch lines; Windows.
- Kotlin and C# examples with a compiler; Ruby, Go, Rust and Python sources in the generator.
- CBOMs from other tools, and OIDs or curves on keys beyond the names listed.
