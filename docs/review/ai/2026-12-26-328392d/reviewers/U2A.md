# U2A: source analysis in `crates/aegisq-discovery/src` (syntax analysis, line rules, guard for each file)

> AI review, one reviewer of several. No human reviewed anything recorded here. Reviewer and author are AI models, possibly of the same family, and can share blind spots. A clean result is not proof of security. Where reviewers differ, the summary of the lead decides.

This is an AI review. Candidate 328392d; "old" and "new" are the two built programs. Paths are below `crates/aegisq-discovery/src`.
"Silent" means: no finding, no runtime selection, coverage complete, exit 0 with `--fail-on low`.

## Read

| File | SHA-256 | Read |
|---|---|---|
| ast/mod.rs | 76648ccd3a96fd1c7b11a9e9b16b17b49df858e89a539d105c81a2ca6b4f1416 | all code (lines 1-1760), not the tests |
| ast/process.rs | 2947d0f7107269c0782c41c6a089586deacb4acddceebcc3a237bb29652d1abf | whole change and what it touches |
| ast/typescript.rs | fad70cd34821262edac53e69d67ea7d8ceb13bc1bf1960c480efd270812a1f60 | the change (two rules) |
| ast/wrappers.rs | c8088f99dcc46ae1357fa176a25be6355a067ef7dfe679587102275676775ef8 | the change and lines 440-935 |
| source.rs | 98c6ea78d971866dd2b19303230c391bcada85c2debad6e617c01b924561770e | whole change, lines 920-1835 |
| source/imports.rs | 2feda88fae2e84bad031af66cae42c8547f16bee26d31c15fc1958d7e194efd4 | whole change and what it touches |
| source/dynamic.rs | 48cc56cd8f86044ab5f906563690320ff3e5bbcc0687ed86f27cd10cab1934ed | whole change and what it touches |
| source/lexical.rs | 1e18949472df7d4d700561e4a7e85efd8e87a798e49313672de092a2843648e4 | whole change, lines 1100-1330 |
| lib.rs | afbcc43315571e21cb52697245db90b14e00c45bdc5c49b874fba8574660dd3f | whole change, the guards, the scan loop, text decoding |
| protocols.rs | 48d0e8a4f209e1c2b0b02b13ab1553d7bc3f995ae134846d776b58cab9d2d51c | whole change |

## Phase 1 findings

### U2A-1, medium, NEW (a regression): joined lines are glued without a space, and a weak call is lost
Place: `source/lexical.rs:1300` (`out.text.push_str(next)` in `joined`), used at `source.rs` in `scan_source_full`. List A.

While a round bracket is open, a file without a syntax tree (Kotlin, Scala, PHP, Ruby, C) now has its lines joined, with nothing between them. In languages without `;` the last word of one line and the first of the next become one word, and a rule that begins at a word boundary, or an alias, no longer matches.

`a.kt`:
```kotlin
executor.submit(Runnable {
    val body = input
    DigestUtils
        .md5Hex(body)
})
```
`aegisq scan DIR --fail-on low`
- Old: MD5 at line 3, exit 1.
- New: nothing, "Coverage: complete", "Gate: passed for the declared scope", exit 0. The joined text has `inputDigestUtils.md5Hex(body)`.
- Expected: as old.

Also lost, found by old: an alias (`import java.security.MessageDigest as M`, then `M` / `.getInstance("MD5")` in the same place).
Silent in both versions, though new finds them outside a bracket: `KeyFactory.getInstance(` / `"DSA")` after `val body = input` (Kotlin); `new SecretKeySpec(k,` / `"DES")` after `val a = b` (Scala); `OpenSSL::PKey.generate_key(` / `"DSA")` after `a = b` (Ruby, in `foo(lambda do … end)`).

Tried to refute: with `;` after `input`, or with a lambda outside the brackets (`submit { … }`), new finds it. So the cause is the missing space, not the rule. `MessageDigest` / `.getInstance("MD5")` without an alias is still found, because its rule has no word boundary.
Fix: put a space between two parts when both sides are word characters, and keep `parts` in step. Test: each multi-line test once more inside `f(x, {` after a line `val a = b`.

### U2A-2, medium, older, but a rule stated new here is false: a call that crosses the end of a chain of 16 lines is silent
Place: `source.rs`, `scan_source_full`: `(idx >= chain_end).then(…)` with `chain_end = idx + j.last()`; `JOINED_LINES` in `source/lexical.rs`. Rule: `source/dynamic.rs:19-21`. List A.

In a long bracket the first chain takes 16 lines. Lines in it do not start a chain of their own, so a call that begins before its end and gives its algorithm after it is read by no rule. `dynamic.rs` joins from each line by itself, sees a literal that a rule could read, and makes no record. Its header says that a call whose arguments "are on lines that nothing reads together, has a record: too many are better than too few". That is false here.

`a.php`: `<?php`, `$app->post("/x", function ($r) {`, then 14 times `  $a = 1;`, then
```php
  $c = openssl_encrypt(
    $x,
    "des-ecb",
    $k
  );
});
```
- New, with 14 filler lines: silent, exit 0. With 13 or 15: DES, exit 1. Old: silent for all.
- `openssl_sign(` / `$x,` / `$sig,` / `$k,` / `"md5"`: silent with 12, 13 and 14 lines. The later the algorithm stands, the more places are lost.
- C, `foo(x,` + 14 lines `1,` + `EVP_MD_fetch(` / `NULL,` / `"MD5",` / `NULL));`: silent. Kotlin, with `MessageDigest` / `.getInstance(` / `"MD5"`: silent.

Tried to refute: 0 to 39 filler lines; only the first chain of a bracket has the gap, and two-line calls and names wrapped at the dot are never lost. A route handler or test body in a bracket is ordinary PHP, but the call must stand at one of a few lines, so "low" can be argued. I say medium because the line decides without any sign, and a rule promises a record.
Fix: let a line whose own bracket is still open at the end of the chain start a new one; or give a record when the call goes past the chain and no rule reported it. Test: every offset from 0 to 40.

### U2A-3, low, NEW: any import with a letter outside ASCII makes the whole scan incomplete
Place: `source/imports.rs:230` (`unfollowed`). List A if easy, otherwise B.

`from messung import größe` alone in a repository: old exit 0; new "not every imported name was followed on every line", incomplete, exit 1 with `--fail-on low`. The same for `import größe from './abc.js'`, `import prüfung as p`, Kotlin and C# aliases, Rust `use firma::prüfung;`, Go `import p "firma/prüfung"`. No cryptography is involved. It fails to the safe side, but such a project can never pass without `--allow-incomplete`, which also hides real gaps. A named JavaScript import (`import { größe } from …`) and Java, and Kotlin without an alias, are not counted.
Fix: follow such names (letters by Unicode), or count only when the imported module or name is one that a rule knows.

### U2A-4, low, NEW rule (`php.sign`): a signature with MD5 does not say so
`openssl_sign($d,$s,$k,OPENSSL_ALGO_MD5);` gives only "Signature (key-dependent)", status unknown, priority low, no note. `"md5"` and `OPENSSL_ALGO_SHA1` the same. A gate at `high` passes. Before there was nothing, and `crypto.createSign("md5")` in JavaScript has long been treated the same way, so it is no false claim, only a weak one. The evidence shows the line. List B, or add a finding for the digest.

### U2A-5, info
- `c.constant`: a comment says that a comparison is no use. `a == CALG_MD5` is indeed left out, but `CALG_MD5 == a`, `strcmp(n, BCRYPT_MD5_ALGORITHM)` and an enum that defines `GCRY_MD_MD5 = 1` are reported. List B.
- False claims by a name used otherwise, all contrived: a parameter called `md5` in a file that imports npm `md5`; a Go package for ML-DSA imported as `dsa` gives DSA. List B.
- Silent in both versions, coverage only: `new javax.crypto.spec.SecretKeySpec(k,"DES")` and other fully qualified Java constructors; `import { md5 } from "js-md5"`. List B.
- `protocols.rs`: `a { proposals = default }` and `server { ike = off; }` on one line now count as settings that were not analysed. Safe side. List B.
- A UTF-16LE file whose first character after the mark is NUL is now read as UTF-32 and is silent; old found MD5 in it. Contrived. List B.
- A literal of about 2000 characters as an algorithm name has neither finding nor record; old had a record. No real name is so long. List B.
- `lib.rs`: `fuzz::` is public, hidden in the documentation and behind no feature. `with_panics` is used only there; no command reaches it.

## Verdict

| File | Verdict | Reason |
|---|---|---|
| ast/mod.rs | approved | the limits hold, PB-2 and PB-9 are dealt with |
| ast/process.rs | approved | |
| ast/typescript.rs | approved | |
| ast/wrappers.rs | approved | |
| source.rs | **changes requested** | U2A-2 |
| source/lexical.rs | **changes requested** | U2A-1 |
| source/dynamic.rs | **changes requested** | its stated rule is false (U2A-2); mending `source.rs` is enough |
| source/imports.rs | approved | U2A-3 is low |
| lib.rs | approved | |
| protocols.rs | approved | |

## Phase 2: old findings

Each original input was run on old and new; "variation" is an input of mine. By reading only where stated.

| ID | Result | Original | Variation |
|---|---|---|---|
| U2A-1 = U2X-1 | fixed | `hashlib.new(name="md5", data=b"x")`: MD5 | `from hashlib import new`, a constant, `name=` last, over two lines: MD5; with `--no-syntax` a record |
| U2A-2 | fixed | `hash_name="md5"` last: PBKDF2-HMAC-MD5; `digest({name:"SHA-1"})`: SHA-1 | `digest({ "name": 'sha-1' })`: a record, not silent |
| U2A-3, PB-9 | fixed, by reading | `size` and `noted` are compared with `most` in both branches before the subtraction | not run |
| U2A-4 | fixed | one-line `swanctl.conf`: counted as not analysed, incomplete | nested `children { b { esp_proposals … } }`: the same |
| U2A-5, U2X-6 | fixed for those I ran | Ruby without brackets, `import *`, `file_digest`, `newkeys(1024)`, `crypto-js/md5`, `SecretKeySpec`, `MD5Digest`, `DESKeySpec`, `MD5(`, `hash_pbkdf2`, `Rc4::new`, `<Md5 as Digest>`, qualified C# name: all found | `OpenSSL::Digest.new :MD5`, `%q(MD5)`: records; fully qualified Java constructors still silent (U2A-5 above) |
| U2X-2 | fixed | UTF-8 mark before the import, Python, Kotlin, C#, Rust; form feed in Go: found | two marks; form feed before Python lines: found |
| U2X-3 | fixed | `/* don't */` before the literal, Java, JavaScript, C#: found | `// it's` and `# it's` with the literal on the next line; `/* it's ( */` in Kotlin: found |
| U2X-4 | **partly** | Kotlin, PHP, Ruby and C over several lines: found | the same calls inside a longer bracket: silent in some places (U2A-1, U2A-2) |
| U2X-5 | fixed | Ruby HMAC, `generate_key`, `hkdfSync`: found | `crypto.hkdf("md5", …)`: HKDF-MD5 |
| U2X-7 | fixed | RSA-1024 is reported (RSA-4096 as well) | `{"modulusLength": 1024, ...o}`: RSA, size unknown |
| PB-1 | fixed | 442 bytes: 0.11 s, 38 MB, exit 0 | 200 arguments in JavaScript, 60 in Java, 3000 in Python (48 KB): at most 0.13 s, 39 MB |
| PB-2 | fixed, by reading | `fits` now asks that each value is in the call, and bounds values, names, constants, functions and shadows | not run, see "Not checked" |
| PB-4 | fixed | no `/proc` (own mount namespace): the scan runs, MD5 found by line rules, 1 fallback, incomplete, exit 1 | `--kms-export` alone: not run |
| PB-5, PB-6 | not looked at again | info | |
| PB-7 | fixed, by reading | after 8 answers in a row that are too late the parser is no longer asked, and each file counts as a fallback | not run |
| PB-8 | fixed on Linux, by reading | `/proc/self/exe` is started | not run |
| LEAD-1 | fixed | UTF-32LE with a mark: MD5; alias of 5000 characters: incomplete, file named | UTF-32BE; the same alias in Kotlin |

PB-3 is about the probe and not in my scope.

## Checked and found sound

- **Time.** About 75 repeated units in ten languages at 200 KB, as one long line and as many lines, and 25 at three sizes (100 to 400 or 200 to 800 KB), old against new. Growth is linear or less. The new rules cost up to about 12 times the old time on text made for them (`OpenSSL::HMAC.new a, b;` 0.07 to 0.34 s at 200 KB; `hash(\n` 0.11 to 1.33 s at 800 KB, the slowest of all). Mixtures: 1000 imports and tens of thousands of calls on one line 0.6 s; 10000 constants in one call 0.25 s.
- **Memory.** At most 181 MB (Go, `dsa.Sign(`, 400 KB; old 147 MB). The `call_evidence` blow-up is gone.
- **Regressions.** 7200 generated files in six languages with a grammar, old against new: about 1300 findings more for each 2400 files. About 125 (file, line, name) entries of old are gone for each 2400 files, nearly all with another finding or record on the same line; I did not go through those one by one. In the third batch I read all four places that had become empty: one call site whose algorithms are still reported at the wrapper, and three records for the 2000-character literal above. The nine empty places of the other two batches, records only, I listed but did not read. Kotlin, Scala, PHP, Ruby and C were not in this test.
- **`fits`.** No honest analysis was refused: 0 fallbacks in those 7200 files, with names of 200 characters, letters outside ASCII, literals of 700 and 1990 characters, constants used many times, and wrappers. In 21 hand-made cases the one fallback was in old too (time).
- **Key sizes.** `generate_private_key(65537, 1024)`, `1024*4`, a size behind a comment with another number, a nested call with its own size: right, or "size unknown".
- **`Rfc2898DeriveBytes`.** With a named hash that hash is reported; without one, PBKDF2 with a note about the default.
- **Guard (by reading).** Opening, reading, analysis, suppression, reporting, KMS exports, archive members and helper following are guarded. A fault puts the counts back, adds one unreadable file, which makes the scan incomplete, and gives a fixed text without the panic message. Not guarded, and very small: `session.report` after helpers and after KMS exports. Memory that runs out and a stack overflow are not caught, as the comment says.
- Comments, line continuation, keyword arguments, CR-only text, strings with brackets, PHP between HTML, several calls on one line: found or recorded, no double findings.

## Not checked

- The unit tests: `cargo test --offline` stopped because `fastrand` 2.5.0 is not on this machine. So nothing that needs a private function was run: a false answer of the parser process, a forced panic.
- Real source trees, old against new. Windows and macOS. Tests in the files. The parts of `source.rs`, `imports.rs`, `lexical.rs` and `lib.rs` not named above.
- Vue, Svelte and HTML files have no rules; the scope statement says so in general terms. Notebooks were not tried.

## Doubts

- U2A-2 can be called low: few lines are hit. U2A-1 cannot, as old found the call and the gate now passes.
- Which of U2A-1's forms is common depends on the style: Kotlin mostly writes the lambda outside the brackets.
