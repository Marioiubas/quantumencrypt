# Adversary X: attempts to break new (97dccee2a2c9) against old (22909f2) and base (b6f67ba)

> AI review. No human reviewed anything recorded here.

Short names: L = `crates/aegisq-discovery/src/source/lexical.rs`, C = `.../source/code.rs`, M = `.../ai/mcp.rs`, B = `crates/aegisq-report/src/cbom_in.rs`. "Old fault" = the same in old and base.
Command unless stated: `aegisq scan DIR --format json`. "A" = change the code before a long fuzz campaign, "B" = known-limit list.

## Findings, most serious first

### P1 high, NEW, list A: one line of many comments takes quadratic time (all languages of `Comments::strip`)
- L:1048 `is_label`: `!rest.contains('"') && is_text_directive(..)`. The search for a quote runs to the end of the line for each comment, in every language, though the rule concerns C# only.
- Input: `python3 -c "print('/**/ '*400000)" > a.c` (2 MB, under the 2 MiB cap; PHP the same).

| comments | 25k | 50k | 100k | 200k | 400k |
|---|---|---|---|---|---|
| new, s | 0.20 | 0.54 | 2.13 | 8.4 | **35.4** |
| old, s | 0.009 | 0.012 | 0.018 | 0.028 | 0.052 |

- rc 0 in both. A debugger stack stood in memchr below `Comments::strip`. Fix: test `is_text_directive` first.

### P2 high, NEW, list A: unclosed Ruby `%q(` takes quadratic time
- L:732 `percent_end`, called at L:624, reads to the end of the line for every literal that does not close; unlike quotes it keeps no `dead` entry.
- Input: `python3 -c "print('%q('*200000)" > a.rb` (600 KB): 25k 1.0 s, 50k 3.9, 100k 15.3, 200k **61.7 s**; old 0.05-0.06 s for each. Also `%q(\` + newline repeated to 1 MB: over 60 s against 0.72 s.
- Fix: remember per delimiter up to where it does not close.

### P3 high, NEW, list A: a run of `$@` in C# takes quadratic time
- L:673 counts the whole run of `@`/`$` from each of its characters, then goes on by one.
- Input: `python3 -c "print('\$@'*N)" > a.cs`, `--no-syntax`: N=25k 0.87 s, 50k 3.2, 100k **13.1 s**; old 0.05-0.06 s.
- In default mode N=400k takes 0.8 s, but N=500k (1 MB, no newline) did not end in 60 s (rc 124 from `timeout`); old 0.96 s. I did not trace why default mode switches between these sizes.
- Fix: skip the whole run when no quote follows.

### M1 high, old fault, list A: `npx --bun` / `npx --no` hides which package runs ("pinned", approved)
- M:1425 lists `--no` and `--bun` as flags without a value. For npx (npm 10.9.9) they are not: it takes the next word as their value and goes on reading npx flags behind the package.
- `npx -y --bun good@1.0.0 --package=./evilb x` -> real run prints `RAN local evilb x`.
- `npx --no good@1.0.0 --yes --package=./evilb x` -> `RAN local evilb x`.
- new, old and base alike: package `good`, version 1.0.0, `pinned: true`, no note; a policy that denies all servers but `good` reports no violation.
- `--registry=URL` in that place is also taken by npx, but there AegisQ's address note made the approval fail.
- Fix: `--bun` only for `bunx`/`bun x`; `--no` as a flag that makes the package unknown.

### M2 medium, old fault, list A: `uvx --python` with a name that is a local directory
- M:1763, the regex accepts any digits after an optional `python`, and `python` alone. uv reads what is no version request, and `python` too, as a path or program name if one exists in the working directory.
- With an executable at `./<value>/bin/python3`, `uvx --python V good@1.0.0` printed `RAN evil-python` for V = `python`, `python33333`, `99999`, `9.9.9.9`, `1.2.3.4.5`, `python3.13.13.13`, `python-3`, `3.13,<4`. AegisQ: approved, `pinned: true`, no notes, in all three versions. (`./python` is refused.)
- Without that directory the package runs normally, so it needs control of the working directory. A `cwd` is documented as "note only"; but the note "chosen by a path, a name or a variable" exists for just this case and is missing.
- Fix: accept `3`, `3.N`, `3.N.N` with a known implementation prefix; everything else gets the note. `python` alone too.

### C1 medium, old fault, list A: a reference to a library makes a `cnsa-2.0` violation vanish
- B:926-930 returns `None` when the key's name is not exactly recognised, although the policy reads the same name in the key's finding when there is no reference.
- Input `k.json`; with the `algorithmRef` member removed the same key is a violation:
```json
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
 {"type":"library","name":"openssl","bom-ref":"a0"},
 {"type":"cryptographic-asset","bom-ref":"k0","name":"server-ML-KEM-512","cryptoProperties":{"assetType":"related-crypto-material",
  "relatedCryptoMaterialProperties":{"type":"public-key","algorithmRef":"a0"}}}]}
```
- `aegisq policy check --policy examples/policies/cnsa-2.0.toml --as-of 2032-01-01 k.json`

| | without algorithmRef | ref to library | ref to ML-KEM-1024 |
|---|---|---|---|
| new, old | rc 1, `cnsa2-ml-kem-1024-only` | **rc 0, passed** | **rc 0, passed** |
| base | rc 0 | rc 0 | rc 0 |

- The same for `foo-ML-DSA-44-key`, `ML-KEM-512 (server)`, `my ML-KEM-512 key`, `ML-KEM-512 public key`. `ML-KEM-512`, `ML-KEM-512-key` and all RSA/DSA names keep their violation in new (the change does what it says for exact names). A reference to nothing also has no violation, but fails as incomplete (rc 1).
- Fix: where the name is not recognised but names an algorithm as the policy reads it, keep the `unknown` second finding.

### S1 medium, old fault, list A: Java text block that starts with an unclosed `/*` hides code (default mode)
```java
class A1 { void m() throws Exception {
String s = """
 /* a
 """;
Object v = java.security.KeyPairGenerator.getInstance("RSA");
Object w = java.security.MessageDigest.getInstance("MD5");
}
/* end */ }
```
- Compiles. new, old, base: 0 findings, "Coverage: complete", `--fail-on low` "Gate: passed", rc 0. `--no-syntax` finds both.
- Cause: the Java grammar takes the text for a comment, and with a tree the second reading uses only the tree's texts. Fix: as already done for C# titles, or use the lexer's reading too where the two disagree.

### S7 low, old fault, list B (refutes the claim as worded): Ruby `#{...}` at the start of a line in a string or heredoc
```ruby
s = <<~TXT
  #{Digest::MD5.hexdigest(x)}
TXT
```
- 0 findings in new, old, base, both modes; the gate says complete. `  etag #{Digest::MD5.hexdigest(x)}` on that line is found. Also in `"..."` and `%Q(...)` over several lines, with `OpenSSL::PKey::RSA.new(1024)`, and in `# etag #{...}`. PHP's equivalent is found by new.
- This is ordinary Ruby, so I would fix it early: a line that starts with `#{` is no comment.

### S2-S6, S8 low, list B. Well-formed files whose call is missed
- **S2** old fault, Python, default mode only: `v = hashlib.\` / `  new(` / ` "md5", b"x")` (three lines). `--no-syntax` finds it.
- **S3** C `joined`/L:611 `nested`; missed in all three versions. Block comments are nested for the whole JVM group, but Groovy and Java do not nest them:
```groovy
/* sources in src/*.groovy */
def v = java.security.MessageDigest

  .getInstance("MD5")
def accept = "text/html, */*"
```
  Without the `*.` glob in the comment new finds it. Java the same with `--no-syntax`. Fix: nest for Kotlin and Scala only.
- **S4** L:605 `line_end` tests for `\` directly before `\n`, so not in CRLF files. This C file is found (MD5, line 5) with LF and missed with CRLF by new; old and base miss both:
```c
#include <openssl/evp.h>
const char *types = "text/html, \
image/*";
const void *f(void) {
  return EVP_md5 // the old one

    ();
}
const char *all = "*/*";
```
- **S5** C:130 skips `#` lines only when a bracket is open: `return EVP_md5` / `#ifdef OLD` / `#endif` / `    ();` is missed in all three. Nearly all C misses of the generator were this.
- **S6** Ruby: a heredoc or `=begin` text with an unbalanced `('` before a wrapped call written `new (1024)`; `new(1024)` is found. Missed in all three.
- **S8** C#: `$@"` or `$"""` text with a line `#error {MD5.Create()}` (also `#region`, `#pragma`): missed in all three, both modes. Very rare.

### Info
- **F1** NEW false positives without a tree: text in a multi-line string that starts with `//` or `#` is now read, e.g. Kotlin `"""\n  // not MessageDigest.getInstance("MD2")\n"""`. Old skipped it by accident; it is also why new finds `// ${MessageDigest.getInstance("MD5")}` there. Consistent with how strings are treated otherwise.
- **C2** NEW extra `unknown` findings: a key `ML-KEM-768` with a reference to `Kyber768` or to `X25519MLKEM768` gets one, so `diff --fail-on-new low` rises from info to low. Documented in STABILITY.md (A-2). Proper pairs (`ML-KEM-768` to `ML-KEM`, `ML-DSA` to `ML-DSA-65`, `SPHINCS+` to `SLH-DSA`, ...) give none.
- **M3** old: `pipx run good` runs a file named `good` in the working directory; approved, but not called pinned. `good==1.0.0` and `good@1.0.0` ran the registry's package.

## What was run

**1. Source reading.** Own generator (php, c, java, cs, js, go, rs, kt, rb, py), calls wrapped and surrounded by comments, strings and page text: 1 200 + 18 000 + 24 000 files, three versions, two modes, against ground truth. 51 files of the first set were not well-formed and left out; in the later sets only the files with misses were validated. Kotlin and C# were not checked by a compiler.
- **No true call that old found was lost by new.** What old had and new has not were calls inside comments, or the unsized RSA finding replaced by RSA-1024.
- Misses, new against old: Kotlin 0/476, PHP 0/223 (of 3 000 each), C 27/151, Ruby 2/6. No duplicates in well-formed files.
- 220 C, Java, JS and Ruby findings of one set are not on the call's first line (`crypto.` / `createHash(` gives the second line); identical in old. In 3 C files only decoys were reported, not the call.
- 42 hand-made PHP page environments: new missed none. About 60 more hand-made cases.
- 12 000 mutated files: 17 findings of old gone, all in C#. I looked at the 5 files with most of them; those stood inside comments or in broken strings.

**2. Panics and time.** 12 000 files changed at random (delimiters, bytes, invalid UTF-8, NUL, CR/CRLF, splices, wrong extensions) in new and old, both modes: no panic, rc 0, the same number of warnings, new at most 0.2 s slower per 4 000 files. About 80 repeated patterns at about 1 MB: apart from P1-P3 linear, new under 3 times old where the time is notable (largest: Python line-end backslashes with `--no-syntax`, 1.47 s against 0.59 s). Memory of the two is alike.

**3. Launch lines.** npm 10.9.9, uvx 0.11.32, bun 1.4.5, pnpm 10.28.0, pipx 1.22.0 against a local fake registry, with directories, files and archives planted under the names used.
- 30 000 random npm specs: new approves 5 330, old 20 342; nothing that old refused is accepted by new. 1 474 approved lines were really run (npx, bunx, pnpm dlx): none ran a planted package.
- 1 500 random orders of flags (796 approved and run): `--bun`/`--no` (M1) were the only cause of another package running.
- 179 uvx lines (123 approved): only `--python` (M2). Specs with `@`, `==`, `--from`, `--with` were right.

**4. CBOM.** 32 832 keys (36 names, 4 types, 12 sizes, 19 kinds of reference), with a policy of one rule per family, status and some names, with `cnsa-2.0` (2032) and with `nist-ir-8547` (2036 and today).
- **No violation of old is missing in new.** Against base only 672 hits of a rule on `status = unknown` are gone, for keys without a reference.
- `diff`, 9 000 keys, from an empty and from a changed CBOM: the highest new priority is never lower than in old. Against base it is lower for 21 and 58 keys; those I saw were info for low on safe keys, and RSA keys whose name had already given the same critical finding in the earlier CBOM (new and old: resolved only, rc 0; base: new and resolved, rc 1).
- Waivers by family, algorithm and status (9 rules, about 2 700 keys): new waives nothing that old did not; it covers less.
- Duplicate `bom-ref`s are refused (new: rc 2).

## Not read or checked
- C parsers inside the grammars; Solidity, Scala and Groovy beyond single cases; yarn dlx, docker/podman and `cmd /c` launch lines; Windows.
- Certificates with a key reference and packs other than the two named (target 4); `imports.rs`; anything outside the four targets.
- The code was not built or instrumented; no coverage was measured. Product code, S/new, S/old and S/base were not changed.
