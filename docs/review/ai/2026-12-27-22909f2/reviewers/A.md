# Reviewer A: `cbom_in.rs`, `ai/mcp.rs`, `source/lexical.rs` at 22909f2

> AI review. No human reviewed anything recorded here.

## Read

At commit 22909f2, starting from the diff to 51814f5 (tests included):

- `crates/aegisq-report/src/cbom_in.rs`: 1-2120 (whole).
- `crates/aegisq-discovery/src/source/lexical.rs`: 1-1745 (whole).
- `crates/aegisq-discovery/src/ai/mcp.rs`: 1000-2960. **Not read: 1-999 and 2961-4281** (first part, most tests), except for the lines in the diff.
- Callers: parts of `source.rs` 1626-1845, `source/dynamic.rs` 465-510, `source/imports.rs` 463-496, `aegisq-policy/src/risk.rs` 117-140; the three packs; parts of `docs/POLICY.md`, `docs/SECURITY_ASSUMPTIONS.md` and `CHANGELOG.md`.

## Ran

Three different programs (SHA-256 of `aegisq`): new 22909f2 `071aa31e…`, old 51814f5 `e0fe53c4…`, older 6edadcd `38163db8…`.

- Real npm 10.9.9 (`npx`, `npm exec`), bun 1.4.5, pnpm 10.28.0 and uv 0.11.32, only with own dummy packages, an own registry on 127.0.0.1 or none.
- CBOM: 20 kinds of key × 15 reference targets × 4 material types × 3 users (none, certificate, protocol), each against a deny rule and `cnsa-2.0`; 19 pairs strong → weak with `diff --fail-on-new info --allow-incomplete`; 30 name/reference pairs for false alarms; CBOMs of AegisQ itself; large inputs.
- Lines: about 30 000 small random files in nine languages, all three programs; for 3000 PHP files the true calls came from PHP's own tokenizer; 15 inputs of about 1 MB for time.

## Verdicts

| File | Verdict | sha256 |
|---|---|---|
| `crates/aegisq-report/src/cbom_in.rs` | changes requested (A-2, A-3) | `9e96659f7774861cd37122d5385c5393be7ed8c6aec3de77ddb9839c8d43cd83` |
| `crates/aegisq-discovery/src/ai/mcp.rs` | changes requested (A-1) | `d041a5804cd0c6c2783d799241971b8d56036fe82abd0b6c3c4579400fb0921c` |
| `crates/aegisq-discovery/src/source/lexical.rs` | changes requested (A-4, A-5, A-6) | `e372a91fea12d048d8019544a65190e37f8e14df2bbd3203f39b0ae3ded70326` |

The fixes made since 51814f5 work for the inputs they name. No finding of list A is new in 22909f2.

## Findings

### A-1. A local directory or archive passes as an approved, even pinned, npm package

High. Older. **List A.** `ai/mcp.rs:1621-1645` (`npm_spec`), 1400-1412 (`is_path`).

`.mcp.json`: `{"mcpServers":{"a":{"command":"npx","args":["-y","good@1.0.0-x.tar-gz"]}}}`

Policy: `[ai] approved_mcp_servers = ["good"]` and a deny rule `match = { asset = ["mcp-server"], approved = false }`. One harmless source file beside it, so the scan is complete.

| Arguments of `npx -y` | npx really runs | older / old / new say | policy |
|---|---|---|---|
| `good@1.0.0-x.tar-gz` | the archive of that name in the working directory | `good`, `1.0.0-x.tar-gz`, **pinned**, no note | 0 / 0 / 0 |
| `good@.` | the working directory | `good`, not pinned | 0 / 0 / 0 |
| `good@.hid` | the directory `.hid` | `good`, not pinned | 0 / 0 / 0 |
| `good@evil.tar-gz`, `good@evil.tarXgz` | the local archive | `good`, not pinned | not run |
| control: `evil` | registry | `evil` | 1 / 1 / 1 |

`npm exec good@.` gives the same policy result, and scoped names (`@s/good@.`) are reported the same way. With a registry that does have `good`, npx still ran the local thing. `docs/POLICY.md:221` says that an approved package "is known to come from the default registry".

Cause: npm takes what follows the `@` as a file when it starts with `.` (or `~/`, `/`, `C:`), or ends in `.tgz`, `.tar` or `.tar?gz` with **any** character before `gz`. `npm_spec` looks only for `: / @ $ %` in the version and for `.tar.gz` exactly; `is_path` sees only the whole argument. `good.tar-gz` alone is an archive too and is reported as a package `good.tar-gz`.

bunx reads `good@.` and `good@.hid` as `file:` too (it ended in an error here). pnpm asked the registry.

Fix: `Spec::Path` when the version starts with `.` or `~/`, or the argument ends in `.tar`, any character, `gz`. Safer: accept only versions, ranges and tags of a known alphabet that do not start with `.`, and call the rest `Other`.

### A-2. A key named ML-KEM-512, ML-DSA-44 or SLH-DSA-…-128 is not read by its name when its reference leads to no algorithm

Medium. Older. **List A.** `cbom_in.rs:913-933` (`own_algorithm_of_key`, `own.status.is_pq_safe() && … → None`).

```json
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
 {"type":"library","bom-ref":"lib","name":"openssl"},
 {"type":"cryptographic-asset","bom-ref":"k","name":"ML-KEM-512","cryptoProperties":{"assetType":"related-crypto-material",
  "relatedCryptoMaterialProperties":{"type":"public-key","algorithmRef":"lib"}},
  "evidence":{"occurrences":[{"location":"src/a.c"}]}}]}
```

| Check | older / old / new |
|---|---|
| `policy check --policy cnsa-2.0.toml --as-of 2036-01-02` | 0 / 0 / 0 |
| deny rule `algorithm = ["ML-KEM-512*"]` | 0 / 0 / 0 |
| the same key without `algorithmRef`, `cnsa-2.0` | 1 / 1 / 1 |
| `diff --fail-on-new info`, ML-KEM-1024 → ML-KEM-512, reference to the library | 0 / 0 / 0 ("unchanged 1") |
| the same `diff` without `algorithmRef` (new only) | 1 |

- Same with a reference to the key itself, to another key and to an unknown algorithm, and when a certificate or a protocol uses the key.
- With a reference to RSA or ECDSA the deny rule on ML-KEM-512 passes too and `diff` says nothing; the packs still fail for the RSA.
- `CHANGELOG.md:25` says that a key is read by its own name in these cases.

Cause: what is safe by its name is dropped, so that it cannot hide a worse reference. But it is only ever added beside the reference, so it could not hide anything.

Fix: leave the name out only when it says nothing more (no parameter set), and keep it as the second finding otherwise. The status can stay that of the reference.

### A-3. The size of a key with a name of its own is lost when its reference leads to no algorithm

Low to medium. Older. **List A** (same function as A-2). `cbom_in.rs:886-893`, 924.

Key `mykey`, type `public-key`, `size` 2048 in the first and 1024 in the second CBOM:

| Reference | `diff --fail-on-new info --allow-incomplete`, older / old / new |
|---|---|
| none | 1 / 1 / 1 |
| to a library, to itself, to another key, or to nothing | 0 / 0 / 0 |

Without `--allow-incomplete`, a reference to nothing makes the scan incomplete; the one to a library does not. No deny rule can name such a key, so only `diff` is affected. The changelog promises "its own name and size".

Fix: when `algorithmRef` is not known, keep the size as `named_key` does.

### A-4. PHP: a wrapped call is missed when the page text before `<?php` has a quote, an apostrophe or `/*`

Medium. **List A.** `lexical.rs:1421-1515` (`joined`), 1245 (`open_brackets`), 1306 (`open_comment`).

```php
<a href="<?php echo hash(
 'md5', $x); ?>">
```

older / old / new: no finding, `complete: true`, a policy that denies `md5` exits 0 / 0 / 0. Older fault. The same for `<p>it's <?php echo hash(⏎ 'md5', $x); ?></p>`, for `<a href='<?php echo md5 /* id⏎ */ ($x); ?>'>`, and for `openssl_encrypt($a,⏎ 'des-ede3-cbc', $k)` and `mcrypt_encrypt(⏎ MCRYPT_DES, $k)` inside `href="…"`. Without the quote, or with the call on one line, all three find it.

```php
Accept: text/* <?php
// it's weak
$h = hash( /* algorithm
 */ 'md5', $x);
```

older finds MD5 on line 3 (policy exits 1); old and new find nothing (0, `complete: true`). So this form is a regression of 51814f5.

Cause: the line is read as PHP from its first byte, so the quote of the page opens a string, and the `/*` of the page a comment. `docs/SECURITY_ASSUMPTIONS.md:60` names only `#` and `//` as a limit.

Fix: before joining a line of PHP, blank the page text (up to the last `<?` that opens code, and from `?>` to the next `<?`), as `comment_end` already does for `#` and `//`.

### A-5. PHP: `/* <?php … ?> */` at the start of a line hides the code

Medium. Older. **List A.** `lexical.rs:1045` (`Comments::strip`).

`/* <?php echo md5($x); ?> */`: older / old / new: no finding, `complete: true`, policy 0 / 0 / 0. PHP 8.3 runs the call. Also `/*<?php echo md5($x); ?>*/ body{}` and inside `<style>` or `<script>` at a line start; this is how generated CSS and JavaScript is commented out. `<style>/* <?php echo md5($x); ?> */` on one line is found.

Fix: in PHP, a `/*` with a `<?` before its `*/` is of the page: go on at the `<?`, as is done for `//` and `#`.

### A-6. C: after a line `//****`, a line that starts with `*` is taken for a comment

Medium. Older. **List A.** `lexical.rs:1061-1080` (`Comments::track`), used at 1027.

```c
//*****************
int f(const EVP_MD **out) {
  *out = EVP_md5();
  return 1;
}
```

older / old / new: no finding, `complete: true`, policy on `md5` 0 / 0 / 0. With `/*****************/` as the first line all three find it. Go with `--no-syntax` has the same fault.

Cause: in `//***` the search for `/*` finds the second slash; the text before it is then `/`, not `//`, so a block comment counts as open until the next `*/`, however far away.

Fix: look for `//` and `/*` from left to right, whichever comes first.

### A-7. Smaller ones, older but for a few of the last, low, list B (known limits to write down)

- **`npx -p good@1.0.0 evil`** is approved and pinned (0 / 0 / 0) with a note only. The command `evil` came from the project's `node_modules/.bin` in the experiment. `node_modules` in the project decides what `npx good` runs as well, and so does a `package.json` in the working directory that is itself called `good`. I found no text in the docs about this.
- **uvx** runs `evil.tgz`, `.tar`, `.tar.bz2`, `.tar.xz`, `.tbz`, `.txz` from the local directory; they are reported as PyPI packages of that name, not pinned (`mcp.rs:1765`). It passes only if that name is approved.
- **Key named `ECDH`, reference to ECDSA-P256 or X25519**: a deny rule on the family `ecdh` passes (0 / 0 / 0); the packs fail as they should. A test asks for this on purpose.
- **Time for a hostile CBOM**: 45 000 keys with names of 300 characters full of algorithms (22 MB): 47 / 117 / 118 s, 250 MB; 120 000 short keys that refer to one long name (26 MB): 123 / 135 / 143 s, 660 MB, then refused. Linear, about 1 to 3 ms a key; the names of the reference are read again for every key. Caching them per algorithm would remove most of it.
- **Lines only**: an odd number of quotes in a Kotlin raw string (`"""a"b"""`) or in a Ruby regular expression (`/'/`) before a wrapped call on the same line hides the call. For JavaScript this happens only with `--no-syntax`; there and in Kotlin, four of about 16 000 random files lost a call that old had found (`"""a"b"""; /* a */ …` before a wrapped call), and many more gained one.

## Checked without a finding

- CBOM: RSA-1024, DSA-1024, DH-1024, ECDSA-P192, P-256, Ed25519, X25519 and SHA1withRSA as public keys are now caught by a deny rule and `cnsa-2.0` for every target tried, with a certificate and a protocol as user, and in `diff` also without `bom-ref`. No false alarm in 30 pairs that old did not have.
- CBOMs of AegisQ itself (3 trees): written the same by all three, and `policy check` (3 packs) and `diff` give the same bytes.
- One key with 400 000 occurrences: refused at once. 900 000 references of a protocol: 0.3 s. 100 000 keys in a chain: 3 s.
- uvx: `good @ 1.2.3`, `good @1.2.3`, `--with good@1.2.3` are right now. `good@1.2.3`, `good==1.2.3` and `good[x]@1.2.3` come from the index as reported.
- pnpm dlx and bunx never ran something local for the forms of A-1 that are reported as a package.
- Lines: no false finding in any random file. New misses fewer real PHP calls than old (396 against 521 of 1500 deliberately nasty files; most of the rest are A-4, A-5 and the documented `#` and `//`).
- Time: at most 1.7 s for 1.2 MB; no input was worse in new than in old.
- No panic in any run.

## Not checked

- `mcp.rs` 1-999 and 2961-4281; secrets in its output were looked at only in the part read.
- pipx (not installed), yarn, docker and podman were not run. `.tar.zst` and `.tar.lzma` for uv neither.
- `eu-pqc-roadmap` and `nist-ir-8547` were run on CBOMs of AegisQ only, not on the key matrix.
- Secret keys and "other" material: only that nothing got worse; `docs/SECURITY_ASSUMPTIONS.md:101` says they are not compared.
- Swift and Solidity calls in the random files were not recognised by any program in the spelling I used; I did not look into it.
- The project's own test suite and the fuzz targets were not run.
