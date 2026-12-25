# U1A: key material and the masking of secrets

Role: G-SEC unit U1, reviewer A, phases 1 and 2. Commit cfbac69, compared with 98982a7. **This is an AI review.**

| File | SHA-256 | Read | Verdict |
|---|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `0f6b256a49737addc7e77099a91e62726f6e788d3411b4c6e753be1c522ae8a5` | whole code, not its test files | **changes requested** (U1A-2) |
| `crates/aegisq-discovery/src/material/shapes.rs` | `dc7ee9bcf6b6195b118ee5b12e497952d740a501735b925f65fb3156a30d8d9a` | whole | **changes requested** (U1A-1) |
| `crates/aegisq-discovery/src/material.rs` | `3d7a8e60c93df9d7d7ac562c202c7d6650b749e06db437c628f29e1d6dc6f113` | diff only (DSA sizes) | **approved** for the diff; the rest was not read again |

**About the old binary.** The first `bin/old-all` was a copy of `new-default`; results made with it were discarded. Every comparison below was run again with the corrected one (`9bea46d3...`, different from both new binaries). The masking rules were also compared with a small program built from the unmodified `old/` crate.

## Findings

### U1A-1 (medium, new): a stray `)` or `]` inside a JSON Web Key hides the key without a word
`material/shapes.rs:253-265` (`json_web_keys`). Input `comment.js`:
```js
addKey({
  // 1) the signing key
  kty: "EC", crv: "P-256",
  x: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
  d: "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE",
});
```
`scan comment.js --fail-on low`:

| Input | old | new |
|---|---|---|
| as above | 1 private key, exit 1 | **0 findings, scan complete, exit 0** |
| the comment without `1)` | exit 1 | 1 private key, exit 1 |
| `load({"kty":"EC",...,"kid":"prod :)","d":"..."});` | exit 1 | **exit 0, silent** |
| `[{"kty":"EC",...,"kid":"prod ]","d":"..."}]` in `.js` | exit 1 | **exit 0, silent** |
| a similar array in `.json` | 1 key | 0 keys, but the scan is incomplete |

Cause: brackets in comments and strings count. When an outer `(` or `[` is open, the stray closing one pops the `{` of the key and then the outer bracket. Members before it are judged without `d`; members after it have no open object and are dropped. The old code looked at braces only. The check "a bracket that nothing opened is part of a text" does not help when the key is an argument or in an array.
Fix: do not let `)` or `]` close a `{`: ignore a closing bracket that does not match the innermost open one when a `{` lies between them. Add these inputs to the tests.

### U1A-2 (medium, older): the secret of a JWT call is shown for two common JavaScript libraries
`untrusted.rs`, `KEYED_CALLS` (rule 4). JSON and CBOM evidence, old and new alike:
```
jsonwebtoken.sign({ id: 1 }, "tigerlily", { algorithm: "HS256" });
jsonwebtoken.verify(t, "tigerlily", { algorithms: ["HS256"] });
await new SignJWT(p).setProtectedHeader({ alg: 'HS256' }).sign(new TextEncoder().encode('tigerlily'));
```
`jwt.sign({ id: 1 }, "tigerlily", ...)` in the same file is masked. Also shown (masking rules only): `import { sign } from 'jsonwebtoken'; sign(p, "tigerlily", { algorithm: "HS256" })`.
Cause: the list has `jwt`; `jsonwebtoken` does not contain it, and `sign` after a `SignJWT(...)` chain is not in `KEYED_METHODS`. Rule 4 promises the literals of "a call that takes a key", and the list of limits does not name these. Only short or word-like secrets are affected; random ones are caught by rule 5.
Fix: add `jsonwebtoken`; add `sign` and `verify` to `KEYED_METHODS`; mask literals beside an HMAC `alg` in the same call.

### U1A-3 (low, older): a secret that stands before the name it is compared with is shown
`untrusted.rs:3027` and `callee`. Binary, old and new: `if ("tigerlily".equals(password) && MessageDigest.getInstance("MD5") != null) {}`, `Objects.equals("tigerlily", password)`, `"tigerlily" === req.body.password`.
Masking rules only: `strcmp("tigerlily", password)` and `ConstantTimeCompare([]byte(password), []byte("tigerlily"))`.
The other order (`password.equals("...")`) and `"..." == password` are masked. Cause: only operators and spaces may stand between the literal and the name, so a member (`req.body.`) or a call ends the match. The comparison must share the evidence line with a finding.

### U1A-4 (low, older): some names that say "key" do not count
Shown as `name = "tigerlily"`: `psk`, `keyBytes`, `key_material`, `aesKeyHex`, `key_b64`; as a default: `process.env.PSK || "..."`, `process.env.ENCRYPTION_KEY_HEX || "..."`. `psk` is a pre-shared key and is not in `SECRET_WORDS`. Random values are masked.
Fix: add `psk`; let `hex`, `b64`, `base64`, `bytes` and `material` after `key` keep the mark.

### U1A-5 (low, older): JSON Web Key forms that the "Not found" list does not name
`shapes.rs:14-18`. No key is reported for:
- values in backticks, ``{kty: `EC`, d: `...`}``, and Python bytes, `"k": b"..."`: silent, exit 0;
- block YAML **with** quotes, and TOML (`[jwk]`, `kty = "EC"`): only listed as text that no detector recognised.

The new comment says that only YAML "without quotes" is missed. That is not true.
Fix: allow a backtick and a `b` prefix; correct the comment.

### U1A-6 (info, older): the wrong part is masked in a joined address
`'https://h/' + '?token=' + 'tigerlily'` becomes `'?token='[REDACTED]'tigerlily'`: the ` + ` is taken for the value.

## Checked and held
- **Panics:** 600,000 random texts (two seeds) of quotes, escapes, brackets, addresses, invisible and 2- to 4-byte characters through every public function and `Context::redact` at random offsets: none. The slices in the changed code were read as well.
- **Time:** 14 mixed shapes at 250 KB, 500 KB and 1 MB through `Context`: about 2 times per doubling; the worst was 3.0 s for 1 MB (1000 open brackets, then line ends). Six scan inputs of 100 to 400 KB took at most 0.93 s.
- **Regressions of masking:** 60,000 generated lines and about 440 written ones, old against new. The generated lines gave 7 where the new code shows more, all of the form `key ||= ["x"]` or `key ||= os.getenv("a", "x")`; the written ones gave none.
- **Algorithms:** by reading, masking changes evidence and notes only; no finding was seen to be lost through it.
- **Writers:** `Finding::with_evidence*`, `with_note`, `deps.rs`, the evidence in `source.rs`, `helpers.rs` and `dynamic.rs`, and the report writers were followed by search and in part by reading; all found go through these rules. SARIF, Markdown and terminal output showed none of the test secrets from manifests and configuration files.
- WireGuard keys with a comment and CRLF, C# verbatim strings and `dict(...)` are found.

**Not checked:** images, archives, binaries, KMS and Terraform output, AI discovery beyond two functions, live probes, the table of random text, the unit tests. DSA sizes were read, not run.

## Ungated files that should be gated
`crates/aegisq-core/src/finding.rs` (it decides that evidence and notes pass the rules) and `deps.rs`.

## Old findings (phase 2; the earlier report numbers them V1-*)

| Id | Result | Evidence |
|---|---|---|
| V1-1 | fixed | 900 KB: old 41.9 s and 39.6 s, new 0.13 s and 0.17 s; seven variants at most 0.16 s |
| V1-2 | fixed | all 11 original forms (values reworded) and 12 of 16 variants masked; the other 4 are names, see U1A-4 (`JWT_SIGNING` and `SALT` are no secret names) |
| V1-3 | fixed | `?key=` and `?sig=` masked in evidence and version, JSON and CBOM. `0.1?key=x` without `://` is shown; it is no address |
| V1-4 | fixed | old exit 0, new exit 1; also `;x` and CRLF |
| V1-5 | fixed | all five original forms and `hashlib.new` keep the algorithm |
| V1-6 | fixed | the two subjects stay different in `redact`; `safe_identifier` by reading |
| V1-7 | fixed / answer accepted | escaped quote, `secret-tiger-key`, `serpent-tiger` masked; the 200 lines are in the list of limits. The note no longer repeats the password; a word-like one still shows in the evidence, a stated limit |
| V1-8 | fixed, **but the fix brought in U1A-1** | both forms found |

`RESPONSE.md` describes these fixes truthfully, except that it does not mention the regression U1A-1. It lists nothing of this unit as open. U1A-2 to U1A-6 are not in the earlier report.
