# U1A: masking of secrets, private keys without a PEM header, names and OIDs

> AI review, one reviewer of several. No human reviewed anything recorded here. Reviewer and author are AI models, possibly of the same family, and can share blind spots. A clean result is not proof of security. Where reviewers differ, the summary of the lead decides.

Commit 328392d, compared with cfbac69 ("old"). This is an AI review. Phase 1 was done before the old reports were opened, except U1A-1 and U1A-2 below: their common cause was found while the old finding U1B-3 was varied in phase 2.

## Read

| File | SHA-256 | Read |
|---|---|---|
| `aegisq-core/src/untrusted.rs` | `3937799b0c7d570081503ca18b29336b9e73c06f3bd7c52fe97a4cbc54aa14ba` | whole code; not its tests |
| `aegisq-core/src/recognised.rs` | `09a9bac2c8bd41c9f8ed4d7b8194bc4b2d5506f65a220d68470b550ead65a1fa` | whole code; one test seen in the diff |
| `aegisq-discovery/src/material.rs` | `f78597efed241b0a81d6e8dd5cd3c52fe54076841a6c0609059f61bdebc78fd0` | whole code, not its tests; the change is one import line |
| `aegisq-discovery/src/material/shapes.rs` | `522e4ca86796ab20e0e544b2016d305ae013575aa27a0150ffac58d8073d4154` | whole |

Read in part only: `aegisq-discovery/src/lib.rs` (the order in which readers are tried), `source.rs` (one part), `aegisq-policy/src/rules.rs` (`parts`).

"Shown" means: the secret stands in `evidence` of `aegisq-new scan DIR --format json`. The invented secret is `tigerlily`.

## Findings

### U1A-1, medium, older: the secret of a function that computes and returns a key is shown
`untrusted.rs:3572` (`text == "return" && ... literal_at(...)`).

Rule 3 of the module comment (lines 36-37) says that "what a function with such a name gives" is masked. That holds only when a literal stands directly after `return`. When the function computes the key, which is where the cryptography and so the finding is, the secret is shown. Each line below is the whole evidence of a finding:

| Input | Shown |
|---|---|
| Java `byte[] getSecretKey() { return MessageDigest.getInstance("MD5").digest("tigerlily".getBytes()); }`, on one line or with `return` on its own line | yes |
| C# `public byte[] GetSecretKey() { return MD5.HashData(Encoding.UTF8.GetBytes("tigerlily")); }`, on one line or several | yes |
| C# `public byte[] SecretKey { get { return MD5.HashData(Encoding.UTF8.GetBytes("tigerlily")); } }`, also `get => ...` | yes |
| JavaScript `function getSecretKey() { return crypto.createHash("md5").update("tigerlily").digest(); }`, also as an arrow function and over lines | yes |
| Go `func secretKey() [16]byte { return md5.Sum([]byte("tigerlily")) }` | yes |
| Rust `fn secret_key() -> Vec<u8> { Md5::digest(b"tigerlily").to_vec() }`, also with `return` | yes |
| the same expressions as `secretKey = ...`, and C# `SecretKey => MD5.HashData(...)` | no, masked |

- Expected: masked, as in the assignment. Old shows all of these too; new fixed only the bare literal (`return "x"`).
- Tried to refute: no other finding is needed on the line, because the hash call is the finding. Long random secrets are still caught by rule 5; passphrases are not. "Limits" names only Python's `def` and a `return` on the next line, not this.
- Fix: after `return` (and in the body of an arrow function or an expression-bodied getter) of a function with a secret name, treat the expression like the right side of an assignment to that name.
- List **A**.

### U1A-2, low, older: C# getters with a literal
`public string Password { get { return "tigerlily"; } }` and `{ get => "tigerlily"; }` with `MD5.Create()` on the same line are shown. `Password { get; set; } = "x"`, `Password => "x"` and `GetPassword() { return "x"; }` are masked now. Same place and fix as U1A-1. List **A** (with it).

### U1A-3, low, older: usual forms of the four commands that the comment names are shown
`untrusted.rs:1640-1644` and the options after it. The comment (lines 37-40) says that what `openssl`, `curl`, `mysql` and `sshpass` take as a secret is masked. Shown, each as `os.system("...")` with `hashlib.md5(x)` on the same line in a `.py` file:
- `sshpass -ptigerlily ssh h` (`-p tigerlily` is masked);
- `/usr/bin/mysql -ptigerlily` (`mysql -ptigerlily` is masked: the word has to start with `mysql`);
- `curl --user=admin:tigerlily h` (`--user admin:x` is masked);
- by the masking function only: `curl -uadmin:tigerlily`, `curl -su admin:tigerlily`, `mysql -p"tigerlily"`.

A string with a cipher option alone (`sshpass -px ssh -c 3des-cbc h`) gives no finding in Python, so a second call on the line is needed. That is why this is low. Fix: accept these forms, or name them under "Limits". List **B**.

### U1A-4, low, older: arrays in C given to a secret name are shown
`const char *passwords[] = {"tigerlily"}; MD5(a,b,c);`, `const char *secret_keys[2] = {"tigerlily","b"}`, `char password[] = {'t','i','g'}` and `unsigned char key[] = {'t','i','g',...}; DES_set_key(k, &s);`. Java's `char[] password = {...}` and C's `char password[] = "x"` are masked. By reading: the bracket after the name takes the name away from the value. Rule 3 says "whatever it looks like". Chained `password = user = "x"` is shown as well. List **B**.

### U1A-5, low, older: a JSON Web Key in YAML's flow style without quotes is silent
`key: {kty: EC, crv: P-256, d: <43 characters>}` in `flow.yaml`: no finding, coverage "complete"; only the general line "text that no detector recognised" counts the file. With quotes it is found. The list "Not found" in `shapes.rs` does not name it, and says of YAML only that the block style is found. Fix: add it to the list, or accept values without quotes. List **B**.

### U1A-6, info, older: brackets, quotes and comment marks in another member can still hide a JSON Web Key
3000 random JSON files with one private key each, whose `kid`, `note` and other members hold brackets, quotes, backslashes, `//` and `/*`: new misses 39, old missed 801. Smallest form seen: `{"kid":"//]\"é)d","kty":"EC","crv":"P-256","d":"..."}`. Needs a comment mark, an escaped quote and a closing bracket in one string. Ten files gave a second finding, and the first key found was named RSA in two. List **B**.

### U1A-7, info, older: an OID inside a name is not read when the name says something else
`recognised.rs:91-97` (`named`). `SHA-256 (1.2.840.113549.2.5)` as the name of a CBOM component hides MD5: `policy check` with a deny rule on `md5` gives exit 0. The same OID in the field `oid` gives exit 1. Also not read: `{1 2 840 113549 1 1 5}`, full-width letters, and what stands after the first 256 characters of a name (documented). An OID that is not known gives no note. Contrived. List **B**.

### U1A-8, info, NEW: `PSK` takes a TLS version for its value
`redact("PSK authentication in TLS >= 1.3. AWS-LC intentionally omits support")` gives `... TLS >= [REDACTED]`; old keeps the text. Not reached through `scan` in five tries (comment behind code). It was the only loss in 118,771 real lines about cryptography, where new and old differ in 5. List **B**.

## Verdict

| File | Verdict |
|---|---|
| `untrusted.rs` | **changes requested**: U1A-1, a secret in an ordinary form, against the stated rule 3 |
| `recognised.rs` | **approved** (U1A-7 is info) |
| `material.rs` | **approved** |
| `shapes.rs` | **approved** (U1A-5 low, U1A-6 info) |

## Phase 2: old findings

All inputs were run with both programs, the original and the variation named.

| ID | Result | What ran |
|---|---|---|
| U1B-1 = U1X-1 | **fixed** | U+00A0: old exit 101, new exit 0 and `u:[REDACTED]@tcp(h)`. Variation: 9 characters of 2 to 4 bytes with `@tcp(`, `@unix(`, `@udp(`; Go, `nginx.conf`, `package.json`, `sshd_config`. The probe was not run |
| U1A-1 (old) | **fixed** | the three `.js` inputs give the key. Variation: brackets in two comments and in `kid` of an array: found. Rest: U1A-6 |
| U1A-2 (old) | **fixed** | `jsonwebtoken.sign`, `verify`, `SignJWT`, bare `sign`. Variation: backticks and HS384; `jwtVerify`, `JWT.sign`, `nJwt.create`, `expressjwt({secret})` |
| U1A-3 (old) | **fixed** | all five. Variation: `contentEquals`, `equalsIgnoreCase`, `strncmp`, `memcmp`, `timingSafeEqual`, Go both orders |
| U1A-4 (old) | **fixed**, rest info | all named ones. Variation: `pskBytes`, `wifiPsk`, `hmacKeyBase64` masked; `keyMaterialHex` and `keyStr` shown |
| U1A-5 (old), U1X-4 | **fixed** | backticks, `b"..."`, block YAML, TOML. Variation: `rb'...'`, `d: \|` with the value on the next line, `.properties`. Rest: U1A-5 (flow style without quotes) |
| U1A-6 (old) | **fixed** | `'?token=' + 'x'`; variation with `encodeURIComponent('x')` and `${'x'}` |
| U1B-2 | **fixed** for all listed forms | gpg, keytool, openssl, curl, SQL, lists, Rust `.arg()`. Variation: rests in U1A-3 |
| U1B-3 | **partly** | a) to e) as given are masked. Variation: functions and getters that compute the key are shown (U1A-1), C# getters (U1A-2) |
| U1B-4 | **fixed**, rest low | `root:x@/d`, `//u:x@h/a`. Variation: `root:tigerlily@(h:1)/d`, which the Go driver also takes, is shown |
| U1B-5 | **fixed** | the XML address, `password_hash = "md5"`, `schemes`, `PASSWORD_HASHERS`, `auth_token_digest`, OID in a key call |
| U1B-6 | **fixed** | `mask_secrets` on `pin=`... : 128 KB 0.09 s, 256 KB 0.18 s, 512 KB 0.52 s (was 1.4, 7.0, 31 s) |
| U1X-2 | **fixed** | backticks, `"""`, and `'''` as variation |
| U1X-3 | **fixed** | Rust `[u8; N]`, `equals`, C# property, `strcpy`, Kotlin map, list on the left side, nginx header. Variation: `strlcpy`, `X-Auth-Token`. `snprintf(password, 9, "x")` is shown |
| U1X-5 | **fixed** | PVK and key blob made with OpenSSL, as `.pvk`, `.snk`, `.dat` and without extension. Variation: public blob gives no key; `.keytab` is counted as not read |
| U1X-6 (info) | **first form fixed, the others now listed** | WireGuard in a JSON string is found; the others are in "Not found" by reading |
| U9A-4 | **fixed**, rest info | all 9 forms: exit 1 (old exit 0 for 8 of them). Variation: a space after `urn:oid:`, a no-break space before it, P-192 and secp256k1. Rest: no note for an unknown OID, see U1A-7 |
| C1 on `recognised.rs` | none names this file | CA-3 (unrated digest beside a post-quantum name, in `names.rs`) was run with 11 names: the digest is listed or the name is "unrecognised variant" |

## Checked and found sound

- **Panics:** 60 rounds of mixed code pieces, with characters of 2 to 4 bytes, invisible characters, empty values and unclosed quotes, through five entry points (`redact`, `Context::redact` at every 40 bytes, `safe_identifier`, `safe_warning`): none. 3000 changed or cut PVK and blob files through the program: none.
- **Time:** about 100 repeated constructs at 100, 200 and 400 KB (options, lists, `getPassword()`, comments, `get()`, addresses, quote runs, deep brackets): linear within the noise of a busy machine; worst 0.8 s for 400 KB (1000 open brackets, then empty lines), which has a fixed bound. Excerpts for 500 places on one 20 KB line: at most 3.7 s in the function, linear in the places; the scanner reports each algorithm once a line, so six other inputs, each one line of 200 KB, took at most 0.25 s in a scan.
- `shapes.rs`: 20 patterns at 250 KB, 500 KB and 1 MB: at most 0.13 s. More than 2000 keys: 2000 findings, and the scan says incomplete.
- About 60 key files of all forms, with comments, order, nesting, several keys, CRLF, escapes and split literals: found. No key text in any output. Public JWK, public `RSAKeyValue` and public blobs: no finding.
- PVK and blob lengths are checked before use; a length of 0xffffffff and an oversized salt are handled; bytes after the key are counted as not read. A cut file is still reported as a private key, without a word that it is cut.
- UTF-16 and CRLF sources are masked. No test secret came from file content into SARIF, Markdown, text, CBOM, warnings or errors. Names of files and directories are shown as they are; the module comment says so.
- `recognised`: 48 names and OIDs. Every algorithm of `SHA1withRSA`, `PBEWithMD5AndDES`, TLS suites and names with a conflicting OID appears, but for U1A-7.
- Wrong masking: beside U1A-8 only known kinds: random-looking identifiers, and the rest of an address after `password=` without quotes.

## Not checked

The tests of the four files; `probe` with hostile servers; images, archives, Terraform and AI output; the table of random text (not measured again); OpenPGP packets and GnuPG files (read, not run); a real `.keytab` or DNSSEC key pair.

## Doubts

- U1A-1 may be called low, as it was so in the old version and one stated limit is near. I hold medium: it is ordinary code in five languages, the finding itself puts the line into the report, and rule 3 promises it.
- If only the text of rule 3 and "Limits" is corrected, the fuzz campaign is not hindered; the secret is then still shown.
