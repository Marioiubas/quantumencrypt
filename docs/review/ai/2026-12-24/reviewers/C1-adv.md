# C1-adv: adversary, algorithm classification (G-CRYPTO), commit 4cfb9218338a

## 1. Role and what was read
Attack role only: names, OIDs, suites, configurations and calls that AegisQ calls safer than they are.
Reviewer and author are both AI models, possibly of the same family; blind spots may be shared.

| File | Read | SHA-256 |
|---|---|---|
| crates/aegisq-core/src/algorithm/names.rs | in full | e32ed39c7a2fc7ed30a546a2777f4b6ef7e268389f19ec78b3d77dc93ece87ad |
| crates/aegisq-core/src/algorithm.rs | lines ~1-790 and end; not all of the OID tables and tests | afe76fc23be0f6c7e6710bc2944265d8d34ab02b2cceb158bda37b6e4542206f |
| crates/aegisq-core/tests/snapshots/classification.txt | searched, not read in full | 1743b731795965c069958c559f46833ccc32d47832aefd1d3370c7b02a905237 |
| crates/aegisq-core/tests/snapshots/spellings.txt | searched, not read in full | 06b69f8b1be8e415c66b21710904cbffe583830378f2d7eea797fc4918afe13f |
| crates/aegisq-discovery/src/protocols.rs | in full | 5c503dfb64b49e8af16e7567f688466d49292fa2413d1dd15fedca4bfc368dc5 |
| crates/aegisq-discovery/src/source/vocab.rs | in full | bf2203fec36702f5a1e39ed702761152ceb6c104ca085952be78d58848fb5ea6 |
| crates/aegisq-discovery/src/source.rs | lines 1-900 | ca8259b03d175acbfcf6c5396e8693451f01c26a9c5cb965aab619c085f3c7ee |
| crates/aegisq-discovery/src/binary/jar.rs | lines 340-430 | 6fcd880ba71bc1984ba94d3f3fb4ac8fa7c613bfcd192c2e5851b28c2f502809 |

Method: `bin/aegisq-pin scan` (JSON for findings and coverage; `--fail-on medium|high` for exit codes).
Unless said otherwise "silent" means: no finding for the weak setting, `coverage.complete: true`, no uncertainty.
Scripts: `work/C1-adv/{fin,cfg,ssh,src,src2,pair}.py`. nginx, httpd and sshd are not installed here, so that
those programs accept the inputs is from their documented syntax, not from a run.

## 2. Verdict
| Gated path | Verdict | Reason |
|---|---|---|
| discovery/src/protocols.rs (use of the classifier) | **changes requested** | 1, 2, 3, 4, 5, 6 |
| core/src/algorithm/names.rs | **changes requested** | 7 (a rule stated in the module header is false) |
| core/src/algorithm.rs | **changes requested** | 8 |
| snapshots classification.txt, spellings.txt | no verdict (not read in full); no wrong row found in the parts searched except those of 8, 11 and 12 | |
| discovery/src/source.rs, vocab.rs | **changes requested** if gated | 9, 10 |

## 3. Findings

### C1-adv-1 HIGH: several nginx directives on one line are not read. protocols.rs:277-300
`scan_tls` takes the first word of a line as the directive and cuts the value at the first `;`.
```
nginx.conf: server { listen 443 ssl; ssl_protocols SSLv3 TLSv1; ssl_ciphers RC4-SHA:DES-CBC3-SHA; ssl_ecdh_curve prime192v1; }
aegisq-pin scan --fail-on high DIR   -> exit 0, 0 findings, complete: true   (medium: exit 0)
```
`ssl_protocols TLSv1.2; ssl_ciphers RC4-SHA;` on one line: only "groups (not configured)", low, exit 0.
Expected: as for the same directives on separate lines (critical, exit 1). nginx ends a directive at `;`, not at the
line end; one-line blocks are ordinary in snippets and templates.
Fix: tokenise nginx text into statements (`;`, `{`, `}`, quotes, comments), keeping line numbers.
### C1-adv-2 HIGH: values that go over several lines are lost. protocols.rs:281-300
```
ssl_ciphers                          -> exit 0 at medium and high; neither RC4, 3DES nor
  'RC4-SHA:DES-CBC3-SHA';               TLS 1.0/1.1 reported; complete: true
ssl_protocols
  TLSv1 TLSv1.1;
```
A quoted list broken after `:` keeps only its first line (RC4 and 3DES on lines 2 and 3 vanish). Apache backslash
continuation loses the continued suites; it leaves one low "unrecognised" note for the backslash itself.
Fix: with 1; join Apache lines that end in a backslash first.
### C1-adv-3 HIGH: `sshd_config.d/*.conf` and `ssh_config.d/*.conf` drop-ins are read as TLS. protocols.rs:20-31
The SSH dialect is chosen from the file name only, so a drop-in is SSH only if its own name contains "ssh".
```
etc/ssh/sshd_config.d/50-legacy.conf:  KexAlgorithms diffie-hellman-group1-sha1 / Ciphers 3des-cbc,arcfour / MACs hmac-md5
-> 0 findings, complete: true, exit 0 at medium and high.  Same bytes as `sshd_config`: 5 critical, exit 1.
```
The file is even counted as analysed. Drop-ins are where current distributions put local settings.
Contrast: `~/.ssh/config` is not recognised either, but there the scan says "no file was analysed" and the gate
trips. Beside one other file it passes (exit 0) and is only counted as "text that no detector recognised".
Fix: let the directory (`sshd_config.d`, `ssh_config.d`, `.ssh/config`) choose the dialect, or look at the content.
### C1-adv-4 MEDIUM: static-RSA key exchange in TLS and SSH configuration is judged as authentication. protocols.rs:32-39
`usage_for` maps `Primitive::Pke` to `Authentication`.
```
ssl_protocols TLSv1.2; (newline) ssl_ciphers AES256-GCM-SHA384:AES128-GCM-SHA256;
-> RSA quantum-vulnerable, priority LOW; exit 0 at medium and high
ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;                      -> ECDH high, exit 1
Java "TLS_RSA_WITH_AES_128_CBC_SHA" (same key exchange)       -> RSA high
sshd_config: KexAlgorithms rsa2048-sha256 (RFC 4432)          -> RSA-2048 low, pq_offered and classical_offered false, exit 0
KexAlgorithms mlkem768x25519-sha256,rsa2048-sha256            -> exit 0, classical_offered false though a classical fallback is offered
```
README: "Key establishment ... Harvest now, decrypt later". RSA key transport is the clearest case of it and has no
forward secrecy, yet moving from ECDHE to static RSA turns a failing gate green. Not silent (a low finding exists),
hence medium and not high. The test at protocols.rs:558 checks the names only, not the usage.
Real: the OpenSSL suites. `rsa2048-sha256` is a real SSH method, but OpenSSH does not implement it (PuTTY does).
Fix: in a suite, RSA is `KeyEstablishment` unless (EC)DHE is named; same for `KexAlgorithms`; count it as classical.
### C1-adv-5 MEDIUM: `SSLProtocol all` reports no old version. protocols.rs:241-257
`SSLProtocol all -SSLv3` (very common Apache line): only "groups (not configured)" low, exit 0 at medium and high.
The comment in the code says "`all` includes TLSv1+ on modern httpd", but `all` is never handled.
Limit: whether TLS 1.0/1.1 is really accepted also depends on the OpenSSL build and security level.
Fix: expand `all` to TLS 1.0 and 1.1 less those removed by `-`, with a note; or record an uncertainty.
### C1-adv-6 MEDIUM: directives of supported programs that are silently ignored. protocols.rs:164-176, 300-376
All real; each alone gives 0 findings, complete: true, exit 0:
- Apache `SSLProxyProtocol SSLv3`, `SSLProxyCipherSuite RC4-SHA`
- Apache `SSLOpenSSLConfCmd MinProtocol SSLv3` / `CipherString RC4-SHA`; nginx `ssl_conf_command MinProtocol TLSv1` /
  `CipherString RC4-SHA`: the parser knows both directives but `continue`s for all but Groups/Curves (lines 359-364)
- nginx `grpc_ssl_protocols`, `grpc_ssl_ciphers`, `uwsgi_ssl_ciphers` (`proxy_ssl_*` is read)
- openssl.cnf `default_md = md5`, `default_bits = 1024`, `SignatureAlgorithms = RSA+SHA1`
- sshd `HostbasedAcceptedKeyTypes ssh-dss` (old name of a directive that is read), `GSSAPIKexAlgorithms gss-group1-sha1-`
Fix: add them; an unhandled command of `ssl_conf_command`/`SSLOpenSSLConfCmd` should be an uncertainty.
### C1-adv-7 MEDIUM: an RSA padding word is explained away and the digest gets the safe status. names.rs:340-348
`pss`, `oaep`, `oaeppadding`, `pkcs1`, `pkcs1padding`, `mgf1` map to `""` ("says nothing").
```
Signature.getInstance("SHA256withPSS")  -> SHA-256, quantum-resistant, info; exit 0
```
Same result for `OAEPWithSHA-256AndMGF1Padding`, `PSSWithSHA256`, `PKCS1WithSHA256`, `PSS+SHA256`, `OaepSHA256`.
The module header (names.rs:3-7) says that a name whose public-key part is not in the vocabulary is `unknown`, "never the digest
... that happens to stand next to it". False here. Real names: the JCA padding, the two Go `tls` constants, the OpenSSL
sigalg, the .NET member. `SHA256withPSS` itself: I could not confirm that a provider accepts it.
Limit: I found no source rule that hands the *real* ones to the classifier on their own (Go constants give no finding,
.NET `OaepSHA256` gives RSA correctly), so today the practical reach is small; severity rests on the false rule.
Fix: PSS, OAEP and PKCS1 imply RSA when no other public-key word is present, or make the name unknown.
### C1-adv-8 MEDIUM: ECB is "classically broken" for AES only. algorithm.rs:550 (`other_cipher`), compare :489 (`aes`)
```
crypto.createCipheriv('sm4-ecb',k,null)              -> SM4 reduced-margin, low, exit 0     (aes-256-ecb: critical, exit 1)
crypto.createCipheriv('camellia-128-ecb',k,null)     -> Camellia-128 reduced-margin, low, exit 0
Cipher.getInstance("Camellia/ECB/PKCS7Padding"), ("Twofish/ECB/PKCS5Padding") -> unknown, low, exit 0
OpenSSL::Cipher.new('sm4-ecb') (Ruby)                -> SM4 reduced-margin, low
```
Real OpenSSL and JCA/BouncyCastle names; also ARIA, SEED, Serpent. The mode is dropped from the output, so the reader
cannot see it. ECB leaks the same patterns under any block cipher.
Fix: pass the mode to `other_cipher`; ECB is broken there too, and the mode belongs in the name.
### C1-adv-9 MEDIUM: JSSE suite names with `SSL_` are not recognised in Java. source/vocab.rs:112-113
`s.setEnabledCipherSuites(new String[]{"SSL_RSA_WITH_RC4_128_SHA"})` -> silent, exit 0; so are `SSL_RSA_WITH_3DES_EDE_CBC_SHA`,
`SSL_RSA_WITH_DES_CBC_SHA`, `SSL_RSA_WITH_RC4_128_MD5`. The same names with `TLS_` are critical, except `TLS_RSA_WITH_RC4_128_MD5`,
which is silent too (`_MD5` suffix not accepted). `SSL_` is the JDK's own standard name for exactly these weak suites.
Fix: accept `(?:TLS|SSL)_` and the `_MD5` suffix.
### C1-adv-10 MEDIUM: common calls to broken algorithms with no finding. source.rs rule table (e.g. :238, :421, :425)
Each is silent and the scan says complete, while its close neighbour is critical:
- C: `EVP_des_ede3_ecb()`, `EVP_des_ede3()`, `EVP_rc2_cbc()`, `EVP_md4()`, `EVP_md5_sha1()`, `MD5_Init()`, `SHA1()`, `EVP_get_digestbyname("md5")`,
  `SSL_CTX_set_cipher_list(c,"RC4-SHA")` (`EVP_des_ede3_cbc()` is found)
- PHP: `hash('md5',$a)`, `md5("a".$a)` (`md5($a)` is found). Ruby: `OpenSSL::Digest.new('MD5')` (`Digest::MD5.new` is found)
- Python: PyCryptodome `MD5.new`, `SHA1.new`; `ssl` `set_ciphers("RC4-SHA")`. Go: `md4.New()`, `tls.VersionTLS10`
- Node: `crypto.hash('md5',b)`, `ciphers:'RC4-SHA'`, `minVersion:'TLSv1'`. .NET: `HashAlgorithm.Create("MD5")`, `SslProtocols.Tls11`
- Java: `SecretKeyFactory.getInstance("PBEWithMD5AndDES")`, `SSLContext.getInstance("SSLv3")`
Partly known: docs/DISCOVERY_ACCURACY_REPORT.md states low recall by language. It does not list these, and says that critical-risk
patterns are not measured separately. Medium and not high for that reason.
Fix: add rules; send every string argument of the digest and cipher factories to the classifier.

### Low and info
- **C1-adv-11 LOW** algorithm.rs:655: `HMAC-RIPEMD160` is classically-broken/critical although HMAC-SHA-1 is reduced-margin
  by the PRF argument in the comment just above. *Opposite error.* spellings.txt:1217, :1362. Reproduced with
  `createHmac('rmd160',k)`.
- **C1-adv-12 LOW** names.rs:191-193, 996: raw `ChaCha20`, `XChaCha20`, `ChaCha12`, `ChaCha7539`, `ChaCha8Poly1305` are all shown as
  `ChaCha20-Poly1305`: an unauthenticated or reduced-round cipher is presented as an AEAD (classification.txt:359).
- **C1-adv-13 LOW** source.rs:347: Node `pbkdf2Sync(p,s,1,32,'md5')` -> PBKDF2 quantum-resistant, info; the digest is not read,
  while the classifier itself calls PBKDF2 over MD5 broken.
- **C1-adv-14 LOW** certificates on `secp112r1`, `secp128r1`, `sect113r1`, `prime192v2`, `c2pnb163v1` (made with OpenSSL): `EC`
  quantum-vulnerable, low, no curve named; `prime192v1` is critical. prime192v2 is as weak as prime192v1.
- **C1-adv-15 LOW** names.rs:993: one name with several ciphers or groups keeps the first: strongSwan `aes256-3des-sha256` loses 3DES,
  `aes256-sha256-modp2048-modp1024` loses modp1024. No scanner reads ipsec.conf, so only names reach it.
- **C1-adv-16 INFO** JCA accepts OIDs as names; `Signature.getInstance("1.2.840.113549.1.1.4")` (MD5 with RSA) is "Unrecognised", low.
- **C1-adv-17 INFO** haproxy `ssl-default-bind-ciphers RC4-SHA` in haproxy.cfg: silent. Not claimed by the README, but `.cfg` is
  read as TLS and therefore counts as analysed.

Regression check: for 1, 3, 4, 7, 9 and `EVP_des_ede3_ecb` the old binary (`aegisq-old`) gives the same exit codes. None is new.

## 4. What held, what was not checked
Held (lists taken from the local JDK 21, Node 24, OpenSSL and OpenSSH):
- 465 JCA names, 328 Node ciphers/curves/digests, 2198 OpenSSL object names, 67 `ssh -Q` names, 316 OpenSSL suites
  (`ALL:COMPLEMENTOFALL`), about 330 hand-picked names (PKCS#11, XML-DSig, JOSE, Kerberos, KMS, oqs-provider): apart from the
  findings above, no vulnerable name got a safe status. Curves not known are "unrecognised", not safe.
- 32,912 generated pairs: look-alikes with unexplained text became unknown. A post-quantum word next to a weak symmetric or digest word
  hides the weak word (`ML-KEM-768_MD5`); those names are invented, so this is not a finding.
- `Groups=P-192`, `MinProtocol=TLSv1`, `ssl_ciphers RC4-SHA`, `+`/`-`/`^` in SSH lists, quoted SSH values: right.
- SIKE, Rainbow: broken. Kyber drafts: reduced margin.

Not checked: OID tables line by line, both snapshots in full, KMS and Terraform mapping, `probe`, Solidity. No build, no source change.
