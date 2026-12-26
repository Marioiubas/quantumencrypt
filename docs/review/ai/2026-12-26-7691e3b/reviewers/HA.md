# Review HA: Terraform (vendored HCL parser) and probe TLS

## 1. Role and what was read

I am an AI reviewer. The reviewer and the author may be the same family of model, so this is not an independent human review.
Candidate 7691e3b (`src-pin`), compared with 328392d (`src-old`). I changed nothing outside `out/HA`.

| File | SHA-256 | Read |
| --- | --- | --- |
| vendor/hcl-edit/src/parser/expr.rs | aa48382c5328769134792725c77829efc7de8b491b12266792540f3f713829f5 | in full |
| vendor/hcl-edit/src/parser/template.rs | 0ee11ae71f23145416e7c4117a5c00c29e901354f7733e8c11eee5951e416eb6 | in full |
| vendor/hcl-edit/src/parser/nesting.rs | 86ebd837866cc264c0161e58cfd3c939d8a1dd726f305f2ac1226186efee96ce | in full |
| crates/aegisq-discovery/src/kms/terraform.rs | 8e34b54460a695f14ed5d593a1cc7e89ff579e1368aec318d268e5a808b58f12 | all code; the tests only where they changed since 328392d |
| crates/aegisq-probe/src/lib.rs | 294f40fc406fa6e2ccf8e96d2a3cf0f2fdaa34421f72a3801bcdab50cfc761ca | all code; tests only where changed |
| crates/aegisq-probe/src/tls.rs | ff6f21cac66f9d6db685167eb059518191652e369f92867f2e7d051f232e2606 | in full |
| crates/aegisq-probe/src/legacy.rs | 6c0a764280566750a21c019909db9f51702b7f94b4bed4ecede7ae510bf21819 | all code; tests only where changed |

Also read: vendor/README.md, the whole difference between the vendored and the published crate, and the parser files string.rs, structure.rs, trivia.rs, state.rs, pratt.rs and mod.rs; in the probe mask.rs, tls12.rs and about 215 lines of starttls/mod.rs.
Not read: kms/terraform/values.rs, and allow.rs, socks.rs, ssh.rs, the smtp, ldap and postgres STARTTLS files and the command-line side of the probe.

## 2. Findings

No finding needs a code change before the fuzz campaign (list A is empty).

### HA-1: the limit on object keys counts bytes of the key, not the work of comparing it (low, list B)

- **Where:** vendor/hcl-edit/src/parser/nesting.rs:147, `check_object_key`. The limit is new since 328392d. The slow input is older.
- **Input:** one object with 5,790 different keys that begin alike and are deep: `(` + 26 times `-` + three letters + `)=1`. 196,868 bytes:
  `python3 -c 'print("k = {\n"+"".join("("+"-"*26+"%c%c%c)=1\n"%(97+i%26,97+i//26%26,97+i//676) for i in range(5790))+"}")' > main.tf`
- **Observed:** `aegisq-pin scan` accepts the file, exit 0. CPU time was 18.1 and 16.9 s in two runs (26 s on the clock, machine loaded). An object with 5,780 keys `k0`, `k1`, ... takes 0.19 s. Variant with 58 signs and 4,094 keys: 15.2 s CPU, 270 KB. Nearly the same input (24 signs) took 24 s on the clock with pin and 30 s with 328392d.
- **Cause:** a key of up to 31 bytes costs one unit. Two such keys can hold 26 nested nodes, each in its own memory block, and all are visited before a difference is found. So one unit can cost about 100 times the unit the limit was set for. A limit of 2^25 units is then not "in time".
- **Why low and B:** the worst I found is well under a minute for one file, it is crafted, and the result is right. The time cannot grow further with the file, because the limit is for the whole file. An input of a few kilobytes, as a fuzzer makes, holds too few keys to be slow.
- **Suggested fix:** for a key that is not a plain name, string or number, charge its length in bytes (`1 + key_len`) instead of `1 + key_len / 32`. Ordinary files do not have thousands of such keys. Until then, say in vendor/README.md item 4 that a crafted file can still take about 20 seconds.

### HA-2: a second certificate with a P-521 key is taken as "none" when the server speaks only TLS 1.0 or 1.1 (low, list B)

- **Where:** crates/aegisq-probe/src/legacy.rs:139 (groups offered), with crates/aegisq-probe/src/tls12.rs:146 (`says_none`) used at tls.rs:583 and 607. The question for a second kind in TLS 1.0 and 1.1 is new since 328392d. That candidate also did not report the certificate, and also gave exit 0.
- **Input:** `openssl s_server -accept 39171 -tls1 -cipher 'ALL:@SECLEVEL=0' -cert rsa.pem -key rsa.key -dcert ec521.pem -dkey ec521.key`, then `aegisq-pin probe --allow-list a.toml --timeout 2 --fail-on-incomplete` with protocol `tls`.
- **Observed:** only the RSA certificate is reported; no gap; exit 0. `openssl s_client -tls1 -cipher ECDSA:@SECLEVEL=0` gets the P-521 certificate from the same server. Controls: with a P-256 certificate, both are reported. With TLS 1.2 and P-521, both are reported.
- **Cause:** the TLS 1.0/1.1 ClientHello offers x25519, P-256 and P-384. The one for TLS 1.2 also offers P-521 and X448. A server may not use an ECDSA certificate whose curve is not offered, so it answers handshake_failure (40), and that is read as "has no certificate of this kind". The comment on `says_none` (the hello "differs from one that the server took in nothing else") does not hold for the curve.
- **Not affected:** a server whose only certificate is P-521. There the probe says "acceptance not determined" and is incomplete.
- **Why low and B:** very rare in practice. But the scope text says that the question was asked, so the answer "none" is false here.
- **Suggested fix:** offer secp521r1 (0x0019) in the TLS 1.0/1.1 hello too. Two bytes and three lengths, plus docs/ALLOWLIST.md if it lists the bytes.

### HA-3: a size in quotes with a decimal point is lost, though Terraform accepts it (info, list B)

- **Where:** kms/terraform.rs, reading of `rsa_bits`. Older than 328392d.
- **Input:** `rsa_bits = "1024.0"` in a `tls_private_key` with `algorithm = "RSA"`.
- **Observed:** finding "RSA", medium confidence, "rsa_bits is not known from this file"; exit 0 with `--fail-on-incomplete`. `rsa_bits = 1024.0` and `1.024e3` without quotes are read as RSA-1024.
- **Why B:** the loss is stated in the finding, so nothing false is said. The same holds for every size or curve that is an expression.

### HA-4: a heredoc delimiter followed by a no-break space, vertical tab or form feed (info, list B)

- **Where:** vendor/hcl-edit/src/parser/template.rs. **Input:** a heredoc whose last line is `A` + U+00A0 (or 0x0B, 0x0C).
- **Observed:** parse error, the file counts as not analysed, exit 1 with `--fail-on-incomplete`. As far as I know Terraform trims all Unicode white space there and accepts the file.
- **Why B:** it fails on the safe side.

## 3. What I tried that held

**Vendored parser**
- The published crate has the SHA-256 given in the README. Only the three named files differ, and the files added or left out are as stated. The 48 hashes in UPSTREAM.sha256 match the published files.
- Published and vendored crate in one program, on generated input with trees and error texts compared: 600,000 inputs without heredocs and 200,000 with long operator chains around the limit of 128: no difference.
- 1,000,000 inputs with heredocs: 76,839 differences. A script put all but 92 down to the stated change (text after the delimiter, or a delimiter on the first line). In 91 of the 92 both crates refuse with the same message and only the position differs (a carriage return in an unclosed heredoc). In the last one, a carriage return stands before the delimiter: the vendored parser ends the heredoc there, as Terraform's trimming does, and the published one does not.
- Time: 38 shapes of nesting at depth 60, each in 6 forms (closed, unclosed, with an error): all under 5 ms. 300,000 random mixtures of about 70 openers with about 40 endings: worst 18 ms.
- Long flat inputs of 1 to 4 MB (index chains, comments after 60 signs, blank heredoc lines, long delimiters, many heredocs, blocks): all under 2 s. No exponential or quadratic case found, except HA-1.
- The count of key comparisons is not part of what backtracking restores, so it cannot be reset. One object of 5,790 short keys passes and one of 5,800 is refused. The limit is for the whole file: 300 objects of 300 keys pass, 40 of 1,000 do not. A refused file counts as not analysed.
- Heredoc endings through the built program: space, tab and CR before and after, CRLF files, `<<-`, end of file, text after the delimiter, delimiter after an interpolation. Each either ended where I expect Terraform to end it, or the file counted as not analysed. A key after the heredoc was never lost in silence.

**terraform.rs**
- Sizes as numbers, quoted, negative, too large, null, list and object; curves in several spellings; missing key_size. A dropped value was always named in the finding. `null` is treated as not set, as in Terraform.
- Expression text never appeared in a report, only "(expression)" and plausible names.

**Probe** (own servers on 127.0.0.1)
- TLS 1.0-only server with two certificates: 10 connections, one extra question, both certificates reported. By reading, 9 to 11 connections at most, all to the same address and within the same time budget. There is no pacing apart from that budget; the connections follow one another.
- Extra connection closed, or answered with alert 70 or 80: "not determined" and incomplete, never "none" or "refused".
- Endless records, endless change_cipher_spec and one byte at a time: stopped by the byte or the time limit, incomplete.
- A suite that was not offered is reported as a gap. Control characters and a GitHub token in a certificate subject were cleaned and masked. A subject `O=password=...` is shown; I do not count it, as a certificate is public.
- The verifier without trust is private to tls.rs. The functions that use it close the connection and return only data.

**Not checked**
- Terraform itself. Neither its program nor its scanner source was available offline; what it accepts is from my knowledge of it.
- STARTTLS and SOCKS5 with live servers, IPv6, and servers behind a proxy with credentials (read only).
- Memory use of the parser.

## 4. Verdict

| File | Verdict |
| --- | --- |
| vendor/hcl-edit/src/parser/expr.rs | approve |
| vendor/hcl-edit/src/parser/template.rs | approve (HA-4, list B) |
| vendor/hcl-edit/src/parser/nesting.rs | approve (HA-1, list B) |
| crates/aegisq-discovery/src/kms/terraform.rs | approve (HA-3, list B) |
| crates/aegisq-probe/src/lib.rs | approve |
| crates/aegisq-probe/src/tls.rs | approve |
| crates/aegisq-probe/src/legacy.rs | approve (HA-2, list B) |
