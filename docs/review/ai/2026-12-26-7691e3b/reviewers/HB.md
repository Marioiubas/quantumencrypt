# Review HB: vendored Terraform parser, TLS code of the probe (pin 7691e3b)

## 1. Role and files

I am an AI reviewer. Reviewer and author may be the same family of model, so shared blind spots are possible. I did not look at the second reviewer's work or at earlier reports.

| File | SHA-256 | Read |
|---|---|---|
| `vendor/hcl-edit/src/parser/expr.rs` | `aa48382c5328769134792725c77829efc7de8b491b12266792540f3f713829f5` | in full |
| `vendor/hcl-edit/src/parser/template.rs` | `0ee11ae71f23145416e7c4117a5c00c29e901354f7733e8c11eee5951e416eb6` | in full |
| `vendor/hcl-edit/src/parser/nesting.rs` | `86ebd837866cc264c0161e58cfd3c939d8a1dd726f305f2ac1226186efee96ce` | in full |
| `crates/aegisq-probe/src/tls.rs` | `ff6f21cac66f9d6db685167eb059518191652e369f92867f2e7d051f232e2606` | in full |
| `crates/aegisq-probe/src/legacy.rs` | `6c0a764280566750a21c019909db9f51702b7f94b4bed4ecede7ae510bf21819` | in full, except most of its unit tests |
| `crates/aegisq-probe/src/lib.rs` | `294f40fc406fa6e2ccf8e96d2a3cf0f2fdaa34421f72a3801bcdab50cfc761ca` | in full, except the SSH reporting and the tests |

Also read: the parser's `string.rs`, `structure.rs`, `trivia.rs`, `number.rs`, `repr.rs`, `pratt.rs`, most of `state.rs`; `tls12.rs`; the parse and warning code of `kms/terraform.rs`; threat model rows T8, T13 to T16; `vendor/README.md`.

The published crate came from static.crates.io (the one outside request, named in the task). Its SHA-256 is the expected `b90ff706...`. The vendored folder differs from it only in the three parser files, `rustfmt.toml` and the two files left out.

### The comparison program `bin/aegisq-old` is not the old candidate for Terraform

`$S/bin/aegisq-old` contains the parser of the PIN. `src-old` has no text "fewer object keys", but the program has it and refuses a file of 6,000 keys with it. `build.log` shows why: the second build, in the same target folder, compiled the AegisQ crates of `src-old` but not `hcl-edit`. Any "older, not new" result for `.tf` files taken with that program is unreliable. For "old" below I compiled the `src-old` parser on its own.

## 2. Findings

### HB-1, medium: the limit on key comparisons counts bytes, not work, so a 379 KB file takes about half a CPU minute

- Place: `vendor/hcl-edit/src/parser/nesting.rs`, `check_object_key`; called from `expr.rs`, `object_items`.
- New or older: the slowness is older (no limit at all in 328392d). The limit that should end it is new and does not.
- Input: one object with 2,890 keys, each a long sum that differs only at its end. Generator: `python3 -I py/plus.py t6/a.tf 2890 59`, that is
  `'x = {\n' + ''.join('(' + 'a+'*59 + f'b{i:05d}) = 1\n' for i in range(2890)) + '}\n'` (378,598 bytes).
- Command: `aegisq-pin scan --fail-on high t6`
- Observed: accepted, exit 0, "Coverage: complete". The machine was shared and loaded.

| Input | Size | CPU time | Wall time |
|---|---|---|---|
| 2,890 keys of 59 terms, run 1 | 379 KB | 25.6 s | 36.8 s |
| the same, run 2 | 379 KB | 32.8 s | 51.9 s |
| 2,500 keys of 60 terms | 333 KB | 24.3 s | 35.1 s |
| 5,700 keys of 10 terms | 188 KB | 11.6 s | 14.6 s |
| three copies of the first file | 1.1 MB | stopped at 115 s | |

  Parser alone: lists as keys (`[0,0,...,10001]`) took 5.8 s at 342 KB and 23.8 s at 2.9 MB. Plain names of the same sizes took under 0.2 s, so the limit is right for those.
- Cause: the charge is `keys * 2 * (1 + key_len / 32)`. That fits comparing bytes of a name. A key can be an expression, and comparing two of those visits every node of both trees. `a+` makes two separately allocated nodes in two bytes, so one unit of the budget stands for 15 to 30 nodes, most of them cache misses. The parser does not look at the clock, so the 120 s limit does not help inside it.
- Suggested fix: charge the length in bytes for a key that is not a plain name, for example `1 + key_len` for `ObjectKey::Expression` and the present formula for `ObjectKey::Ident`. Add a regression test with the input above. Real files have few expression keys.
- List A. This is the "budget that counts steps and not work" case, in a gated file and in the patch made for exactly this. The time is still bounded for each file, which is why it is not high.

### HB-2, low: a second certificate that the narrowed ClientHello cannot fit is taken for "there is none", and the probe says complete

- Place: `tls12.rs` `says_none`, used in `tls.rs` `in_the_clear` and `other_key`; the group list is `EXTENSIONS` in `legacy.rs`.
- New or older: the TLS 1.0/1.1 path is new; 328392d did not ask such servers at all, and by its code said nothing either. The TLS 1.2 and 1.3 paths are older (from the code; not run on old).
- Input: OpenSSL 3.0 `s_server` with two certificates (`py/tls.py`, `py/tls3.py`), `--fail-on-incomplete`.

| Server | Certificates | Reported | Exit |
|---|---|---|---|
| TLS 1.0, TLS 1.1, or both | RSA + P-256 | both | 0 |
| TLS 1.0, TLS 1.1, or both | RSA + P-521 | RSA only | 0 |
| TLS 1.0, only 3DES for its EC key | RSA + P-256 | RSA only | 0 |
| TLS 1.2 only | RSA + secp256k1 | RSA only | 0 |
| TLS 1.3 only | RSA + Ed448 | RSA only | 0 |
| TLS 1.3 only | RSA + P-521 | both | 0 |

- Cause: alert 40 to the question for one kind of key is read as "no key of that kind". It also means "I have one, but not with these groups, suites or signature algorithms". The comment on `says_none` ("so these alerts are about that") is not true for these. A server with only a P-521 key, asked first, is correctly "not determined".
- Suggested fix: add secp521r1 to the groups of the TLS 1.0/1.1 ClientHello, as TLS 1.2 has it. For the rest, write down that a second certificate is found only if it fits what the probe offers. T16 now says that a server with both kinds "is asked for both".
- List B: rare servers, and the missed keys have the same class (quantum-vulnerable) as the RSA key that is reported.

### HB-3, info: Unicode space after a heredoc's end delimiter is refused

- Place: `template.rs` `heredoc_end_rest`, which only peeks, and the caller in `expr.rs`. New.
- Input: `x = <<E\nq\n\u00a0E\u00a0\n` and then a key resource.
- Observed: "HCL parse error at line 3, column 4", counted as not analysed. By my knowledge of HashiCorp's scanner, which trims such space, Terraform accepts it; I had no Terraform to run.
- Cause: the space after the delimiter is recognised as harmless but left in the input, and the caller skips only spaces and tabs.
- List B: the file is counted, nothing is hidden.

### HB-4, info: T8 does not list the new ClientHellos

`docs/THREAT_MODEL.md` T8 still says "two fixed TLS 1.0/1.1 ClientHellos" and names the extra connections as "one TLS 1.2 ClientHello, one TLS 1.3 handshake". The pin can also send the TLS 1.0 and 1.1 ClientHello again with fewer suites. T13 and `ALLOWLIST.md` do say so. List B, text only.

## 3. What held

### Parser: reading the same text twice

For each production I looked for a part that can fail without a cut after nested text and a caller that then tries something else.

| Production | Why it does not repeat nested text |
|---|---|
| quoted string, then template | the first try stops at the first `${`, so it never reads nested text |
| `-` number, then unary operator | the first try reads only space and digits |
| binary chain, traversal below a unary operator | patched; the error is returned |
| other traversals, `for` conditions, function arguments, list items | the chain ends, but the next thing required is a cut |
| `if` directive, then `for` directive | the second fails at its keyword |
| heredoc body | patched; what follows is a cut |
| block on several lines, then on one line | the first fails only at the line ending |

Measured on the pin:

- Depths 8, 12, 16, 20, 24, 40 and 60, with 20,000 random mixes each of 52 constructs, 31 innermost texts, and closed, partly closed and unclosed ends. The mean grew from 36 to 139 microseconds. Every maximum (at most 48 ms) fell below 0.1 ms on a second run.
- 177,444 further cases at depths 12, 24 and 48 with constructs in alternating pairs (every third pair): none above 40 ms.
- The published crate on `-a.b[` or `1+1+(` repeated 20 times took over 5 s; the pin took under 0.04 ms.

### Parser: the same answers as the published crate

- 1.2 million generated and damaged inputs without heredocs: the same acceptance, the same tree and the same error position in every one (about 50,000 accepted).
- 200,000 with heredocs: they differed in 3,012. I read only the examples printed, about 45. All were empty heredocs, or a delimiter with something after it on its line, where the pin does as Terraform does.
- Heredocs through `aegisq scan` (`py/heredoc.py`): empty, CRLF, indented, without a final newline, in an object value, a function argument and a template, `E,` in the body, a resource inside the body, `$${`, `$` at a line end. The key was reported at the right line each time and the resource inside the body was not.
- Refused files (`E)` as the end, 6,000 keys, unclosed template): always a warning and exit 1 with `--fail-on`.
- State: `depth` is restored on every way out. A failed attempt leaves `operator_depth` or `key_comparisons` too high only where the whole parse fails anyway. There is no nested parser with its own input.
- Attribute names made to collide in the hash of the published crate: 20,000 took 0.6 s.

### Probe

Scripted server on localhost (`py/tls2.py`, 21 cases, checked build):

- The question for the other key kind ended by a close, alert 70, alert 80, a suite not offered, SSL 3.0, a missing certificate or a trickle: each is said and gives exit 1. The trickle ended after 2.1 s with a 2 s timeout.
- Wrong lengths in the ServerHello, session ID, Certificate message, its list and entries, a record of 16,385 bytes, repeated warnings, 200 KiB of records, one-byte records: no panic, each read correctly or said.
- At most 11 connections by the code; 10 seen. Nothing was sent after the TLS 1.0/1.1 ClientHello.
- By reading: every new connection goes through the same route as the others, so one address, the target's port, its proxy, and the target's time budget.
- By reading: `accepted` needs a ServerHello with the offered version and an offered suite; `refused` needs a `protocol_version` alert, or for a TLS 1.3 group a refusal when some other handshake got through; the rest is `unknown` and makes the probe incomplete.

### Not checked

Terraform itself (not available); the second question after STARTTLS or through a proxy with a live server; the SSH, SOCKS and STARTTLS readers; SSH reporting; the later evaluation of expressions in `kms/terraform.rs`; memory use of the parser; long fuzzing.

## 4. Verdicts

| File | Verdict |
|---|---|
| `vendor/hcl-edit/src/parser/expr.rs` | approve (the call for HB-1 may need to pass the kind of key) |
| `vendor/hcl-edit/src/parser/template.rs` | approve |
| `vendor/hcl-edit/src/parser/nesting.rs` | changes requested (HB-1) |
| `crates/aegisq-probe/src/tls.rs` | approve (HB-2 as a known limit) |
| `crates/aegisq-probe/src/legacy.rs` | approve (HB-2 as a known limit) |
| `crates/aegisq-probe/src/lib.rs` | approve; the SSH reporting (`ssh_reason` to `ssh_report`), which this candidate does not change, was not reviewed |
