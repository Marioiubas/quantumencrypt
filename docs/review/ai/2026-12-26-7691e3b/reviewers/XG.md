# Review XG: adversary on policy check, diff and signed reports

## 1. Role and what was read

I am an AI reviewer. Reviewer and author may be the same family of model, so
shared blind spots are possible. My role is adversary: I try to break things and
give no approval. Pin 7691e3b, compared with 328392d ("old"). All results come from the
built programs `bin/aegisq-pin`, `bin/aegisq-old` and `bin/aegisq-pin-checked`.

| File | SHA-256 | Read |
|---|---|---|
| `crates/aegisq-report/src/diff.rs` | `5d4c23e207d84276ac8f9a5eb3c15de708a513536d867e89c3bc4585c8e46f34` | in full except tests |
| `crates/aegisq-report/src/cbom_in.rs` | `6f3504f6f7ad5bf1eb9f18af19fe7540324cc224df6bc3c2273b0acaee4e29d9` | in full except tests |
| `crates/aegisq-report/src/attest.rs` | `23bc865529323aa8e353a50013c425ceff74e89122a3580902d27d5b06e794c5` | in full except tests |
| `crates/aegisq-report/src/schema.rs` | `54b4bac31098537bb02c101c00993097832c7e647c25661f344fe671f8df56d2` | in part (lines 1-60) |
| `crates/aegisq-policy/src/beside.rs` | `034b32160465486e68016c34397ea9ff03262022fb73c88075e958b652e5d65a` | in full |
| `crates/aegisq-policy/src/rules.rs` | `681f15b9226be041a2028ec2a770fdcdc759c92ec0b5a77dbfc521697c81650e` | in part (about half) |
| `crates/aegisq-policy/src/evidence.rs` | `bb7121de5bb5b306857c2100124e385fb0556d55179a5f42b7c55babc1596757` | in part (lines 1-330) |
| `crates/aegisq-core/src/recognised.rs` | `09a9bac2c8bd41c9f8ed4d7b8194bc4b2d5506f65a220d68470b550ead65a1fa` | lines 1-118 |
| `crates/aegisq-core/src/algorithm.rs` | `2774952378788f1d3f10a02fd14646c4ef2572c2175b7549985968393b51685a` | in part: change since 328392d, function list, curve table |
| `crates/aegisq-core/src/algorithm/names.rs` | `768aca4579067e28bb7299e81209f458200baf436bf1643f036f78756bb55c4b` | in part: change since 328392d, size rules, some tables |
| `crates/aegisq-core/src/one_reading.rs` | `d216139af67d14745debb0e88c01f8e8a43805c906d71692288e43c29731d52f` | in full except part of the tests (extra) |
| `crates/aegisq-cli/src/cmd/diff.rs` | `79b58223feeb47e0a337e6dc2ede2003a4375d869e379c47a0c3249ed1b39b36` | in part, lines 100-200 (extra) |

Not read: docs/review/ai, docs/CANDIDATE.md, other reviewers' folders, git log, held-out sources.
Scripts and inputs are in this folder. `lib.py` builds a CycloneDX 1.6 CBOM with one component for each
line below, in `src/x.c` line 1.

## 2. Findings

### XG-1: a smaller key size is "unchanged" once the bits are rated. Medium, NEW, list A

`crates/aegisq-report/src/diff.rs:705` and `:723` (`Strength`).

Input: before and after are the same component (same bom-ref, name and location); only the
named field changes.

    aegisq diff before.json after.json --fail-on-new low

| Name | Change | pin | old |
|---|---|---|---|
| `3DES` | parameterSetIdentifier 168 -> 56 (also 168 -> 112) | unchanged, exit 0 | worsened, exit 1 |
| `AES-CBC` (also AES-GCM, Camellia-CBC, Twofish, Serpent) | parameterSetIdentifier 256 -> 128, classicalSecurityLevel 128 in both | unchanged, exit 0 | worsened, exit 1 |
| `Blowfish`, `RC2`, `CAST5` | parameterSetIdentifier 128 -> 40, classicalSecurityLevel the same in both | unchanged, exit 0 | worsened, exit 1 |
| `ECDSA` | parameterSetIdentifier 192 -> 160 | unchanged, exit 0 | worsened, exit 1 |
| `ECDSA` | parameterSetIdentifier P-192 -> secp160r1 | unchanged, exit 0 | worsened, exit 1 |

(Rows with exit codes checked one by one: 3DES 168 -> 56, AES-CBC, ECDSA 192 -> 160 and
P-192 -> secp160r1. The others were checked by the `change` field only.)

pin does add "1 unchanged finding(s) have another line or value than before", and
`other_evidence` is true in JSON. The gate still passes. The input of the
AES and Blowfish rows is uncommon: a tool that lowers the stated level together with the size is
caught (AES-CBC 256/256 -> 128/128 is "worsened"). The 3DES and ECDSA rows need no stated level.

Cause: the number of a parameter set is only kept when `classical_bits` is none, and is
ignored when the bits are rated. The rating can be a flat table value (3DES 112, all EC sizes
160 to 223 are 80, `beside.rs:114`) or the CBOM's own unchanged claim.
A comment documents that curves with the same bits are alike. It does not cover a size of the
same algorithm that falls.

Suggested fix: when the bits are equal, compare the leading number within one
family for ciphers and MACs, and for EC when both sides are a plain size. If 3DES is
left out on purpose (168 and 192 are the same key with and without parity), say so.

Why A: a gate that failed on a decline at 328392d now passes and says "unchanged".

### XG-2: SHA-3 with its size beside the name is compared the wrong way round. Medium, older, list A

`crates/aegisq-report/src/cbom_in.rs:651`, with `algorithm/names.rs:1092`.

| Name, parameterSetIdentifier | pin and old |
|---|---|
| `SHA-3`, 512 -> 256 (also 384 -> 256) | **improved** (unknown -> quantum-resistant), exit 0 |
| `SHA-3`, 256 -> 512 (also 256 -> 384) | **worsened** (quantum-resistant -> unknown), exit 1 |
| `SHA3`, 512 -> 256 | improved, exit 0 |
| `SHA-2`, 512 -> 256 (control) | worsened, exit 1: right |

Name plus size is the ordinary way to write a hash in CycloneDX.
Cause: bare `SHA-3` is read as SHA3-256. The default 256 then counts as the name's own size, so
384 or 512 beside it is "another value than the name's", `unclear` is set and the status is
`unknown`. `diff` decides by status first.
Suggested fix: a size that was filled in as a default is not the name's own; let the field
decide, so that SHA-3 with 512 is SHA3-512.
Why A: "improved" and "worsened" are false statements about a common input, and the
gate is wrong in both directions.

### XG-3: MD5 -> SHA-1 in a certificate signature is "worsened". Low, NEW, list B

`diff.rs:768`. Certificate signed with `MD5withRSA`, later `SHA1withRSA`, key RSA-2048 in both:
pin "worsened", exit 1 with `--fail-on-new low`; old "unchanged", exit 0. SHA-1 -> MD5 is
"worsened" in pin, which is right and better than old. TLS 1.0 -> 1.1 is "worsened" in both.
Cause: any broken entry that was not there before counts as worse, without a rank. It errs on
the safe side, so it can be written down. The same holds for `HMAC` with
parameterSetIdentifier MD5 -> SHA-1 (older).

### XG-4: weak sizes in spellings that are not read pass today's rule. Low, older, list B

`nist-ir-8547.toml`, `--as-of 2026-12-26`: exit 0 in pin. The control `RSA` with 1024 exits 1.

- parameterSetIdentifier of `RSA`: `2048,512`, `0x400`, `128 bytes`, full-width digits.
- names: `RSA Key Pair 768`, `ElGamal-1024`, `ECDSA-192`, `ECDSA-160`, `RSA-155`, `EXPORT RSA`.

They keep the status quantum-vulnerable, are listed as PENDING, and fail from the
pack's later dates on (exit 1 at 2036-01-01). Nothing says that a size was not understood.
`ElGamal` with 1024 and `ECDSA` with 192 in the parameter set are caught in pin and were not in old, so
the same key passes or fails by where the size stands. AegisQ itself forms the name `ECDSA-192`
(`beside.rs`, `sized`), but does not read it back as weak.
Why B: spellings not known yet; the status is not false, only less than it could be.

### XG-5: protocol versions that are not understood are not mentioned. Low, older, list B

`cbom_in.rs:943` (`versions`). TLS with version `0x0301`, `769`, `3.1`, `<1.2`, `up to 1.2`,
type `dtls` 1.0, IKEv1, and WEP or WPA 1 have the status unknown, as TLS 1.2 has, and match no
rule for old protocols. In `diff`, TLS 1.1 -> `0x0301` is "improved" and 1.2 -> `0x0301` is "unchanged"
without a note. `Versions::understood` is known at that point but only affects the
post-quantum offer. Suggestion: a note on stderr with the count of versions not understood.
Why B: spellings and protocols not known yet. The word "improved" for 1.1 -> `0x0301` is
the weakest part of this and worth a note in the documentation.

### XG-6: a waiver by name covers a component that contradicts the name in another field. Low, older, list B

Waiver `algorithm = ["RSA-2048"]`; component `RSA-2048` with classicalSecurityLevel 40, or
with OID text `sha1WithRSAEncryption`. The finding is waived, and there is no
`recognised` entry to show the contradiction (with level 40 the status is classically-broken).
Such a component contradicts itself, so it is rare. Suggested sentence for POLICY.md: a waiver by
name does not look at the stated security level or at an OID that is not a number.

### XG-7: smaller strengths that diff does not compare. Low, older, list B

- `nistQuantumSecurityLevel` 5 -> 1: unchanged, no note.
- `AES` with a related key of 256 -> 56: unchanged, no note (`with_size` drops the size).
- Certificate signature SHA384withRSA -> SHA256withRSA: unchanged, with the "another value" note.
- TLS that refers to RSA-1024 -> RSA-512: unchanged, with the note (both broken).
- LMS M32 -> M24, XMSS 256 -> 192: unchanged, with the note.

### XG-8: diff takes up to about twice as long as before on long names. Info, NEW, list B

Two copies of a 31 MiB CBOM with 1024-character names and fields: pin 41 s and 38 s, old 20 s and 20 s. A 23 MiB one
with mixed names: pin 58 s and 67 s, old 46 s and 33 s. Time grows in proportion to size (400 to 1,600 components: about five
times), and the 32 MiB cap bounds it. The machine was shared, so times are rough. No small file is slow.

## 3. What held

- (a) 338,790 generated cases (families x spellings x places): nothing that old caught
  is missed by pin, and pin calls 27,261 more "classically-broken". Canonical sizes (`1024`, `1024 bit`,
  `1024-bit`, `1024 bits`) beside every RSA, DSA and DH name, related-key sizes, and OID with a size are all caught.
- (b) 17 waivers against 577 weak or contradictory components: no waiver by exact name covered another size, curve,
  mode or digest, except XG-6. pin closes two gaps of old (`rsaEncryption` and `RSASSA-PSS` with a 1024-bit key).
  A waiver that matches key material is refused (exit 2).
- (c) 12,764 pairs and 72,384 size pairs: RSA, DH, DSA, ML-KEM, ML-DSA, SLH-DSA, AES and SHA-2 fall and
  rise the right way in their usual sizes. 700 random CBOMs: reordering and moved lines change nothing; a weaker or added
  component always fails the gate; duplicate bom-refs are refused. Renumbered bom-refs give new and resolved, as documented.
- (d) 168 names and 23 contradictory property sets: none read as quantum-resistant or hybrid that is not
  (`pre-Kyber RSA`, `X25519 (planned MLKEM768)`, SIKE, Rainbow, ...).
- (e) about 55 signature cases on `verify` and 11 on `diff --require-signed`, with signatures made by my own script: other
  namespace, principal, wild cards, validity windows, concatenated signatures, trailing data, changed line ends of the report, repeated and
  case-varied keys, swapped, missing or wrongly ordered inputs. None passed that should not; pin and old agree.
- (f) no panic with the checked build on ten shapes of long or many inputs; nesting of 200 and 5,000 is refused (exit 2).
- (g) escape, bidirectional and zero-width characters, and values of key material, reach no output of `policy check`
  (text, JSON, Markdown, SARIF) or `diff` (text, JSON, Markdown), nor stderr. HTML in a path stands inside a code span.

Not checked: agreement with OpenSSH (`ssh-keygen` is not installed), ECDSA signatures, `verify --statement`
and DSSE, native reports beyond the signed pairs, CNSA and EU packs one by one, waivers by path or scope, Windows.

## 4. Verdict per file

| File | Verdict |
|---|---|
| `diff.rs` | changes requested (XG-1) |
| `cbom_in.rs` | changes requested (XG-2) |
| `attest.rs`, `schema.rs`, `beside.rs`, `rules.rs`, `evidence.rs`, `algorithm.rs`, `recognised.rs`, `names.rs` | no approval given (adversary); no list A finding |
