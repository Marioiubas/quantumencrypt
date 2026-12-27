# Reviewer RX: aegisq-report/src/diff.rs, aegisq-report/src/cbom_in.rs, aegisq-policy/src/beside.rs
> AI review. No human reviewed anything recorded here.

Candidate 6edadcd ("new") against b6f67ba ("old").

## Verdicts
| File | sha256 | Verdict |
|---|---|---|
| crates/aegisq-report/src/diff.rs | 5450bc98f6c41edcc47ca39549777b7a713413a2a0a72dd956f9099e8aee7ff1 | changes requested (RX-1) |
| crates/aegisq-report/src/cbom_in.rs | 682c4b33882f1c56ac7a4dc71518c47d6f1785db2bd5f5d136167ff21bfb2f66 | changes requested (RX-2) |
| crates/aegisq-policy/src/beside.rs | dfd5678d9ac0cdb368a5864964d1a304eaef97fc38a742ed13023337e091357a | changes requested (RX-3) |

## Findings

**RX-1 (medium, new, list A). A size that is no longer understood is "unchanged" when the text has a larger number in it.**
diff.rs:846-848. Input: one algorithm component, same bom-ref and name, `parameterSetIdentifier` before and after:
`RSA` 2048 -> `PKCS#1 v2.2 (RFC 8017)`; `DH` 3072 -> `RFC 7919`; `AES` 256 -> `ISO/IEC 18033-3`, `512` or `2048`;
`SHA-2` 256 -> `1024`; `Camellia` 256 -> `1024`. `diff --fail-on-new low`: old "worsened", exit 1; new "unchanged", exit 0.
Also through a certificate whose key and signature refer to that RSA component.
The altered-file run hit it too (`AES` 128 -> `2026-13-45T99:99:99Z`).
Cause: `larger` lets the loss of known bits pass whenever `size_in`/`modulus_in` finds a larger number, and the number of a
standard or a year is one. The doc comment of `weaker` (diff.rs:961) says that a value "no longer given or understood" is worse.
Fix: use `larger` only where the table lacks bits for a real size of that family (the BLAKE2b case it was made for), and
otherwise count lost bits as a fall.

**RX-2 (medium, older; the fix of XP-5 is incomplete, list A). A key loses its own name, OID and size if it has any `algorithmRef`.**
cbom_in.rs:884-885. Input: public key named `RSA-1024`, `size` 1024, `algorithmRef` to a component that exists and is
no known algorithm (a library `openssl`, or an algorithm called `asymmetric key`) or is another one (`SHA-512`, `EC`), or to a plain
`RSA` where the key has no `size`. Rules: deny `algorithm = ["RSA-1024"]` and deny `status = ["classically-broken"]`.
Old and new: exit 0, no entry. Without the ref: old exit 0, new exit 1 (both rules).
The same key behind a certificate's `subjectPublicKeyRef` or a protocol's `cryptoRefArray`: the same result.
All three packs in examples/policies pass it too. `diff`: such a key named `RSA key` going from 2048 to 1024 is "unchanged", exit 0;
without the ref new says "worsened", exit 1. A dangling ref also gives no entry, but there the gate fails as incomplete.
Fix: read the key's own name, OID and size as well, and take the worse of the two.

**RX-3 (low, older; the fix of XP-2 is incomplete, list A if beside.rs is changed anyway, else B). `128` is not joined to other AES names.**
beside.rs:149 asks for `a.mode.is_some()`. `Rijndael`, `Advanced Encryption Standard`, `AES cipher`, `AES-CMAC`, `AES-Wrap`,
`AES-EAX`, `AES-GMAC` with `parameterSetIdentifier` 128: rule `AES-128*` and pack cnsa-2.0 exit 0 in both.
`AES` and `AES-GCM` with 128 exit 1 in new. `AES-GCM` with a list (`128,256`, `128/192/256`) also exits 0 in both, although
`AES` with mode gcm and the same list exits 1.
Fix: drop the mode condition, and read each number of a list.

**RX-4 (info, older, list B). A broken value that is no longer given is mostly "improved".**
diff.rs, `moved`. TLS version 1.0 -> no version; `AES` mode ecb -> no mode; `RSA` 1024 -> `RFC 8017`: "improved", exit 0, in both.
`DSA` 1024 -> no size and (new only) `HMAC` MD5 -> no digest are "worsened". Nothing in the file shows an improvement.
Say in the docs that a broken value which is left out reads as improved.

**RX-5 (info, new, list B). Keys without `algorithmRef` now cost time each.**
Result of XP-5 (cbom_in.rs, `algorithm_of_key`). `policy check` of 55,000 keys with a 390-byte name (31 MiB, near the limit of 32):
old 2.2 s, new 49 s and 282 MiB. Linear. With the name `RSA-2048` it is slight: 40,000 keys, old 2.0 s, new 2.9 s.
A cache by name, OID and size would remove it.

**RX-6 (info, new, documented, list B). A deny rule with `paths` no longer sees a component without a place.**
bom-ref `src/a.c#rsa`, no occurrence, deny `paths = ["src/**"]`: old exit 1, new exit 0. SECURITY_ASSUMPTIONS.md:100 says so and
the output warns that the place is not known. A waiver for `**/tests/**` still covers `bom-ref:pkg/tests/rsa`, also as documented.

## What was read
beside.rs 1-457; cbom_in.rs 1-2016 (tests skimmed); diff.rs 1-1720 (not the end of the Markdown output, nor the tests);
rules.rs 1-1130; recognised.rs 1-120; parts of docs/POLICY.md and SECURITY_ASSUMPTIONS.md; the diff of the three files.

## What was run (old and new on the same input)
- Policy: 1,911 table cases; none that old catches is missed by new. Path cases and 7 waiver cases by hand (name against size, list, certificate, protocol): no waiver covered more.
- `diff`, ordered pairs: 120,360 of algorithms; 25,440 each of keys with a ref, keys by name, and certificates; 380 of certificate
  signatures. About 25 protocol pairs by hand, not a full table. Old fails and new passes: 211 algorithm pairs and 4 certificate pairs.
  RX-1 is the cause of those looked at in AES, Camellia and SHA-2. Others looked at were broken before and after, or the same
  algorithm spelled in another way. The 211 were sorted by group, not each by hand.
- 12,000 altered files (CBOM of another tool, own CBOM, native report), each through `diff` both ways and `policy check`:
  exit codes 0, 1, 2 only; no panic, no hang, no control character in the output. About 60 % were refused with exit 2.
- Control, bidi, HTML, Markdown and `::error` text in names, bom-refs, places, versions and more, to text, Markdown, JSON and SARIF
  (`policy check`): all cleaned or inside a code span whose fence is long enough.

## Time and memory (policy check unless noted; machine shared, so times are rough)
| Input | Sizes | New | Old |
|---|---|---|---|
| components, `diff` | 20k / 40k / 80k | 2.0 / 4.2 / 8.6 s, 391 MiB | 3.0 / 3.5 / 7.8 s |
| distinct long names, `diff` | 20k / 40k / 80k | 6 / 13 / 21 s | 5 / 13 / 22 s |
| references to one component, `diff` | 100k / 300k / 900k | 0.1 / 0.1 / 0.7 s | 0.1 / 0.2 / 0.6 s |
| one name and field, `diff` | 1 / 4 MiB | under 0.1 s | under 0.1 s |
| keys to one algorithm, 390-byte name | 2.5k / 5k / 10k | 2.3 / 4.0 / 7.4 s | 1.7 / 3.5 / 8.0 s |
| keys without a ref, 390-byte name (RX-5) | 2.5k / 5k / 10k | 2.0 / 4.3 / 9.4 s | 0.1 / 0.2 / 0.4 s |
| rings of keys, protocols, certificate and key; nested, `diff` | 2k / 8k / 32k | at most 0.3 / 0.9 / 5.2 s | at most 0.2 / 0.9 / 3.6 s |
| native, long fields, `diff` | 1 / 4 / 16 MiB file | 0.1 / 0.3 / 1.4 s | 0.2 / 0.5 / 2.4 s |
| native, distinct findings, `diff` | 10k / 20k / 40k | 0.7 / 2.3 / 3.3 s | 1.0 / 1.6 / 3.6 s |

A file of 32,000 certificates, keys and protocols each (26 MiB) was not finished by old `diff` in 100 s and was not run on new;
at 2,000 and 8,000 both grow in line with the size (new 5.7 and 24 s, old 5.5 and 21 s).

## Not checked
Signed inputs; AI assets in `diff`; ordered pairs of protocols and of native reports
as full tables.
