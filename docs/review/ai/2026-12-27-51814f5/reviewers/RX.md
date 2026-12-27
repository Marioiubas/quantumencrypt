# Reviewer RX: crates/aegisq-report/src/diff.rs, crates/aegisq-report/src/cbom_in.rs, crates/aegisq-policy/src/beside.rs
> AI review. No human reviewed anything recorded here.

## Read
- `beside.rs` 1-467 (whole). `cbom_in.rs` 1-2010; the unit tests after that were not read. `diff.rs` 1-1560; the rest (text and Markdown output) was not read, only run.
- `rules.rs` 720-1050, to see what a rule and a waiver look at. The diff of the two test files. The three packs in part. The old reports U7, U9.

## Ran
- Programs: `aegisq-new` 46c71e5f..., `aegisq-old` 3b91b372..., `aegisq-older` 4598bd33.... The first copies in `bin/` were one program under three names; no result here is from a comparison with those. My own build of `old` (in a separate target directory under `RX/`, not the shared one the brief names, because sharing it caused the mix-up) has the same sha256 as the rebuilt one.
- 13 key names x 14 references x 5 sizes x 5 kinds, each as a key and behind a certificate, with a deny rule on the name.
- 30 AES names x 32 fields under three rules, and under 29 waivers.
- 18,480 pairs of algorithm fields and 30,000 pairs of keys in `diff` (6,000 of these also with `older`; the other 24,000 with new and old only); each later key file also against itself in another order.
- 6,000 mutated files through `policy check` and `diff --fail-on-new info` in all three programs; load tests.

## Verdicts
| File | Verdict | sha256 |
|---|---|---|
| `crates/aegisq-report/src/diff.rs` | approve (lines 1-1560) | `522a5d1a7aeb3e50e0f9d32e8d508c0a2b0da1a656eb21e03eea79a4af2e6047` |
| `crates/aegisq-report/src/cbom_in.rs` | **changes requested** | `cbba2ae5314de9b8d6ba63709781549d2a87205f2243870e41c20add4324cd7b` |
| `crates/aegisq-policy/src/beside.rs` | approve | `3d2613f1f9b66096c187ef67a205791707c46b0a0d941e0061eb3d12b9d5ed82` |

## Old findings
| Id | Result | Tried beyond the original input |
|---|---|---|
| RX-2 | **partly** | Fixed where the reference leads to an algorithm component, known or not. Not fixed where it leads to a library (the first case in the old finding), or to a key, certificate, protocol, data or the key itself: see RX-1 below |
| RX-1 (old) = RA-2 | fixed | 18,480 pairs. Real AES and modulus sizes that fall, vanish or become `99999` or `RFC 8017` are "worsened". Left for digests: RX-5 |
| RA-1 | fixed | 960 components x 29 waivers. New waives 54 cases that old did not, each with the exact name (`AES-128-XTS` for `AES-XTS` with 128). `AES-128-OTHER` covers none of these any more |
| RX-3 | fixed | `AES-128*` hits 651 of 960 (old 294, older 150), none lost. Left: `AES-FF1`, `AES CBC-CS3` (own parameter set), and lists beside `CTR_DRBG AES`: list B |

## Findings

### RX-1, medium, older (rest of old RX-2), list A: a key that refers to something that is no algorithm still loses its own name and size
`cbom_in.rs`, `own_algorithm_of_key`: `let by_ref = self.of_key(Some(r), m)?;`
Input: `{"type":"library","bom-ref":"l","name":"openssl"}` and a public key `RSA-1024`, `size` 1024, `algorithmRef` `l`.
- Deny rule on `RSA-1024`: exit 0 in new, old and older. Deny rule on `classically-broken`: exit 0. All three packs, as of 2040: exit 0. No note says that the key was not understood. Only a rule on `unknown` catches it.
- The same with a reference to a secret key, a certificate, a protocol, a `data` component, the key itself, or two keys that refer to each other; and for a certificate or a protocol that uses such a key. Without `algorithmRef`: exit 1.
- A reference to nothing has the same cause. It fails as incomplete, but passes with `--allow-incomplete`.
- `diff --fail-on-new info`, 4096 and then 1024 in name and size: "unchanged", exit 0, in all three.
Cause: `of_key` is `None` when the target is no algorithm, and `?` then leaves the function. The doc comment says that "no known algorithm" is covered. The new test calls its target `openssl` but makes it an `algorithm` component, so it does not see this.
Fix: treat `None` as a reference of status unknown without names, and go on. Test with a real `library`, the key itself and a reference to nothing.

### RX-2, medium, older, list A: a key without a `bom-ref` is not read at all
`cbom_in.rs`, `Index::new` (skips components without `bom-ref`), `primary_algorithm`, `by_own_name`.
Input: a public key `RSA-1024`, `size` 1024, no `bom-ref` (it is optional in CycloneDX), no `algorithmRef`.
- Deny rule on `RSA-1024` or `classically-broken`, and all three packs: exit 0 in new, old and older. With a `bom-ref`: exit 1. An `algorithm` component without a `bom-ref` is read correctly (exit 1).
- With an `algorithmRef` to `RSA` and `size` 1024 it is plain `RSA`: rules on `RSA-1024`, `classically-broken` **and** `unknown` all pass, and `diff` calls 4096 to 1024 "unchanged", exit 0.
Cause: `keys` and `own` are looked up by `bom-ref`; `algorithm_of` has a fallback for algorithms, keys have none.
Fix: compute both from the component when it has no `bom-ref`, as `primary_algorithm` does for algorithms.

### RX-3, low, older, list B: a broken reference hides a quantum-vulnerable key
Same function, the `worst_status` condition. A public key `RSA-2048` or `ECDSA-P256` whose `algorithmRef` is SHA-1, MD5, RC4 or 3DES: only the reference is a finding. A deny rule on `RSA-2048` passes, and so do `eu-pqc-roadmap.toml` and `nist-ir-8547.toml` (as of 2040), in all three programs. `cnsa-2.0.toml` fails. The comment describes this choice. Simple to do with RX-1: drop the order of the statuses and keep "says more".

### RX-4, low, new, list B: the limit is reached at half the occurrences, and the message is wrong
`Budget::take`. One key with two findings and 100,001 occurrences: new refuses the file (exit 2) with "more than 200000 occurrences"; old and older read it. It fails closed and nothing is cut silently. Say "findings" in the message.

### RX-5, info, older than this candidate (old has it, older not), list B
`SHA-2` with `256`, then `RFC 384` or `part 300`: "unchanged". A standard's number up to 512 still counts as a digest size.

### RX-6, info, new, list B: some nonsense beside AES is no longer "worsened"
`AES`, `AES-GCM` or `AES-XTS` with `256`, then `SHA-256` or `512/256`: "unchanged" (old: "worsened"), as `sized_by` takes any 256 in the text. The status stays unknown and no real size is hidden.

## Checked without a finding
- Nothing that old or older catches with a deny rule is missed by new in the key or AES tables. In the mutated files no exit 0 in new where another program has 1, but only 13 of the 12,000 new runs gave exit 0, so that part says little about gates.
- Keys in `diff`: where new is silent and old is not, new says "resolved" and "unchanged" for a key whose own description stayed the same. That is right.
- A file against itself and against a shuffled copy: no difference.
- No panic and no other exit code in 36,000 runs.
- Load (new / old): 99,999 occurrences with two findings 1.9 / 0.6 s and 340 / 167 MB; 40,000 keys to one algorithm 2.8 / 1.2 s; 10,000 keys with 380-character names 5.3 / 0.3 s, in line with the number (2,500: 1.3 s), like the known RX-5 of the last review; 900,000 references to one key 0.2 s; 40,000 certificates to one key 2.4 / 0.8 s.
- Escape sequences, bidi marks, tag characters, HTML and backticks in names, bom-refs, places and the subject: none reaches text, JSON, SARIF or Markdown uncleaned; HTML stands escaped or in a code span.
- Duplicate bom-refs, and a negative or text `size`, are refused (exit 2, all three programs); `size` 0 and above 2^32 count as none.

## Not checked
Signed input, AI assets in `diff`, AegisQ's own CBOMs with identities beyond reading the code, `diff.rs` after line 1560 except by its output, all pairs of protocols.
