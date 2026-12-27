# Reviewer RA: diff.rs, cbom_in.rs, beside.rs
> AI review. No human reviewed anything recorded here.

## Read
- `crates/aegisq-policy/src/beside.rs` 1-467, `crates/aegisq-report/src/cbom_in.rs` 1-2096, `crates/aegisq-report/src/diff.rs` 1-2147: whole files.
- `tests/cbom_in.rs`, `tests/diff_strength.rs`: only what changed since old. `rules.rs` 380-1010 in part. STABILITY.md 130-185, POLICY.md 138-146 (the rest by search), SECURITY_ASSUMPTIONS.md: what changed.
- U7 and U9 of the last review. Not read: RESPONSE.md, reports of other reviewers.

## Ran
The first `bin/aegisq-old` and `-older` were identical to new (build error of the campaign, noticed here). Everything below was run after the rebuild, with three different sha256; the scripts check this.
- t1: 6,552 keys (reference targets x kinds x used directly, by certificate, by protocol), deny by name and by status, on new, old, older.
- t2: 1,017 pairs of sizes over about 75 algorithm names, against my own order of strength.
- t3: 18 reference forms with default flags, 3 rules, the 3 packs in `examples/policies` (`--as-of 2036-01-01`), `diff --fail-on-new low`.
- t4: 32 AES names x 22 fields x 4 modes; 7 deny and 12 waive patterns.
- t6: 4 x 20,000 random before/after components (algorithms, keys, certificates, protocols); one of these CBOMs against 3 packs, 4 deny rules and 5 waivers.
- t7, t8: occurrences 0, 1, 3, reordered, moved, removed; own and reference finding together. t5, t10: time, memory, limits.

## Verdicts
| File | Verdict | sha256 |
|---|---|---|
| `crates/aegisq-report/src/cbom_in.rs` | **changes requested** (RA-1n) | `cbba2ae5314de9b8d6ba63709781549d2a87205f2243870e41c20add4324cd7b` |
| `crates/aegisq-report/src/diff.rs` | approve | `522a5d1a7aeb3e50e0f9d32e8d508c0a2b0da1a656eb21e03eea79a4af2e6047` |
| `crates/aegisq-policy/src/beside.rs` | approve | `3d2613f1f9b66096c187ef67a205791707c46b0a0d941e0061eb3d12b9d5ed82` |

## Old findings
| Id | Result | Tried beyond the original input |
|---|---|---|
| RX-1 = RA-2 | fixed | all size pairs of about 75 names; no fall in strength missed (older missed 4 pairs) |
| RX-2 | **partly** | 12 algorithm targets are fixed; a target that is not an algorithm is not, and the original finding named a library. See RA-1n |
| RA-1 | fixed | no name with OTHER any more: deny `*OTHER*` 0 hits (old 120), waive `AES-128-OTHER` 0 (old 33) |
| RX-3 | fixed | 2,816 AES combinations: nothing denied by old or older is missed, except the OTHER names |
| RX-5 | not fixed (information, list B) | now also for keys with a reference; see RA-5n |
| RA-3..RA-7 | written down as limits | read in the documents, not run again |

## Findings

### RA-1n, medium, older, list A: a key still loses its own name and size when its `algorithmRef` leads to something that is not an algorithm
`cbom_in.rs:902` (`own_algorithm_of_key`).
Input: a public key `RSA-1024`, `size` 1024, `algorithmRef` to a component of type library or application, to another key, a certificate, or itself.

| exit code (new, old and older are the same) | rule on `RSA-1024` | status classically-broken | family rsa | 3 packs | diff 4096 -> 1024 |
|---|---|---|---|---|---|
| reference to library, application, other key, certificate, itself | 0 | 0 | 0 | 0 0 0 | 0 |
| no reference (new) | 1 | 1 | 1 | 1 1 1 | 1 |
| reference to an algorithm named `openssl` (new) | 1 | 1 | 1 | 1 1 1 | 1 |

- Nothing tells the user. Only a rule on `unknown` hits.
- A private key is caught by the rules, but `diff` 4096 -> 1024 exits 0 for it too.
- The same loss for certificates and protocols that refer to such a key. Key -> key -> RSA-2048: the rules on the name and the status exit 0.
- A reference to a missing component exits 1 only because the reference makes the input incomplete; with `--allow-incomplete` the rule misses.

Cause: `let by_ref = self.of_key(Some(r), m)?;` returns early when the reference is no known algorithm, so `own` is dropped. The comment above the function says that this case ("to no known algorithm") is covered. The tests use only `algorithm` components.
Fix (not built or tried here): treat "no algorithm behind the reference" as status unknown with no names, instead of returning. Add tests with a library, another key, the key itself and a missing target, for a key alone, by certificate and by protocol, and for `diff`.

### RA-2n, low, new, list B: `diff` says "worsened" when one of several occurrences goes away
`cbom_in.rs`, `of_component_each`. Key `ECDSA` with the OID of P-192, reference to `ECDSA`, three occurrences in one file without a line, then two. new: 1 worsened, exit 1; old, older: exit 0. Own and reference finding have the same algorithm id, so the numbering pairs one with the other. With line numbers it is right. False alarm only, never a miss.

### RA-3n, low, new, list B: a number beside AES that is no key size counts as one
`beside.rs`, `sized_by`. `AES` with `SHA-256` or `PBES2-HS256` gets the name AES-256; `AES-GCM` with `tag 128` gets AES-128-GCM. A deny rule can then hit too much. `diff` of `AES-CBC` from `256` to `SHA-256`, or from `128` to `tag 128`: unchanged, exit 0 (old: 1, older: 0). The field no longer states a size, so nothing false is said about a weaker one. Waivers do not cover more by this. POLICY.md excludes only OIDs, RFCs and dates: add "a number of another algorithm in the same field can count".

### RA-4n, low, new, list B: inputs that were read are now refused
99,000 certificates (21 MB) that share one key which says more than its reference: "repeat more than 134217728 bytes", exit 2; old and older read it. The same for one such key with 101,000 occurrences (limit 200,000), because each counts twice. The gate fails, so this is on the safe side. Say it in STABILITY.md or count before doubling.

### RA-5n, information, new for keys with a reference, list B (RX-5): time for long names
50,000 keys with names of 400 characters and a reference: `diff` 66 s, `policy check` 25 s (old 4.4 s and 2.1 s). In proportion to the number (12,500: 13 s; 25,000: 26 s). Without a reference old was as slow as new. Short names: 99,000 keys 21 s, 724 MB.

### RA-6n, information, older, list B: larger number called "worsened"
SEED and ChaCha20 128 -> 256, BLAKE3 -> 1024. Safe side; only BLAKE3 128 -> 1024 is new.

## Checked without a finding
- A CBOM against itself: unchanged only, in all versions, for the 6,552 keys and 6 x 20,000 random components. AegisQ's own CBOM against its JSON report: 6 unchanged, nothing new.
- Every case where new exits 0 and old or older 1. Rules: none (0 components lost for 3 packs, 4 deny rules, 5 waivers; only the rule on `unknown` hits less, because the key is now named). `diff`: three classes: the weak own name was already reported before, so a changed reference adds nothing; the text fields of RA-3n; a size that only repeats the name. I read a sample of the first class, not all of about 500.
- Places stay with their findings for 0, 1 and 3 occurrences, reordered, moved, mixed with other components. Lost places give a note and are not "resolved".
- Waivers: against old, only `AES-128-XTS` covers more, and these are AES-128 in XTS. With 5 waivers on 20,000 random components, no component that old or older reported is exempt in new.
- 1,000,000 references to one key: 0.3 s. To 50,000 keys: 11 s, 468 MB. No panic in any run.

## Not checked
- RSA and AES together in one name beyond `RSA-AES` with 256 (gives no AES-256). Baseline files.
- Bytes altered at random (only valid CBOMs were generated). The unchanged tests.
