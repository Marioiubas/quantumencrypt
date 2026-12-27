# Reviewer RA: crates/aegisq-report/src/diff.rs, crates/aegisq-report/src/cbom_in.rs, crates/aegisq-policy/src/beside.rs
> AI review. No human reviewed anything recorded here.

Candidate 6edadcd ("new") against b6f67ba ("old").

## Verdicts
- diff.rs `5450bc98f6c41edcc47ca39549777b7a713413a2a0a72dd956f9099e8aee7ff1`: changes requested (RA-2)
- cbom_in.rs `682c4b33882f1c56ac7a4dc71518c47d6f1785db2bd5f5d136167ff21bfb2f66`: approve, with limits to write down (RA-3, RA-6)
- beside.rs `dfd5678d9ac0cdb368a5864964d1a304eaef97fc38a742ed13023337e091357a`: changes requested (RA-1)

## Read
- The diff to the previous candidate. diff.rs 1-1560 (product code; the text and Markdown renderers from 1560 on only in part), cbom_in.rs 1-1930, beside.rs whole.
- Beside them: `assess`, `worst_status`, the matching of rules in rules.rs (690-1100), the writer of keys and certificates in cbom.rs, `algorithm::aes`, and the parts of STABILITY.md, POLICY.md and SECURITY_ASSUMPTIONS.md on `diff` and CBOMs. There is no docs/DIFF*.

## Ran (both programs)
- 60,000 generated pairs of algorithm components, old against new, every kind of difference looked at by sample. "Improved" became "worsened" 1,979 times, "worsened" became "unchanged" 75 times (RA-2 and a few that are right), "unchanged" became "worsened" 32 times. No panic.
- All 2,700 combinations of 5 priorities and 6 statuses on each side with a size that is the same, larger or smaller. New: 0 differ from the documented order. Old: 435 did.
- 12,000 key components with and without `algorithmRef`, and 12,000 pairs of them. No finding is lost. A key without a reference gets the status of the same key with one, but for a public or private key called `AES-256`, which stays `unknown` (right).
- 1,785 AES components (name, size, mode) under 36 exact rules with the right answer worked out apart, and 24 more rules compared between old and new. No deny rule lost a finding, and none of the 18 exact waivers was too wide. Exact deny rules missed 267 components in old and 14 in new, all 14 of them XTS (RA-1).
- 675 fields cut at 60 to 257 characters of 1 to 4 bytes; the old and new reports of examples/ as JSON and CBOM in all six orders (304 unchanged each time); about 60 cases by hand; time (below).

## Findings

**RA-1 (medium, new, list A): AES in a mode that CycloneDX calls "other" gets the invented name `AES-128-OTHER`, and a waiver for one such mode exempts the others.** beside.rs:153. `sized_by` calls `aes(bits, a.mode)`, but `a.mode` is the CycloneDX value, which is `other` for XTS, KW, OCB, SIV and GCM-SIV.
Input: `AES-XTS` and `AES-KW`, each with parameterSetIdentifier `128`, and a deny rule on family `aes`.
- `waive algorithm = ["AES-128-OTHER"]`, the name the report prints for the key wrap: old exempts neither (exit 1), new exempts both (exit 0). `["AES-KW", "AES-KW-128"]`, which covered only AES-KW in old, now covers nothing.
- `deny algorithm = ["AES-128-XTS"]` misses `AES-XTS` with 128 in both (exit 0), though POLICY.md says that a rule sees the name with the parameter set; for `AES` with `128` and `xts` it matches.

Fix: take the mode from the name, or leave `other` to the text that old used (`AES-XTS-128`).

**RA-2 (low, new, list A): a number that is no size, but larger, is no longer "worsened".** diff.rs, `falls`, the arm with `larger`. RSA `2048` then `99999`; AES `128` then `1281`; SHA-2 `256` then `2240`; Camellia `256` then `1280`. Old: worsened, exit 1. New: unchanged, exit 0. The comment of `weaker` still says that a size "no longer given or understood" counts. The exception was meant for BLAKE2b with 256. A smaller size beside the large number (`65537, 1024`) is still seen.
Fix: only for digests, and only up to 512.

**RA-3 (medium, older, list B): when the later CBOM leaves out what made a finding broken, the finding is "improved" and the gate passes, unless it was a size, a curve or a stated level.** diff.rs, `moved`. Same output in old and new, exit 0 with `--fail-on-new info`:
- `AES-256` with mode `ecb`, later without a mode: critical to info
- `MyAlg` with the OID of SHA-1 (or of sha1WithRSAEncryption, or RSA), later without an OID: critical (high for RSA) to low
- TLS with version `1.0`, later without a version: critical to low

This is what XP-1 closed for sizes. STABILITY.md names curve and parameter set only, so no text is false, but a reader will not expect it. Say it there, or treat a field that is gone in the same way.

**RA-4 (low, new, list B): something better can now be "worsened".** Since weakness is asked before "improved", one smaller number outweighs a removed break: a certificate with SHA1withRSA and 4096 bits, later SHA256withRSA and 3072 (critical to high), and `AES` with 256 and `ecb`, later 128 and `gcm` (critical to low). Old: improved. It errs on the safe side; STABILITY.md should say so.

**RA-5 (low, new for keys without algorithmRef, list B): a larger key can be "new".** A public key called `RSA` (or `DH`, `DSA`) without algorithmRef, 1024 bits and later 2048: old "unchanged" (it saw nothing), new one "resolved" and one "new", exit 1. The size goes into the name, and the name into the identity. Keys with a reference did this already. A key called `my RSA key` is matched.

**RA-6 (low, new, list B): the free name of a key can make it look post-quantum.** cbom_in.rs, `algorithm_of_key`. A public key called `Dilithium team TLS key` with size 2048 and no algorithmRef: old `unknown`, new `reduced-margin`, so `deny status = ["unknown"]` fails in old and passes in new. `ML-KEM-768` with size 2048 becomes `quantum-resistant`. The size fits neither. Fix, if wanted: a stated size that does not fit a post-quantum family makes the key unknown at best.

**RA-7 (low, older, list B): a field is cut at 64 characters without a note.** beside.rs:229. `RSA` with `2048`, 62 spaces and `1024`: the status is `classically-broken`, but a deny rule on `RSA-1024` misses it, and a waiver `["RSA", "RSA-2048*"]` covers it. With one space the deny rule matches. A rule on the status still catches it. Same in old. The cuts themselves are right at multi-byte characters.

**RA-8 (info, new, list B): the `bom-ref:` location.**
- SECURITY_ASSUMPTIONS.md says that only a pattern for everything or one that starts with `*` matches it. `[a-z]*/**` and `?om-ref:crypto/**` do too.
- `paths = ["crypto/**"]` no longer selects these findings. For a deny rule that is a violation less than before, as the text now says.
- In SARIF, `uri` is now `bom-ref:crypto/...`, which reads as a URI with the scheme `bom-ref`. Whether a consumer refuses that was not checked. Fingerprints of findings without a place do not change; those of keys without algorithmRef do.

## Answers to the other questions
- Order in `moved`: right for every combination. Less urgent with a worse status is "improved", as documented; I found no way for a scan to produce it.
- NIST level: a fall is seen where the algorithm is rated; the exceptions are the ones STABILITY.md states.
- Work is bounded and linear. A key without algorithmRef now costs what an algorithm component does: 60,000 keys with names of 240 characters on each side took 102 s (old: 6 s); 20,000 took 29 s, and as many algorithm components 23 s in both. Native reports of 50 MB with very long fields are faster than before (3 to 8 s against 5 to 11 s).
- The name of a key now reaches the JSON output of `policy check`. A test name with an AWS key ID, a password, a token and control characters came out masked and cleaned.

## Not checked
The renderers, `--require-signed`, AI assets, suppression in `diff`, probe reports, memory use, and uploads of SARIF.
