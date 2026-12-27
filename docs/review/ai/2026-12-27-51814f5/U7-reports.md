# U7: reports, CBOM input and diff

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `51814f58459c8dfa985eb94c313ce973f59638e5b9ebd71bca26752f473594af` ("new"), compared with `6edadcd` ("old") and `b6f67ba` ("older"). Reports: [RA](reviewers/RA.md), [RX](reviewers/RX.md) (adversary), [V](reviewers/V.md) (lead).

## Verdict

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-report/src/cbom_in.rs` | `cbba2ae5314de9b8d6ba63709781549d2a87205f2243870e41c20add4324cd7b` | **changes requested** | none | list A: RX-1 = RA-1n, RX-2 medium. List B: RX-3, RA-2n, RX-4 = RA-4n low; RA-5n info |
| `crates/aegisq-report/src/diff.rs` | `522a5d1a7aeb3e50e0f9d32e8d508c0a2b0da1a656eb21e03eea79a4af2e6047` | **approved** | none | list B: RX-5, RA-6n info |

`json_in.rs` is unchanged and was approved earlier.

## Read and checked

RA read both files whole. RX read `cbom_in.rs` 1-2010 and `diff.rs` 1-1560, and ran the rest. RA ran 6,552 keys, 1,017 pairs of sizes and 80,000 random pairs of components; RX 48,480 pairs in `diff` and 6,000 altered files. No panic; a CBOM against itself shows no change; no rule misses in new what old or older catches.

## List A

### RX-1 = RA-1n, medium, older, the rest of RX-2 of the last review: a key that refers to something that is no algorithm loses its own name and size
`cbom_in.rs:902` (`own_algorithm_of_key`): `let by_ref = self.of_key(Some(r), m)?;`

Input: a public key `RSA-1024`, `size` 1024, `algorithmRef` to a component `{"type":"library","bom-ref":"l","name":"openssl"}`. The lead repeated these with the library:

| Check | with the reference (new, old, older) | without it (new) |
|---|---|---|
| deny rule on `RSA-1024` | exit 0 | exit 1 |
| deny rule on `classically-broken` | exit 0 | exit 1 |
| the three packs, as of 2036 | exit 0 | exit 1 |
| `diff`, 4096 then 1024 | exit 0 | exit 1 |

The same for a reference to an application, a certificate, another key or the key itself, and for certificates and protocols that use such a key. No message says so; only a rule on `unknown` hits. A reference to nothing is saved only by "incomplete".

**Cause:** `of_key` is `None`, and `?` leaves the function before the key's own name is read. The comment above it, and `docs/STABILITY.md` ("A key with an `algorithmRef` is also read by its own name and OID"), say otherwise. The new test in `tests/cbom_in.rs` from line 2162 names its target `openssl` but makes it an `algorithm`, so it does not see this.
**Fix:** treat `None` as a reference of unknown status without names, and go on. Test a library, another key, the key itself, a certificate and a missing target, each for the key alone, by certificate, by protocol, and in `diff`. Not built.

### RX-2, medium, older: a key without a `bom-ref` is not read
`cbom_in.rs`, `Index::new`, `primary_algorithm`, `by_own_name`.

`bom-ref` is optional in CycloneDX. A public key `RSA-1024` without one and without `algorithmRef` passes the rules on name and status and the three packs, exit 0 in all three programs; only a rule on `unknown` hits. With an `algorithmRef` to `RSA` even that one passes, and `diff` from 4096 to 1024 gives exit 0; the packs hit there. With a `bom-ref`: exit 1. Repeated by the lead.

**Cause:** what a key says itself is looked up by its `bom-ref`.
**Fix:** work it out from the component where there is none, as `primary_algorithm` does for algorithms. Not built.

## List B

- **RX-3, low, older.** A key `RSA-2048` with an `algorithmRef` to SHA-1: only SHA-1 is a finding. A rule on `RSA-2048` and the packs EU and NIST pass. The comment in the code describes this choice. Simple to do with RX-1.
- **RA-2n, low, new.** A key `ECDSA` with the OID of P-192 in several places without line numbers: when one place goes away, `diff` says "worsened". A false alarm.
- **RX-4 = RA-4n, low, new.** One key with two findings and 101,000 occurrences is refused with "more than 200000 occurrences" (exit 2), because each counts twice. The safe side; the message is wrong.
- **RX-5, info.** `SHA-2` with `256`, then `RFC 384`: unchanged. **RA-6n, info, older:** SEED, ChaCha20 and BLAKE3 with a larger number are "worsened". **RA-5n, info:** 50,000 keys with names of 400 characters take `diff` 66 s, in proportion to their number.

## Old findings

RX-1 = RA-2: **fixed**. RX-2: **partly**, see list A. RX-5: not fixed, stays a limit. RA-3 = RX-4, RA-4, RA-5: the texts in `docs/STABILITY.md` are accepted. RA-6 and RX-6 = RA-8: the texts in `docs/SECURITY_ASSUMPTIONS.md` are accepted.

## Not checked

Signed input, AI assets in `diff`, baseline files, all pairs of protocols.
