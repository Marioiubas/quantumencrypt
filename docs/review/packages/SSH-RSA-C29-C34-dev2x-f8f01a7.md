# G-SEC review guide: RSA and SSH public keys (C29, C32, C33, C34)

Prepared 2026-12-22 by an agent, unreviewed. **This is not a review**, and nothing in it counts as one ([REVIEW_GATES.md](../../REVIEW_GATES.md#what-counts-as-a-review)). It puts four changes to one gated file in one place, so that one reviewer can read them together. All four were made by the agent, approved or ordered by the owner as work, and have had no independent human review.

It belongs to unit U1 of [G-SEC-dev2x-f8f01a7.md](G-SEC-dev2x-f8f01a7.md). A ledger entry binds the whole of `material.rs` at one hash, so a recorded review must cover the whole file, private-key and certificate handling included, not only these changes.

## 1. What is pinned

| | |
|---|---|
| Commit | `f8f01a7eace4c9676a6e98ed92f996b123c6c8d8fbe4effc488f8a24b1017f78` (`dev/2.x`) |
| Verify at that commit | `scripts/verify.sh --full` printed "all gates passed" and exited 0 (2026-12-22) |

| Path | SHA-256 at the pin | Lines | Gate |
|---|---|---:|---|
| `crates/aegisq-discovery/src/material.rs` | `933b1d0081496497492f4131007c5ffe40f94709e914fabafac1eb2f9e757662` | 583 | **G-SEC**: the file to review |
| `crates/aegisq-discovery/src/lib.rs` | `3e08c20bd33589541e78da4cfc24354f9f63aec4fad4143957c4d75b0e970c34` | 1872 | none; read the callers of `material::` |
| `crates/aegisq-discovery/src/protocols.rs` | `d6f7f59eb7ce5884d5acce31d1e4b412fbf9eb1ed4e77ac682595180a6c4107a` | 447 | none; read `scan_ssh` and `emit_list` |
| `crates/aegisq-discovery/tests/coverage_conservation.rs` | `2d71e33bf16ff71e0951e37152304dbc52165bcf3e9af854b07b7187f0c8a118` | 865 | none; the tests |

```bash
git fetch origin dev/2.x
git checkout --detach f8f01a7eace4c9676a6e98ed92f996b123c6c8d8fbe4effc488f8a24b1017f78
git show FETCH_HEAD:docs/review/packages/dev2x-f8f01a7.sha256 | sha256sum -c
```

The changes since the last pin:

```bash
git diff 3e65cd27b3c3 f8f01a7eace4c9676a6e98ed92f996b123c6c8d8fbe4effc488f8a24b1017f78 -- crates/aegisq-discovery/src/material.rs
```

## 2. The four changes

| Id | Commits | Before | Now |
|---|---|---|---|
| C29 | `f586cf0`, `02c66d9` | A damaged RSA public key in PEM was `RSA-0` or of unknown size, and the scan was complete. RSA-PSS keys had no size | The key gets a note and the scan is incomplete. The size is read from `RSAPublicKey` directly, for RSA-PSS too |
| C32 | `d6a3b97` | The same for `ssh-rsa` lines | The same as C29 |
| C33 | `04880f8`, `77ca67e` | OpenSSH certificates and keys of unknown types were ignored, and the scan was complete | A certificate gives the key inside it and the key of its authority. What is not read makes the scan incomplete |
| C34 | `f8f01a7` | The certificate's signature was not reported. Only damaged RSA keys counted, and bytes after the end of a key were accepted | See section 3 |

## 3. Signature discovery (C34)

`ssh-rsa` has two meanings. As the type of a key it says RSA and nothing about a hash (RFC 8332, section 3). As the name of a signature algorithm it is RSA with SHA-1. AegisQ reports SHA-1 only from the second:

| Where `ssh-rsa` appears | SHA-1 reported |
|---|---|
| The type of a public key, of the key inside a certificate, or of an authority's key | No |
| The algorithm named inside a certificate's signature | Yes (`ssh.certificate-signature`); `rsa-sha2-256` and `rsa-sha2-512` give SHA-256 and SHA-512 |
| `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `CASignatureAlgorithms`, `HostbasedAcceptedAlgorithms`, and the host-key list a probed server offers | Yes, also for `ssh-rsa-cert-v01@openssh.com` |

No signature is verified. A finding says what a signature names, not that it is valid.

## 4. Questions for the reviewer

1. **Field order.** Does `ssh_authority` skip the fields of a certificate in the order of OpenSSH's PROTOCOL.certkeys (nonce, key, serial, kind, key id, principals, validity, critical options, extensions, reserved, authority key, signature)? The agent could not fetch that document. It checked the order against certificates made by `ssh-keygen` only.
2. **Nothing private in the output.** A certificate holds a key id, principals and options, which can name people and hosts. Does any path carry them, or an unknown type or algorithm name, into a finding, a note, a warning or an error? The only text kept should be a type or algorithm name from a fixed list.
3. **Sizes.** Are the sizes in `ssh_fields_fit` and `ssh_signature` right: Ed25519 32 and 64 bytes, Ed448 57 and 114, DSA 40, ECDSA points and numbers for the three curves, ML-DSA-44, -65 and -87 (FIPS 204: keys 1312, 1952, 2592; signatures 2420, 3309, 4627)? An RSA signature may be shorter than its modulus, never longer.
4. **Security keys.** `sk-` signatures must have one byte of flags and a four-byte counter after them. Is that the right form for every `sk-` type accepted here?
5. **Bounds.** Every length comes from the file. Does any length lead to a panic, an overflow or a large allocation? (`SshReader` takes slices only.)
6. **Accepting too much.** Is there malformed key data that still leaves the scan complete? Known: a point that is not on its curve, and an even or tiny RSA modulus, are not detected.
7. **RSA in PEM (C29).** Is `is_undecoded_rsa_key`, which also decides what the probe says about certificates, true for every RSA key that has no usable size?
8. **One effect on the probe.** `protocols.rs` now treats a list that starts with `-` as removed, as OpenSSH does for its configuration. The probe passes a server's KEXINIT lists through the same function, so a server whose first name starts with `-` hides that whole list. It could also just leave the names out. Is that acceptable?

## 5. Tests and negative controls

Tests in `coverage_conservation.rs`: `sha_1_is_reported_from_an_ssh_signature_and_never_from_an_rsa_key`, `a_malformed_ssh_signature_is_not_read`, `a_damaged_ssh_key_of_any_type_is_not_read`, `bytes_after_an_ssh_certificate_and_unknown_layouts_are_not_read`, `an_openssh_certificate_cut_anywhere_is_not_read`, `the_authority_of_an_openssh_certificate_is_reported_or_not_read`, `an_openssh_certificate_or_unknown_key_type_is_reported_or_not_read` and `an_ssh_rsa_key_that_does_not_decode_is_reported_and_not_read`. In `protocols.rs`: `ssh_signature_lists_tell_sha_1_from_sha_2` and `a_list_removed_from_the_ssh_defaults_is_not_offered`.

```bash
cargo test --locked -p aegisq-discovery
```

For C34 the agent put 18 faults into a throwaway copy, one at a time, and ran these tests on each. All 18 made a test fail. The first run caught 17: no test noticed when the flags of a security key were not required, so a case was added.

- SHA-1 inferred from the type of a key; a SHA-1 signature called SHA-256.
- A malformed signature accepted, or not counted; an RSA signature longer than its modulus; ECDSA numbers not checked; security-key flags not required.
- Bytes accepted after a signature, a certificate, a key, an authority's key, or the base64 text.
- Key sizes, or the name of the curve, not checked; only the first key on a line read; a NUL byte hiding a file.
- A certificate algorithm in a list not taken for a signature; only the first name of a `-` list removed.

Five certificates made with `ssh-keygen` (RSA authorities signing with each of the three algorithms, Ed25519 and ECDSA P-521) gave what `ssh-keygen -L` prints.

Fuzzing: 30 minutes each of eight targets with the binaries of this commit (2026-12-22): `material_ssh_keys`, `material_pem`, `material_der`, `config_ssh`, `jar`, `data_policy`, `acvp_json` and `external_reply`, no crash. 8.50 CPU-hours recorded in all, and 0 of 37 targets at the 24 hours that 1.0 needs ([STATUS.md](../../../fuzz/STATUS.md)).

## 6. Known limits

- Signatures are not verified, and points are not checked to be on their curve.
- Compressed ECDSA points, `webauthn-sk-` signatures, hybrid ML-DSA keys and any other unknown layout count as not read.
- Wildcards in a configured list (`ssh-rsa*`) are not expanded. `rsa-sha2-*` in a list gives a note, not a SHA-2 finding.
- SSH signature files (`BEGIN SSH SIGNATURE`), SSH protocol 1 keys and the SSH2 form (`---- BEGIN`) are not reported.
- A complete scan does not show that all cryptography was found.

## 7. Recording the review

The reviewer sends the owner what was read, the hash, and any findings. Only the owner writes the ledger entry, for `crates/aegisq-discovery/src/material.rs`, in the format shown in [G-SEC-dev2x-f8f01a7.md](G-SEC-dev2x-f8f01a7.md). A finding that leads to a fix changes the hash, and the fixed file needs its own review.
