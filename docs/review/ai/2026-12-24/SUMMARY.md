# Independent AI review, 2026-12-24: summary (interim, review in progress)

**This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

- **Reviewed:** commit `4cfb9218338a56154aec04c5b9b3787a27619890e1156a852be440da1fdd6785`, implementation digest `f81f5077e57279ac19b3dd9962665214e7af5265e87837cfb83859b37626c409`. `cargo xtask candidate` passes and all 48 hashes of the package match.

## Does this candidate need another change? Yes

Reproduced by the lead on a build of the pin, with synthetic secrets:

1. **Secrets still reach JSON and CBOM (high).** `ARC4.new(b"…")` copies the literal key into the evidence, and so does `new SecretKeySpec(new byte[]{(byte)0x2b,…}, "DES")` for its first bytes. The rules of `crates/aegisq-core/src/untrusted.rs` do not cover these forms.
2. **Weak names still read as safe, and one gate passes (medium).** `SHA256withGOST` and `ML-KEM-2048` in Java give only `info` findings. nginx with `ssl_ciphers AES256-GCM-SHA384:AES128-GCM-SHA256` (RSA key transport) passes `scan --fail-on medium`.

Each needs a change in `crates/`, so it makes a new candidate, and fuzz hours spent on `4cfb921` will not count for that one. Reports by unit follow in this directory.
