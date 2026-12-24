# libcrux-pq: an out-of-process KAT provider backed by libcrux

`libcrux-pq` answers AegisQ's provider protocol ([docs/PROVIDER_PROTOCOL.md](../../../docs/PROVIDER_PROTOCOL.md)) with [libcrux](https://github.com/cryspen/libcrux): Cryspen's Rust implementations of ML-KEM (FIPS 203) and ML-DSA (FIPS 204), parts of which are formally verified. It is a test helper. AegisQ never links libcrux, and the program is not part of a release.

```bash
cargo build --locked --release --manifest-path tools/providers/libcrux-pq/Cargo.toml
aegisq bench kat --provider-cmd tools/providers/libcrux-pq/target/release/libcrux-pq
```

## Why it exists

AegisQ's built-in providers are RustCrypto and aws-lc-rs. libcrux is a third implementation, written separately from both, so a vector that all three pass is checked by independent code. The Go helper (`tools/providers/go-mlkem`) and the OpenSSL 3.5 harness (`tools/providers/openssl35`) are the non-Rust checks; this one is the Rust one, and it covers more of the vectors than the Go helper can.

## What it runs

| Operation | ML-KEM-512, -768, -1024 | ML-DSA-44, -65, -87 |
|---|---|---|
| keyGen | yes, with the expanded `dk` | yes, from the seed ξ |
| encapsulation | yes, deterministic from `m` | |
| decapsulation | yes, from the expanded `dk` | |
| key checks (FIPS 203 §7.2, §7.3) | yes | |
| sigGen, sigVer | | the external (pure) and internal interfaces, and HashML-DSA with SHAKE-128 |

Answered "unsupported", with the reason, so AegisQ reports a skip:

- HashML-DSA with any pre-hash but SHAKE-128: libcrux offers only SHAKE-128.
- The `external_mu` interface: libcrux takes the message, not μ.
- SLH-DSA: not in libcrux.

The program only calls libcrux's public API; it implements no cryptography. Every operation is deterministic from the request's inputs, so libcrux's random-number features are off. Inputs are published test vectors only: never give it real keys.

## Checks

- `cargo test --locked` here: the protocol details (strict decoding, the handshake, unsupported answers, wrong lengths) and round trips for every parameter set.
- `crates/aegisq-bench/tests/external_provider.rs` builds it and runs every embedded ACVP vector through it: no case may fail, and with altered expected values every case that passed must fail (the negative control).
- `cargo deny` with `deny.toml` here: the repository's policy plus one ignored advisory, explained in the file.

`about` names the libcrux versions, which `Cargo.toml` pins exactly, and the backend that ran: AVX2 on an x86-64 machine that has it, Neon on AArch64, otherwise the portable code. libcrux chooses it at run time, so a run on one machine says nothing about the other backends. To test the portable code on x86-64, build with `LIBCRUX_DISABLE_SIMD256=1`.
