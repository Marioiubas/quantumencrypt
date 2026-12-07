# Simulated bank

A small, fictional bank estate for demonstrating and testing AegisQ Discovery. It mixes legacy cryptography, cryptography that is fine classically but vulnerable to a future CRQC, and early post-quantum deployments, spread across the kinds of systems a real institution runs.

**Everything here is a fixture.** The certificates were generated for this demo and their private keys were discarded. `secrets/legacy-hsm-export.pem` has a real PEM header but its body is placeholder text, not a key. It exists to prove that AegisQ flags private keys without reading them.

## What is planted

| Area | Path | What AegisQ should find |
|---|---|---|
| Payment authorisation | `services/payments/.../PaymentSigner.java` | ECDSA transaction signatures, which need non-repudiation for 10 years (`S = 10`); SHA-1; `Cipher.getInstance("AES")`, which silently means AES-ECB |
| Interbank messaging | `services/interbank/gateway.go` | ECDH P-256 key agreement for the settlement link, RSA-OAEP key transport |
| Customer identity | `services/identity/identity.py` | RS256 JWTs, MD5, short-lived data (`X = 2`) |
| Archive | `services/archive/archive.py` | RSA-3072 key wrapping of records kept 30 years: the clearest harvest-now-decrypt-later case |
| Digital-asset custody | `services/custody/` | secp256k1 transaction signing in TypeScript and Solidity `ecrecover`; ethers dependency |
| Post-quantum pilot | `services/pq-pilot/` | ML-KEM-768 in Go: reported as safe (info) |
| Edge TLS | `infra/edge/openssl.cnf` | hybrid `X25519MLKEM768` offered, with a classical fallback |
| Legacy TLS | `infra/nginx/nginx.conf` | TLS 1.0/1.1, 3DES and SHA-1 suites, classical-only groups |
| SSH | `infra/ssh/` | classical-only KEX including `diffie-hellman-group14-sha1`, `hmac-sha1`, `3des-cbc`; RSA and Ed25519 user keys |
| PKI | `pki/` | 20-year RSA-4096 root CA; ECDSA P-256 signing certificate; RSA-1024/SHA-1 partner certificate |
| Secrets | `secrets/legacy-hsm-export.pem` | an exported RSA private key (critical) |
| Dependencies | `requirements.txt`, `package.json`, `go.mod` | crypto libraries, including experimental liboqs bindings |

## Policy

`aegisq.toml` gives each part of the estate its own data lifetime `X`, migration time `Y` and signature validity `S`. That is why the same algorithm gets different priorities in different places. No `crqc_cdf` is set on purpose, so every report shows the illustrative-curve warning.

## Run it

From the repository root:

```bash
cargo run --release -p aegisq-cli -- scan examples/simulated-bank
```

```bash
cargo run --release -p aegisq-cli -- scan examples/simulated-bank --markdown bank-migration.md --cbom bank.cbom.json
```

Expected headline: 61 findings (critical 10, high 17, medium 6, low 14, info 14). The end-to-end tests in `crates/aegisq-cli/tests/simulated_bank.rs` assert the key findings and check that the private-key fixture body never appears in any output.
