# The AegisQ provider protocol (version 1)

`aegisq bench kat --provider-cmd <program>` runs NIST ACVP known-answer tests against a provider that runs as a separate process. AegisQ never links to it, so a provider can be written in any language (the Go `crypto/mlkem` helper in [tools/providers/go-mlkem](../tools/providers/go-mlkem) is one) and no Rust FFI is involved.

```sh
go build -C tools/providers/go-mlkem -o go-mlkem .
aegisq bench kat --provider-cmd tools/providers/go-mlkem/go-mlkem
aegisq bench kat --provider rustcrypto --provider-cmd ./my-helper --provider-arg --verbose --provider-timeout 60
```

`--provider-arg` passes one argument to the program (repeatable); `--provider-timeout` sets how long AegisQ waits for each response (default 30 s, at most 3600). The built-in providers run too, unless `--provider` selects some of them. The program's results are reported under the name `external:<name>`, where `<name>` comes from the handshake.

A provider only has to answer what its public API can run. Everything else is answered *unsupported* with a reason and reported as skipped, never as passed.

## Transport

- AegisQ starts the program with the given arguments and talks to it over its standard input and output. Standard error is not part of the protocol; AegisQ keeps its last 2 KiB to explain a crash.
- Each message is one JSON object on one line, terminated by `\n` (a `\r` before it is tolerated). AegisQ sends one request and waits for its response before sending the next.
- A response line may be at most **1 MiB** (1,048,576 bytes, excluding the newline). Each response must arrive within the timeout.
- When AegisQ is done it closes the program's standard input; the program should then exit. A program still running 200 ms later is killed.
- Requests carry test-vector inputs only: published NIST ACVP values, including the test keys in the vectors. AegisQ never sends key material from a scanned system, and a provider must not be given real keys.

## Requests

```json
{"protocol":1,"id":7,"op":"ml_kem_keygen_ek","param":"ML-KEM-768","inputs":{"d":"…","z":"…"}}
```

| Field | Meaning |
|---|---|
| `protocol` | Protocol version, `1`. A provider that does not speak it answers with `error`. |
| `id` | Request number chosen by AegisQ (the handshake is `0`, then 1, 2, …). The response must carry the same `id`. |
| `op` | The operation (below). An unknown operation should be answered *unsupported*, so newer versions of AegisQ degrade to skips. |
| `param` | The parameter set, as ACVP names it: `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, or `SLH-DSA-SHA2-128s` … `SLH-DSA-SHAKE-256f`. Absent for `hello`. |
| `inputs` | An object whose values are all strings. Byte strings are lowercase hex; `interface` and `pre_hash` are plain text. An input listed as optional is absent when not used. |

Requests contain no other fields.

## Responses

Exactly one of three shapes, with no other fields:

| Shape | Meaning | Reported as |
|---|---|---|
| `{"id":7,"ok":true,"outputs":{…}}` | The operation ran. `outputs` holds exactly the outputs listed for the operation: hex strings (upper or lower case) or `true`/`false`. | pass or fail, by comparison with the vector |
| `{"id":7,"unsupported":true,"reason":"…"}` | The provider cannot run this operation (or parameter set). `reason` must be non-empty. | skip, with the reason |
| `{"id":7,"error":"…"}` | The provider refused the input, for example a key it would not import. | fail ("provider rejected a valid input") |

For key checks and signature verification, a key or signature the provider rejects is the *answer* `{"accepted":false}` or `{"valid":false}`, not an `error`: vectors that expect rejection pass only that way.

Text in `reason`, `error`, `name` and `about` reaches reports with control characters, bidirectional controls and other invisible characters replaced by `?`, and cut to 240 characters.

## Operations

| `op` | Inputs | Outputs |
|---|---|---|
| `hello` | none | `name`, `about` (text) |
| `ml_kem_keygen` | `d`, `z` | `ek`, `dk` (expanded, FIPS 203) |
| `ml_kem_keygen_ek` | `d`, `z` | `ek` |
| `ml_kem_encaps` | `ek`, `m` | `c`, `k` |
| `ml_kem_decaps` | `dk` (expanded), `c` | `k` (including implicit rejection) |
| `ml_kem_check_ek` | `ek` | `accepted` (FIPS 203 §7.2) |
| `ml_kem_check_dk` | `dk` (expanded) | `accepted` (FIPS 203 §7.3) |
| `ml_dsa_keygen` | `seed` (ξ) | `pk`, `sk` (expanded, FIPS 204 skEncode) |
| `ml_dsa_sign` | `sk`, `interface`, `message`, `context`, optional `rnd`, optional `pre_hash` | `signature` |
| `ml_dsa_verify` | `pk`, `interface`, `message`, `context`, `signature`, optional `pre_hash` | `valid` |
| `slh_dsa_keygen` | `sk_seed`, `sk_prf`, `pk_seed` | `pk`, `sk` |
| `slh_dsa_sign` | `sk`, `interface`, `message`, `context`, optional `addrnd`, optional `pre_hash` | `signature` |
| `slh_dsa_verify` | `pk`, `interface`, `message`, `context`, `signature`, optional `pre_hash` | `valid` |

- `interface`: `external` (the message and context string; with `pre_hash`, HashML-DSA or HashSLH-DSA), `internal` (the formatted message M′ of the `_internal` functions), or, for ML-DSA only, `external_mu` (`message` is μ).
- `rnd` (ML-DSA) and `addrnd` (SLH-DSA) are present for hedged signing and absent for deterministic signing.
- `pre_hash` is the ACVP hash name, for example `SHA2-256` or `SHAKE-128`.
- `ml_kem_keygen_ek` exists for providers that hold decapsulation keys only in seed form (`d || z`) and so cannot give the expanded `dk`. AegisQ asks for it only when `ml_kem_keygen` is unsupported, and reports those cases as **keyGen (ek only)**: a pass means the encapsulation key matched and says nothing about `dk`.

## The handshake

The first request is `hello`. The response's `name` must be 1 to 40 characters from `A-Z a-z 0-9 . _ -`; `about` is one line on what the provider is and which version. If the handshake fails, the provider is named `external:<file name of the program>` and every case fails.

## Failures

Each of these is a failure of the case, and stops the provider: every later case fails at once, so a broken provider can never be reported as passing and a hung one costs one timeout, not one per case.

- the program exits or closes its standard output;
- no response within the timeout;
- a line longer than 1 MiB, a line that is not UTF-8, or output that ends in the middle of a line;
- a line that is not a JSON object of one of the three shapes, has a field not listed here, repeats a key at any depth, or answers a different `id`.

A provider that answers every case *unsupported* was not tested: AegisQ writes the report and exits with status 2, whatever the built-in providers beside it passed. One that answers some of them so is named in a warning on standard error with their number; the exit status does not change, so look at which ones they are.

A well-formed `ok` response whose outputs are wrong (a missing or extra output, a value of the wrong type, invalid hex) fails that case only. AegisQ exits with status 1 when any case failed. A program that cannot be started at all is a usage error (exit 2).

## What a pass means

The same as for the built-in providers: the provider produced the expected outputs for these inputs. It is not FIPS 140-3 or CAVP validation, and says nothing about side channels or the quality of the provider's randomness. AegisQ trusts the program only as far as its answers; it runs with the operator's privileges, so run only programs you would run anyway. In particular:

- **Environment.** The program inherits AegisQ's whole environment. In CI that can include tokens. To hand it less, start AegisQ with less: `env -i PATH="$PATH" aegisq bench kat --provider-cmd …`.
- **Run time.** The timeout is for each response. There is no limit for the whole run, so a provider that answers every request just in time can take the number of cases times the timeout. Set a limit on the CI job.
- **Child processes.** AegisQ stops the program it started. A process that the program itself started and left behind is not stopped.

## The Go `crypto/mlkem` helper

[tools/providers/go-mlkem](../tools/providers/go-mlkem) answers with Go's standard `crypto/mlkem` (Go 1.24 or later) and calls no other cryptographic package. What it can run, whatever Go version builds it:

| Operation | Result | Why |
|---|---|---|
| keyGen | **ek only**, ML-KEM-768 and ML-KEM-1024 | Decapsulation keys are created from the seed `d || z`, but held in seed form: the expanded `dk` is not exposed |
| encapsulationKeyCheck | runs, ML-KEM-768 and ML-KEM-1024 | `NewEncapsulationKey768/1024` check length and modulus |
| encapsulation | skipped | `Encapsulate` draws its own randomness; the helper calls no deterministic form |
| decapsulation, decapsulationKeyCheck | skipped | Decapsulation keys are imported only from the 64-byte seed; ACVP vectors give the expanded form |
| ML-KEM-512 | skipped | Not implemented by `crypto/mlkem` |
| ML-DSA, SLH-DSA | skipped | The helper calls `crypto/mlkem` only (Go 1.24's standard library has neither) |

## The libcrux helper

[tools/providers/libcrux-pq](../tools/providers/libcrux-pq/README.md) answers with [libcrux](https://github.com/cryspen/libcrux) 0.0.13, Cryspen's Rust ML-KEM and ML-DSA, a separate implementation from AegisQ's built-in RustCrypto and aws-lc-rs providers. It is outside the AegisQ workspace and AegisQ never links it. libcrux picks its backend at run time (AVX2, Neon or portable code), and `about` says which one ran.

| Operation | Result | Why |
|---|---|---|
| ML-KEM keyGen, encapsulation, decapsulation, both key checks | runs, all three parameter sets | Seeded key generation with the expanded `dk`, deterministic encapsulation from `m`, and the FIPS 203 §7.2 and §7.3 checks are all in libcrux's public API |
| ML-DSA keyGen; sigGen and sigVer, external (pure) and internal interfaces | runs, all three parameter sets | `generate_key_pair`, `sign`/`verify` with the context string, and `sign_internal`/`verify_internal` (libcrux's `acvp` feature) |
| HashML-DSA with SHAKE-128 | runs | `sign_pre_hashed_shake128` |
| HashML-DSA with any other pre-hash, and `external_mu` | skipped | libcrux offers SHAKE-128 only, and takes the message rather than μ |
| SLH-DSA | skipped | Not in libcrux |

## The OpenSSL 3.5 harness

[tools/providers/openssl35](../tools/providers/openssl35/README.md) is a C program that answers with OpenSSL 3.5's EVP API, built against the pinned OpenSSL 3.5 by `cargo xtask openssl-harness`. It runs every operation above for every parameter set, using the parameters OpenSSL provides for deterministic testing (key generation from seeds, `ikme` for ML-KEM encapsulation, `deterministic` and `test-entropy` for signing), except the pre-hash variants: HashML-DSA and HashSLH-DSA are answered *unsupported*, because OpenSSL 3.5 does not implement them. Its README records which OpenSSL parameter each operation uses.
