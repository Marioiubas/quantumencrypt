# OpenSSL 3.5 interoperability peer

`crates/aegisq-bench/tests/interop_openssl.rs` runs rustls (aws-lc-rs)
against OpenSSL 3.5 `s_server` and `s_client` on loopback. AegisQ never
links to OpenSSL: the tests start the `openssl` command-line program as a
separate process.

## Build

```sh
prefix=$(scripts/build_openssl.sh)          # default ~/.cache/aegisq/openssl-3.5
export AEGISQ_OPENSSL35="$prefix/bin/openssl"
AEGISQ_REQUIRE_OPENSSL35=1 cargo test --locked -p aegisq-bench --test interop_openssl -- --nocapture
```

`scripts/build_openssl.sh`:

- reads the version and tarball SHA-256 from `tools/interop/PINS.toml`;
- downloads `openssl-<version>.tar.gz` from the OpenSSL GitHub release and
  refuses to extract it unless its SHA-256 matches the pin;
- configures with `--prefix` (`AEGISQ_OPENSSL35_PREFIX`), OPENSSLDIR under the
  prefix, `no-docs no-tests` and an rpath to the prefix's `lib/`;
- checks that the installed binary, run with a cleared environment, reports
  exactly the pinned version for itself and for the library it loaded, and
  that its OPENSSLDIR is the prefix's;
- reuses an earlier build of the same pin, and only ever replaces a prefix
  that is empty or that it created itself;
- prints the prefix on stdout.

The tests run `openssl` with a cleared environment and an explicit PATH,
LD_LIBRARY_PATH, OPENSSL_CONF and OPENSSL_MODULES under the prefix, and repeat
the version and OPENSSLDIR checks, so a system OpenSSL (Ubuntu 24.04 ships
3.0.13) cannot stand in for the pinned build. They are skipped when
`AEGISQ_OPENSSL35` is unset; `AEGISQ_REQUIRE_OPENSSL35=1` turns the skip into
a failure, and CI's `interop-openssl35` job sets it.

`test_build_openssl.py` checks the build script without network or compiler:
a tampered pin fails before extraction, versions outside 3.5.x and malformed
hashes are refused, and a prefix the script does not own is left alone.

```sh
python3 tools/interop/openssl/test_build_openssl.py
```

## What the matrix covers

| Client | Server | Expected |
|---|---|---|
| rustls, one group | `s_server -groups` the same group | that group, for X25519MLKEM768, SecP256r1MLKEM768, X25519 and P-256 |
| `s_client -groups` one group | rustls, the same group | that group, for the same four |
| rustls [X25519MLKEM768, X25519, P-256] | `s_server` defaults | X25519MLKEM768 |
| `s_client` defaults | rustls [X25519MLKEM768, X25519, P-256] | X25519MLKEM768 |
| rustls or `s_client`, one group | the other side, a different group | no handshake (negative control) |
| `s_client` trusting another CA | rustls | no handshake (certificate negative control) |
| `aegisq probe` | `s_server -groups SecP256r1MLKEM768` | only SecP256r1MLKEM768 accepted |
| `aegisq probe` | `s_server` defaults | X25519MLKEM768 for the modern client |

The negotiated group is read on the rustls side of each connection. OpenSSL
3.5 implements SecP256r1MLKEM768 but does not enable it by default, and the
test checks that too. SecP384r1MLKEM1024 is not tested or probed: rustls with
aws-lc-rs does not ship it, and AegisQ does not build key exchanges itself.

## CI and the fallback

CI's `interop-openssl35` job caches the prefix with the key
`hashFiles('tools/interop/PINS.toml', 'scripts/build_openssl.sh')`, so a
changed pin or build script rebuilds and anything else reuses the cached
build (the script prints "reusing OpenSSL ..." on a cache hit).

The documented fallback, if the source build proves slow or flaky, is a
`debian:trixie` container job that uses the distribution's packaged OpenSSL
3.5. It is not wired up: switching to it means pinning the Debian package's
version in `PINS.toml` and accepting `/usr/lib/ssl` as OPENSSLDIR in the
test's checks, a deliberate change to make in one commit with the CI job.
