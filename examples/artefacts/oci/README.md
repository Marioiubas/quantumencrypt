# Container image fixtures

A small two-layer image for `aegisq scan --image` and the tar walker (`crates/aegisq-discovery/src/binary/oci.rs`), in the two layouts AegisQ reads. Both files are committed so tests need no container tooling; `build.py` rebuilds them byte for byte with Python's `tarfile`, `gzip` and `json` only (no docker, no registry, no network). Nothing here is ever run or extracted.

| File | Layout |
|---|---|
| `bank-image.oci.tar` | an OCI image layout as a tarball (`oci-layout`, `index.json`, `blobs/sha256/...`), gzip-compressed layers, as `skopeo copy ... oci-archive:` writes it |
| `bank-image.docker.tar` | a legacy `docker save` tarball (`manifest.json`, `<id>/layer.tar`, uncompressed) |

```bash
aegisq scan --image examples/artefacts/oci/bank-image.oci.tar
```

Findings are labelled `<image>!<layer>!<path in the layer>`: the layer digest for an OCI layout (`bank-image.oci.tar!sha256:98f5b10b...!etc/ssh/sshd_config`), the layer's path for a `docker save` tarball. Both images give the same 31 findings:

| Layer | Path | What AegisQ reports |
|---|---|---|
| 1 | `etc/ssh/sshd_config` | classical and weak key-exchange, host-key, cipher and MAC names |
| 1 | `etc/ssh/ssh_host_ed25519_key` | an OpenSSH private key, from its header line only |
| 1 | `etc/nginx/nginx.conf` | TLS 1.0 and 1.1, with a note that layer 2 replaces the file |
| 1 | `usr/share/bank-pki/<long GNU name>/bank-root-ca.pem` | a certificate (copied from `examples/simulated-bank/pki`) |
| 1 | `usr/local/bin/openssl-keygen` | the ELF fixture of `examples/artefacts/bin`: libcrypto, its imports and a PEM header in `.rodata` |
| 1 | `opt/legacy/legacy-signing.pem` | an RSA private key from its header line, with a note that a whiteout in layer 2 deletes it but layer 1 still ships it |
| 2 | `opt/app/bank-payments.jar` | the JAR fixture of `examples/artefacts/jar`: class constants, key stores, PEM keys, a `pom.xml` dependency |
| 2 | `opt/app/config/<long PAX path>/tls-key.pem` | a PKCS#8 private key from its header line |
| 2 | `etc/nginx/nginx.conf` | the replacement configuration (TLS 1.2 and 1.3) |

Layer 1 also holds links that are recorded and never followed: `etc/ssl/certs/bank-root-ca.pem` (a symbolic link to the certificate), `usr/local/bin/keygen-copy` (a hard link to the ELF file) and `rootfs` (a symbolic link to `/`). None of them adds a finding.

The private-key "bodies" are TEST ONLY: the base64 of an `AEGISQ-FAKE-...-NOT-A-KEY` marker, not keys. AegisQ reports the header line only; `crates/aegisq-cli/tests/artefacts_oci.rs` checks that neither a body nor its base64 reaches any output format.

`build.py` computes layer digests with `hashlib.sha256`, so a scan of this whole directory also reports those three calls as Python source findings, next to the 31 findings of each image.
