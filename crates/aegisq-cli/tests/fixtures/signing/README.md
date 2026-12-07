# Signing fixtures (TEST ONLY)

Fixtures for `crates/aegisq-cli/tests/attest_cli.rs` and the unit tests in
`crates/aegisq-report/src/attest.rs` (feature `experimental-signing`).

**TEST ONLY. Nothing here is a real key or a real report.** No private key is
committed: the four key pairs were generated with `ssh-keygen` in a scratch
directory, used once to sign the files below, and deleted. Only their public
halves (`*.pub`, comment `TEST ONLY <name>`) are kept, so tests can build other
allowed-signers files. AegisQ itself never generates, stores or reads a
signing key.

| File | What it is |
|---|---|
| `before.json`, `after.json` | `aegisq scan --reproducible --format json` of a two-function `payments-service` (with `SOURCE_DATE_EPOCH=1798761600`); `after` replaces MD5 with SHA-256 |
| `before.json.sig` | SSHSIG over `before.json` by alice (Ed25519), namespace `aegisq-report` |
| `after.json.sig` | SSHSIG over `after.json` by bob (ECDSA P-256), namespace `aegisq-report` |
| `before.json.mallory.sig` | SSHSIG over `before.json` by mallory (Ed25519), who is not an allowed signer |
| `before.json.other-namespace.sig` | SSHSIG over `before.json` by alice for namespace `other-namespace` |
| `before.json.p384.sig` | SSHSIG over `before.json` by carol (ECDSA P-384, a key type AegisQ does not accept) |
| `before.statement.json` | `aegisq attest before.json` |
| `before.statement.json.sig` | SSHSIG over `before.statement.json` by alice, namespace `aegisq-report` |
| `allowed_signers` | alice (any namespace) and bob (`namespaces="aegisq-report"`) |
| `alice.pub`, `bob.pub`, `mallory.pub`, `carol.pub` | The public keys |

Every signature was made with OpenSSH 9.6 as

```sh
ssh-keygen -Y sign -f <key> -n aegisq-report <file>
```

and the valid ones check with OpenSSH's own verifier, for example

```sh
ssh-keygen -Y verify -f allowed_signers -I alice@example.test -n aegisq-report \
    -s before.json.sig < before.json
```

which also rejects the mallory, other-namespace and swapped-report cases.

The bytes of every file here are signed or hashed, so they must not be
reformatted; `.gitattributes` marks the directory `-text`. To regenerate,
make new key pairs in a scratch directory, sign and attest as above, copy the
outputs and public keys here, and delete the private keys.
