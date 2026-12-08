#!/usr/bin/env python3
"""Build the container image fixtures in examples/artefacts/oci/.

The fixtures are committed; this script documents and reproduces them with
Python's tarfile, gzip and json only (no docker, no registry, no network):
entries in a fixed order, a fixed timestamp, uid and gid 0 and gzip with no
timestamp, so a rebuild gives the same bytes.

    python3 -I examples/artefacts/oci/build.py

It writes two images of the same two layers:

    bank-image.oci.tar      an OCI image layout as a tarball (oci-layout,
                            index.json, blobs/sha256/...), gzip-compressed
                            layers, as `skopeo copy ... oci-archive:` writes it
    bank-image.docker.tar   a `docker save` tarball (manifest.json and
                            <id>/layer.tar, uncompressed), the legacy layout

Layer 1 (base, GNU tar format):

    etc/ssh/sshd_config                  weak KEX, cipher and MAC names
    etc/ssh/ssh_host_ed25519_key         an OpenSSH private key (fake body)
    etc/nginx/nginx.conf                 TLS 1.0/1.1 (replaced in layer 2)
    usr/share/bank-pki/<long name>/bank-root-ca.pem
                                         a certificate under a GNU long name
                                         (copied from examples/simulated-bank)
    etc/ssl/certs/bank-root-ca.pem       a symbolic link to it (never followed)
    usr/local/bin/openssl-keygen         the ELF fixture of examples/artefacts/bin
    usr/local/bin/keygen-copy            a hard link to it (never followed)
    rootfs                               a symbolic link to / (never followed)
    opt/legacy/legacy-signing.pem        an RSA private key (fake body), deleted
                                         by a whiteout in layer 2

Layer 2 (application, PAX tar format):

    opt/app/bank-payments.jar            the JAR fixture of examples/artefacts/jar
    opt/app/config/<long name>/tls-key.pem
                                         a PKCS#8 private key (fake body) under a
                                         PAX path
    opt/legacy/.wh.legacy-signing.pem    the whiteout for layer 1's legacy key
    etc/nginx/nginx.conf                 TLS 1.2/1.3 only

Nothing here is key material: every private-key body is the base64 of an
AEGISQ-FAKE-...-NOT-A-KEY marker, so crates/aegisq-cli/tests/artefacts_oci.rs
can assert that neither the body nor its base64 reaches any output.
"""

import base64
import gzip
import hashlib
import io
import json
import pathlib
import tarfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
MTIME = 1767225600  # 2026-01-01T00:00:00Z


def fake_key(label, marker):
    body = base64.b64encode(marker.encode()).decode()
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----\n".encode()


SSH_HOST_KEY = fake_key("OPENSSH PRIVATE KEY", "AEGISQ-FAKE-SSH-HOST-KEY-IN-LAYER-NOT-A-KEY")
LEGACY_KEY = fake_key("RSA PRIVATE KEY", "AEGISQ-FAKE-LEGACY-KEY-IN-LAYER-NOT-A-KEY")
TLS_KEY = fake_key("PRIVATE KEY", "AEGISQ-FAKE-TLS-KEY-IN-LAYER-NOT-A-KEY")

SSHD_CONFIG = b"""# Base image sshd (simulated).
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1
Ciphers aes256-gcm@openssh.com,3des-cbc
MACs hmac-sha2-256,hmac-sha1
"""

NGINX_OLD = b"""server {
    listen 443 ssl;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
}
"""

NGINX_NEW = b"""server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
}
"""

LONG_PKI_DIR = "usr/share/bank-pki/" + "trust-anchors-for-the-settlement-network-" * 3 + "v1"
LONG_TLS_DIR = "opt/app/config/" + "edge-termination-for-online-banking-" * 3 + "v2"


def info(name, kind=tarfile.REGTYPE, size=0, mode=0o644, link=""):
    t = tarfile.TarInfo(name)
    t.type = kind
    t.size = size
    t.mode = mode
    t.mtime = MTIME
    t.uid = t.gid = 0
    t.uname = t.gname = ""
    t.linkname = link
    return t


def tar_bytes(entries, fmt):
    """A tar of (name, bytes | ("dir",) | ("symlink", target) | ("hardlink", target), mode)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt) as tar:
        for name, content, mode in entries:
            if content == ("dir",):
                tar.addfile(info(name, tarfile.DIRTYPE, mode=0o755))
            elif isinstance(content, tuple) and content[0] == "symlink":
                tar.addfile(info(name, tarfile.SYMTYPE, mode=0o777, link=content[1]))
            elif isinstance(content, tuple) and content[0] == "hardlink":
                tar.addfile(info(name, tarfile.LNKTYPE, mode=mode, link=content[1]))
            else:
                tar.addfile(info(name, size=len(content), mode=mode), io.BytesIO(content))
    return buf.getvalue()


def layers():
    root_ca = (ROOT / "examples/simulated-bank/pki/root-ca.pem").read_bytes()
    elf = (ROOT / "examples/artefacts/bin/openssl-keygen").read_bytes()
    jar = (ROOT / "examples/artefacts/jar/bank-payments.jar").read_bytes()
    base = [
        ("etc/", ("dir",), 0o755),
        ("etc/nginx/", ("dir",), 0o755),
        ("etc/nginx/nginx.conf", NGINX_OLD, 0o644),
        ("etc/ssh/", ("dir",), 0o755),
        ("etc/ssh/ssh_host_ed25519_key", SSH_HOST_KEY, 0o600),
        ("etc/ssh/sshd_config", SSHD_CONFIG, 0o644),
        ("etc/ssl/certs/bank-root-ca.pem", ("symlink", "/" + LONG_PKI_DIR + "/bank-root-ca.pem"), 0o777),
        ("opt/legacy/legacy-signing.pem", LEGACY_KEY, 0o600),
        ("rootfs", ("symlink", "/"), 0o777),
        (LONG_PKI_DIR + "/bank-root-ca.pem", root_ca, 0o644),
        ("usr/local/bin/openssl-keygen", elf, 0o755),
        ("usr/local/bin/keygen-copy", ("hardlink", "usr/local/bin/openssl-keygen"), 0o755),
    ]
    app = [
        ("etc/nginx/nginx.conf", NGINX_NEW, 0o644),
        ("opt/app/bank-payments.jar", jar, 0o644),
        (LONG_TLS_DIR + "/tls-key.pem", TLS_KEY, 0o600),
        ("opt/legacy/.wh.legacy-signing.pem", b"", 0o644),
    ]
    return tar_bytes(base, tarfile.GNU_FORMAT), tar_bytes(app, tarfile.PAX_FORMAT)


def digest(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()


def as_json(obj):
    return json.dumps(obj, indent=2, sort_keys=True).encode() + b"\n"


def config(diff_ids):
    return as_json(
        {
            "architecture": "amd64",
            "os": "linux",
            "config": {"Cmd": ["/usr/local/bin/openssl-keygen"]},
            "rootfs": {"type": "layers", "diff_ids": diff_ids},
        }
    )


def write_tar(path, members):
    """A tar of (name, bytes) members, directories first, in the given order."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, content in members:
            if content is None:
                tar.addfile(info(name, tarfile.DIRTYPE, mode=0o755))
            else:
                tar.addfile(info(name, size=len(content)), io.BytesIO(content))
    path.write_bytes(buf.getvalue())


def oci_image(base, app):
    gz = [gzip.compress(layer, compresslevel=9, mtime=0) for layer in (base, app)]
    cfg = config([digest(base), digest(app)])
    manifest = as_json(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest(cfg), "size": len(cfg)},
            "layers": [
                {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": digest(g), "size": len(g)} for g in gz
            ],
        }
    )
    index = as_json(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": digest(manifest),
                    "size": len(manifest),
                    "annotations": {"org.opencontainers.image.ref.name": "bank-payments:1.0"},
                }
            ],
        }
    )
    blobs = sorted((digest(b).split(":")[1], b) for b in [cfg, manifest, *gz])
    members = [("blobs/", None), ("blobs/sha256/", None)]
    members += [(f"blobs/sha256/{h}", b) for h, b in blobs]
    members += [("index.json", index), ("oci-layout", as_json({"imageLayoutVersion": "1.0.0"}))]
    write_tar(HERE / "bank-image.oci.tar", members)


def docker_image(base, app):
    ids = [hashlib.sha256(layer).hexdigest() for layer in (base, app)]
    cfg = config([f"sha256:{i}" for i in ids])
    cfg_name = hashlib.sha256(cfg).hexdigest() + ".json"
    manifest = json.dumps(
        [{"Config": cfg_name, "RepoTags": ["bank-payments:1.0"], "Layers": [f"{i}/layer.tar" for i in ids]}]
    ).encode()
    members = []
    for i, layer in zip(ids, (base, app)):
        members += [(f"{i}/", None), (f"{i}/VERSION", b"1.0"), (f"{i}/layer.tar", layer)]
    members += [(cfg_name, cfg), ("manifest.json", manifest), ("repositories", b'{"bank-payments":{"1.0":"%s"}}' % ids[1].encode())]
    write_tar(HERE / "bank-image.docker.tar", members)


def main():
    base, app = layers()
    oci_image(base, app)
    docker_image(base, app)


if __name__ == "__main__":
    main()
