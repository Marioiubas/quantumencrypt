#!/usr/bin/env python3
"""Write the seed inputs of fuzz/corpus/<target>/ from the repository's examples.

Seeds are named seed-<what>; crash regressions found later are committed next
to them as regression-<what>, and both are replayed on every push by
crates/aegisq-cli/tests/fuzz_corpus.rs. Run from anywhere:

    python3 -I fuzz/seed_corpus.py

The script only reads files in this repository and writes under fuzz/corpus/.
It is deterministic, so re-running it leaves the seeds unchanged.
"""

import base64
import json
import pathlib
import re
import struct

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORPUS = ROOT / "fuzz" / "corpus"
BANK = ROOT / "examples" / "simulated-bank"

# Must match MANIFESTS and SUPPRESS_FILES in crates/aegisq-discovery/src/fuzz.rs:
# the first byte of those targets' inputs picks the file kind.
MANIFESTS = ["Cargo.toml", "package.json", "pyproject.toml", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "requirements.txt"]
SUPPRESS_FILES = ["fuzz.py", "Fuzz.java", "fuzz.go", "fuzz.ts", "fuzz.pem", "sshd_config", "nginx.conf", "Cargo.toml"]


def read(rel):
    return (ROOT / rel).read_bytes()


def write(target, name, data):
    d = CORPUS / target
    d.mkdir(parents=True, exist_ok=True)
    (d / f"seed-{name}").write_bytes(data)


def pem_blocks(text, label):
    pattern = rf"-----BEGIN {label}-----(.*?)-----END {label}-----"
    return [base64.b64decode("".join(m.split())) for m in re.findall(pattern, text, re.S)]


def ssh_string(b):
    return struct.pack(">I", len(b)) + b


def kexinit_packet(kex, hostkeys, ciphers, macs):
    """An unencrypted SSH binary packet holding a KEXINIT (RFC 4253 7.1)."""
    payload = b"\x14" + bytes(range(16))
    for name_list in [kex, hostkeys, ciphers, ciphers, macs, macs, "none", "none", "", ""]:
        payload += ssh_string(name_list.encode())
    payload += b"\x00" + b"\x00" * 4
    padding = 8 - ((len(payload) + 5) % 8)
    if padding < 4:
        padding += 8
    return struct.pack(">IB", 1 + len(payload) + padding, padding) + payload + b"\x00" * padding


def trimmed_vector_set(path):
    """The first test of the first group of an ACVP vector set."""
    doc = json.loads((ROOT / path).read_text())
    group = dict(doc["testGroups"][0])
    group["tests"] = group["tests"][:1]
    doc["testGroups"] = [group]
    return json.dumps(doc, indent=1, sort_keys=True).encode() + b"\n"


def main():
    # PEM and DER material.
    for pem in sorted((BANK / "pki").glob("*.pem")) + [BANK / "secrets" / "legacy-hsm-export.pem"]:
        write("material_pem", pem.name, pem.read_bytes())
    for pem in sorted((BANK / "pki").glob("*.pem")):
        for i, der in enumerate(pem_blocks(pem.read_text(), "CERTIFICATE")):
            write("material_der", f"{pem.stem}-{i}.der", der)
    write("material_ssh_keys", "authorized_keys", read("examples/simulated-bank/infra/ssh/authorized_keys"))

    # Protocol configuration.
    write("config_tls", "nginx.conf", read("examples/simulated-bank/infra/nginx/nginx.conf"))
    write("config_tls", "openssl.cnf", read("examples/simulated-bank/infra/edge/openssl.cnf"))
    write(
        "config_tls",
        "httpd.conf",
        b"SSLProtocol all -SSLv3 +TLSv1.1\n"
        b"SSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA:!aNULL\n"
        b"SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:prime256v1\n",
    )
    write("config_ssh", "sshd_config", read("examples/simulated-bank/infra/ssh/sshd_config"))

    # Dependency manifests: first byte = index into MANIFESTS.
    write("deps_manifest", "requirements.txt", bytes([MANIFESTS.index("requirements.txt")]) + read("examples/simulated-bank/requirements.txt"))
    write("deps_manifest", "package.json", bytes([MANIFESTS.index("package.json")]) + read("examples/simulated-bank/services/custody/package.json"))
    write("deps_manifest", "go.mod", bytes([MANIFESTS.index("go.mod")]) + read("examples/simulated-bank/services/pq-pilot/go.mod"))
    write("deps_manifest", "Cargo.toml", bytes([MANIFESTS.index("Cargo.toml")]) + read("crates/aegisq-bench/Cargo.toml"))
    write(
        "deps_manifest",
        "pom.xml",
        bytes([MANIFESTS.index("pom.xml")])
        + b"<dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n<version>1.78</version>\n</dependency>\n",
    )
    write(
        "deps_manifest",
        "pyproject.toml",
        bytes([MANIFESTS.index("pyproject.toml")]) + b'[project]\ndependencies = ["cryptography>=43", "web3>=6"]\n',
    )

    # Suppressions: first byte = index into SUPPRESS_FILES.
    for kind, rel in [
        ("fuzz.py", "examples/simulated-bank/services/archive/archive.py"),
        ("Fuzz.java", "examples/simulated-bank/services/payments/src/main/java/bank/payments/PaymentSigner.java"),
        ("fuzz.go", "examples/simulated-bank/services/interbank/gateway.go"),
        ("fuzz.ts", "examples/simulated-bank/services/custody/src/signer.ts"),
        ("sshd_config", "examples/simulated-bank/infra/ssh/sshd_config"),
    ]:
        write("suppress_apply", pathlib.Path(rel).name, bytes([SUPPRESS_FILES.index(kind)]) + read(rel))
    write(
        "suppress_apply",
        "ignored.py",
        bytes([SUPPRESS_FILES.index("fuzz.py")])
        + b"import hashlib\nh = hashlib.md5(b'x')  # aegisq:ignore cache key only\n# aegisq:ignore legacy partner\nk = hashlib.sha1(b'y')\n",
    )
    write(
        "suppress_apply",
        "ignored-private-key.pem",
        bytes([SUPPRESS_FILES.index("fuzz.pem")])
        + b"# aegisq:ignore not allowed for private keys\n-----BEGIN RSA PRIVATE KEY----- <!-- aegisq:ignore -->\nnot a key\n-----END RSA PRIVATE KEY-----\n",
    )

    # SSH server streams: banner, then the KEXINIT packet.
    write(
        "probe_ssh",
        "openssh-mlkem",
        b"SSH-2.0-OpenSSH_9.9\r\n"
        + kexinit_packet(
            "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com",
            "ssh-ed25519,rsa-sha2-512,ecdsa-sha2-nistp256",
            "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
        ),
    )
    write(
        "probe_ssh",
        "pre-banner-classical",
        b"Authorised use only\r\nSSH-1.99-legacy\r\n"
        + kexinit_packet("diffie-hellman-group14-sha1,ecdh-sha2-nistp256", "ssh-rsa,ssh-dss", "aes128-cbc,3des-cbc", "hmac-sha1"),
    )

    write("allow_list", "allow-list.toml", read("examples/probe/allow-list.toml"))

    # ACVP vector sets: one test of each embedded set.
    for vec in sorted((ROOT / "crates" / "aegisq-bench" / "vectors").glob("*-FIPS*.json")):
        write("acvp_json", vec.name, trimmed_vector_set(vec.relative_to(ROOT)))

    # Reports and CBOMs.
    write("snapshot_json", "syntax-cases.json", read("crates/aegisq-cli/tests/golden/syntax-cases.json"))
    write("snapshot_json", "pre-0.4-syntax-cases.json", read("crates/aegisq-cli/tests/golden/pre-0.4/syntax-cases.json"))
    write("snapshot_json", "v0.4.0-simulated-bank.json", read("tests/compat/v0.4.0/simulated-bank.json"))
    write("cbom_in", "other-tool.cdx.json", read("examples/cbom/other-tool.cdx.json"))
    write("cbom_in", "syntax-cases.cdx.json", read("crates/aegisq-cli/tests/golden/syntax-cases.cdx.json"))
    write("cbom_in", "v0.4.0-simulated-bank.cdx.json", read("tests/compat/v0.4.0/simulated-bank.cdx.json"))

    # Policy rule files and aegisq.toml.
    write("policy_rules", "archive-key-transport.toml", read("crates/aegisq-cli/tests/policy/archive-key-transport.toml"))
    write(
        "policy_rules",
        "deny-and-waive.toml",
        b'schema_version = 1\nname = "Seed"\n\n'
        b'[[rule]]\nid = "no-sha1"\ndescription = "No SHA-1"\nmatch = { family = ["sha1"], asset = ["algorithm"] }\nseverity = "critical"\n\n'
        b'[[rule]]\nid = "legacy-ssh"\ndescription = "Exception"\naction = "waive"\npaths = ["infra/ssh/**"]\nuntil = 2027-09-30\n',
    )
    write("policy_config", "aegisq.toml", read("examples/simulated-bank/aegisq.toml"))


if __name__ == "__main__":
    main()
