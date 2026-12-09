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
import gzip
import json
import pathlib
import re
import struct
import tarfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORPUS = ROOT / "fuzz" / "corpus"
BANK = ROOT / "examples" / "simulated-bank"

# Must match MANIFESTS and SUPPRESS_FILES in crates/aegisq-discovery/src/fuzz.rs:
# the first byte of those targets' inputs picks the file kind.
MANIFESTS = ["Cargo.toml", "package.json", "pyproject.toml", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "requirements.txt"]
SUPPRESS_FILES = ["fuzz.py", "Fuzz.java", "fuzz.go", "fuzz.ts", "fuzz.pem", "sshd_config", "nginx.conf", "Cargo.toml"]
# Must match TS_FILES in crates/aegisq-discovery/src/fuzz.rs: the first byte of
# ast_ts inputs picks the grammar.
TS_FILES = ["fuzz.ts", "fuzz.tsx", "fuzz.js"]
# Must match WRAPPER_FILES in crates/aegisq-discovery/src/fuzz.rs: the first
# byte of ast_wrappers inputs picks the grammar.
WRAPPER_FILES = ["fuzz.py", "Fuzz.java", "fuzz.go", "fuzz.ts", "fuzz.tsx", "fuzz.js", "Fuzz.cs", "fuzz.rs"]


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
    # W1-18a (PR-ast-2): suppression reasons next to, and made of, key-shaped
    # values (synthetic, never a real key).
    write(
        "suppress_apply",
        "ai-reasons.ts",
        bytes([SUPPRESS_FILES.index("fuzz.ts")])
        + b'/* aegisq:ignore */ new OpenAI({ apiKey: "sk-proj-Ab3dEfGh_' + b"Q7mZ2vK9" * 3 + b'-cdEFghIJ" });\n'
        + b'const u = "https://api.mistral.ai"; // aegisq:ignore sk-proj-' + b"Q7mZ2vK9" * 3 + b"\n"
        + b"x = 1 // aegisq:ignore token Ab3dEfGh_Q7mZ2vK9-cdEFghIJ12 */ y\n",
    )

    # C# syntax analysis: the syntax cases, and small inputs that stress the
    # grammar (deep nesting, unterminated literals, interpolation holes).
    for cs in sorted((ROOT / "examples" / "syntax-cases" / "csharp").glob("*.cs")):
        write("ast_csharp", cs.name, cs.read_bytes())
    write("ast_csharp", "nested.cs", b"class A { int F() => RSA.Create(" + b"G(" * 2000 + b"1024" + b")" * 2000 + b"); }\n")
    write(
        "ast_csharp",
        "unterminated.cs",
        b'class A { const int B = 1024; string s = @"RSA.Create(B)\nvar t = $"{MD5.Create(}\n/* DES.Create()\n',
    )
    write(
        "ast_csharp",
        "literals.cs",
        b'class A {\n  const string T = """\n    DESede\n    """;\n'
        b'  void F(int b) { G(out var k, ref b); var x = $@"{SHA1.Create():X2} {RSA.Create(\n b)}"; '
        b"MLKem.GenerateKey(\n MLKemAlgorithm.MLKem512); char c = '\\''; }\n}\n",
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

    # Replies to the TLS 1.0/1.1 ClientHello: the first byte picks the version
    # offered (even: TLS 1.0, odd: TLS 1.1), as in fuzz_server_hello in
    # crates/aegisq-probe/src/fuzz.rs.
    def server_hello(version, suite, session_id=b"\x09" * 32):
        body = struct.pack(">H", version) + b"\x07" * 32 + bytes([len(session_id)]) + session_id + struct.pack(">H", suite) + b"\x00"
        hs = b"\x02" + struct.pack(">I", len(body))[1:] + body
        return b"\x16\x03" + bytes([version & 0xFF]) + struct.pack(">H", len(hs)) + hs

    write("server_hello", "tls10-accepted", b"\x00" + server_hello(0x0301, 0xC013))
    write("server_hello", "tls11-accepted", b"\x01" + server_hello(0x0302, 0x002F, b""))
    write("server_hello", "tls11-lower", b"\x01" + server_hello(0x0301, 0xC009))
    write("server_hello", "alert-protocol-version", b"\x00\x15\x03\x01\x00\x02\x02\x46")
    write("server_hello", "alert-handshake-failure", b"\x01\x15\x03\x01\x00\x02\x02\x28")
    write("server_hello", "oversized", b"\x00\x16\x03\x01\x40\x01" + b"\x02" * 64)
    write("server_hello", "truncated", b"\x00" + server_hello(0x0301, 0xC013)[:30])
    write("server_hello", "http", b"\x00HTTP/1.1 400 Bad Request\r\n\r\n")

    # A SOCKS5 proxy's replies: the first byte picks the destination (bits 0-1:
    # IPv4 pin, IPv6 pin, host name), credentials (bit 2) and the read size
    # (bits 3-7: 1 to 32 bytes), as in fuzz_socks_reply in
    # crates/aegisq-probe/src/fuzz.rs; the rest is everything the proxy sends.
    def socks_mode(dest, creds, chunk):
        return bytes([dest | (4 if creds else 0) | ((chunk - 1) << 3)])

    bound_v4 = b"\x05\x00\x00\x01\x0a\x14\x00\x09\x04\x38"
    write("socks_reply", "ipv4-no-auth", socks_mode(0, False, 1) + b"\x05\x00" + bound_v4 + b"SSH-2.0-x\r\n")
    write("socks_reply", "ipv6-auth", socks_mode(1, True, 7) + b"\x05\x02\x01\x00" + b"\x05\x00\x00\x04" + b"\x00" * 16 + b"\x01\xbb")
    write("socks_reply", "domain-bound", socks_mode(2, False, 32) + b"\x05\x00" + b"\x05\x00\x00\x03\x0bproxy.local\x01\xbb")
    write("socks_reply", "no-acceptable-method", socks_mode(0, True, 2) + b"\x05\xff")
    write("socks_reply", "auth-rejected", socks_mode(2, True, 3) + b"\x05\x02\x01\x01")
    write("socks_reply", "host-unreachable", socks_mode(2, False, 4) + b"\x05\x00" + b"\x05\x04\x00\x01" + b"\x00" * 6)
    write("socks_reply", "truncated", socks_mode(0, False, 5) + b"\x05\x00\x05\x00\x00\x03\xc8abc")
    write("socks_reply", "http", socks_mode(0, False, 32) + b"HTTP/1.1 400 Bad Request\r\n\r\n")

    # ELF and PE executables (examples/artefacts/bin/, made by its build.sh).
    for name in ["openssl-keygen", "plain", "cng-keygen.exe", "plain.exe"]:
        write("elf_pe", name, read(f"examples/artefacts/bin/{name}"))

    # ACVP vector sets: one test of each embedded set.
    for vec in sorted((ROOT / "crates" / "aegisq-bench" / "vectors").glob("*-FIPS*.json")):
        write("acvp_json", vec.name, trimmed_vector_set(vec.relative_to(ROOT)))

    # Out-of-process provider responses: the first byte sets the line cap
    # (16 * (byte + 1) bytes); the lines answer the handshake (request 0) and
    # the requests after it in turn. Must match fuzz_external_reply in
    # crates/aegisq-bench/src/fuzz.rs.
    def reply_lines(*objs):
        return b"".join(json.dumps(o, separators=(",", ":")).encode() + b"\n" for o in objs)

    hello = {"id": 0, "ok": True, "outputs": {"name": "go-mlkem", "about": "Go crypto/mlkem"}}
    write(
        "external_reply",
        "session",
        b"\xff"
        + reply_lines(
            hello,
            {"id": 1, "ok": True, "outputs": {"ek": "00ff", "dk": "0102"}},
            {"id": 2, "unsupported": True, "reason": "ML-KEM-512 is not offered"},
            {"id": 3, "error": "the key is rejected"},
            {"id": 4, "ok": True, "outputs": {"valid": False}},
            {"id": 5, "ok": True, "outputs": {"ek": "00", "dk": "01", "extra": "02"}},
            {"id": 6, "ok": True, "outputs": {"accepted": "yes"}},
        ),
    )
    write("external_reply", "wrong-id", b"\xff" + reply_lines(hello, {"id": 2, "ok": True, "outputs": {"ek": "00", "dk": "01"}}))
    write("external_reply", "bad-name", b"\xff" + reply_lines({"id": 0, "ok": True, "outputs": {"name": "my helper\x1b[2J", "about": "x\ny"}}))
    write("external_reply", "crlf-and-truncated", b"\x7f" + reply_lines(hello).replace(b"\n", b"\r\n") + b'{"id":1,"error":"cut')
    write("external_reply", "over-cap", b"\x00" + reply_lines(hello))

    # experimental-signing: allowed-signers files, signatures and statements,
    # from the TEST ONLY fixtures (their README.md). For attest_verify the
    # first byte picks the case (0 a signature over before.json, 1 over
    # after.json, 2 a statement and its signature, the statement's length in
    # two big-endian bytes). Must match crates/aegisq-report/src/fuzz/signing.rs.
    signing = "crates/aegisq-cli/tests/fixtures/signing/"
    keys = {k: read(signing + f"{k}.pub").decode().strip() for k in ["alice", "bob", "carol", "mallory"]}
    write("attest_allowed_signers", "allowed_signers", read(signing + "allowed_signers"))
    write(
        "attest_allowed_signers",
        "options",
        (
            f'"a@x, b@x" {keys["alice"]}\n'
            f'c@x namespaces="git,aegisq-report" {keys["bob"]}\n'
            f'd@x NAMESPACES="file" {keys["mallory"]}\n'
            f"# a comment\n\n"
            f'e@x {keys["carol"]}\n'
            f"f@x ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ\n"
        ).encode(),
    )
    write("attest_allowed_signers", "cert-authority", f'a@x cert-authority,namespaces="aegisq-report" {keys["alice"]}\n'.encode())
    write("attest_allowed_signers", "validity", f'a@x valid-after="20260101" {keys["alice"]}\n'.encode())

    write("attest_verify", "before.json.sig", b"\x00" + read(signing + "before.json.sig"))
    write("attest_verify", "after.json.sig", b"\x01" + read(signing + "after.json.sig"))
    for name in ["before.json.mallory.sig", "before.json.other-namespace.sig", "before.json.p384.sig"]:
        write("attest_verify", name, b"\x00" + read(signing + name))
    write("attest_verify", "swapped.sig", b"\x01" + read(signing + "before.json.sig"))
    statement = read(signing + "before.statement.json")
    statement_sig = read(signing + "before.statement.json.sig")
    write("attest_verify", "before.statement.json", b"\x02" + struct.pack(">H", len(statement)) + statement + statement_sig)
    envelope = json.dumps(
        {"payloadType": "application/vnd.in-toto+json", "payload": base64.b64encode(statement).decode(), "signatures": []}, indent=2
    ).encode()
    write("attest_verify", "before.statement.dsse.json", b"\x02" + struct.pack(">H", len(envelope)) + envelope + statement_sig)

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

    # Unified data-policy documents (experimental-data-policy): org, project
    # and waiver file, synthetic.
    for name in ("org.policy.toml", "support.policy.toml", "waivers.toml"):
        write("data_policy", name, read("crates/aegisq-policy/tests/data_policy/" + name))
    # A limit window ending in a multi-byte character (W1-18b: it panicked
    # before), and an unquoted value that toml would quote in its error.
    org = read("crates/aegisq-policy/tests/data_policy/org.policy.toml")
    assert b'window = "1h"' in org and b'credential_ref = "openai-eu-prod"' in org
    write("data_policy", "window-multibyte.policy.toml", org.replace(b'window = "1h"', 'window = "1é"'.encode(), 1))
    write("data_policy", "unquoted.policy.toml", org.replace(b'credential_ref = "openai-eu-prod"', b"credential_ref = openai-eu-prod", 1))
    # The same target reads its input as an `aegisq policy test` fixture file.
    for name in ("support.fixtures.toml", "org.fixtures.toml"):
        write("data_policy", name, read("examples/data-policy/" + name))

    # Rust syntax analysis: the syntax cases, and small inputs that stress the
    # grammar (deep nesting, nested block comments, unterminated raw strings,
    # macros, method chains).
    for rs in sorted((ROOT / "examples" / "syntax-cases" / "rust").glob("*.rs")):
        write("ast_rust", rs.name, rs.read_bytes())
    write("ast_rust", "nested.rs", b"fn f() { RsaPrivateKey::new(r, " + b"g(" * 2000 + b"1024" + b")" * 2000 + b"); }\n")
    write(
        "ast_rust",
        "unterminated.rs",
        b'const B: usize = 1024;\n/* /* Rsa::generate(512) */\nlet s = r##"MessageDigest::md5()"#;\nRsa::generate(\n B\n',
    )
    write(
        "ast_rust",
        "literals.rs",
        b"static mut M: u32 = 2048;\nconst G: &[u8] = b\"X25519\";\n"
        b"fn f<'a, const N: usize>(x: &'a str) -> char {\n"
        b"    let k = Rsa::generate(M as u32)\n        .unwrap();\n"
        b'    println!("{} {:?}", Rsa::generate(N), vec![MessageDigest::sha1()]);\n'
        b"    match x { b if b.len() > N => 'x', _ => '\\'' }\n}\n",
    )

    # TypeScript, TSX and JavaScript source: first byte = index into TS_FILES.
    cases = ROOT / "examples" / "syntax-cases"
    for path in sorted((cases / "ts").iterdir()) + sorted((cases / "js").iterdir()):
        kind = {".ts": "fuzz.ts", ".tsx": "fuzz.tsx"}.get(path.suffix, "fuzz.js")
        write("ast_ts", path.name, bytes([TS_FILES.index(kind)]) + path.read_bytes())

    # Wrapper following (ast/wrappers.rs) runs inside every grammar's
    # analysis: seed each target that has a grammar with its wrapper case.
    wrappers = cases / "wrappers"
    write("ast_ts", "wrappers-keys.ts", bytes([TS_FILES.index("fuzz.ts")]) + (wrappers / "keys.ts").read_bytes())
    write("ast_csharp", "wrappers-KeyFactory.cs", (wrappers / "KeyFactory.cs").read_bytes())
    write("ast_rust", "wrappers-keys.rs", (wrappers / "keys.rs").read_bytes())
    # ast_wrappers: first byte = index into WRAPPER_FILES. Every wrapper case,
    # the Python, Java and Go syntax cases (no other target parses them), and
    # nested definitions that each pass the parameter on.
    kinds = {".py": "fuzz.py", ".java": "Fuzz.java", ".go": "fuzz.go", ".ts": "fuzz.ts", ".cs": "Fuzz.cs", ".rs": "fuzz.rs"}
    for path in sorted(wrappers.iterdir()):
        write("ast_wrappers", path.name, bytes([WRAPPER_FILES.index(kinds[path.suffix])]) + path.read_bytes())
    for path in sorted(cases.iterdir()):
        if path.is_file() and path.suffix in (".py", ".java", ".go"):
            write("ast_wrappers", f"syntax-{path.name}", bytes([WRAPPER_FILES.index(kinds[path.suffix])]) + path.read_bytes())
    write(
        "ast_wrappers",
        "nested.py",
        bytes([WRAPPER_FILES.index("fuzz.py")])
        + b"".join(b"    " * i + b"def k%d(bits):\n" % i for i in range(60))
        + b"    " * 60
        + b"return rsa.generate_private_key(key_size=bits)\nk0(1024)\nk59(512)\n",
    )
    write(
        "ast_wrappers",
        "wrapper-of-wrapper.go",
        bytes([WRAPPER_FILES.index("fuzz.go")])
        + b"package a\nconst b = 1024\nfunc k(bits int) { rsa.GenerateKey(rand.Reader, bits) }\n"
        + b"func o(x int) { k(x) }\nfunc f(bits ...int) { k(b); o(512); k(bits...) }\n",
    )
    # Python, Java and Go syntax analysis, each with its own target: the
    # syntax cases, the wrapper case, the simulated bank's files, and small
    # inputs that stress the grammar (deep nesting, unterminated literals and
    # comments).
    own = {".py": "ast_python", ".java": "ast_java", ".go": "ast_go"}
    for path in sorted(cases.iterdir()):
        if path.is_file() and path.suffix in own:
            write(own[path.suffix], path.name, path.read_bytes())
    for path in sorted(wrappers.iterdir()):
        if path.suffix in own:
            write(own[path.suffix], f"wrappers-{path.name}", path.read_bytes())
    for path in sorted(BANK.rglob("*")):
        if path.is_file() and path.suffix in own:
            write(own[path.suffix], f"bank-{path.name}", path.read_bytes())
    write("ast_python", "nested.py", b"k = rsa.generate_private_key(key_size=" + b"g(" * 2000 + b"1024" + b")" * 2000 + b")\n")
    write(
        "ast_python",
        "unterminated.py",
        b'B = 1024\ns = """hashlib.md5(x)\nk = rsa.generate_private_key(\n  key_size=B,\nt = f"{hashlib.sha1(b\'x\')!r:>{B}}"\n',
    )
    # W1-18a (PR-ast-1): comments between the parts of implicitly
    # concatenated strings, and a concatenated docstring.
    write(
        "ast_python",
        "concatenated.py",
        b'u = ("https://a.example"  # see https://api.openai.com/v1\n     "/path" f"{x}"  # hashlib.md5(x)\n     b"x")\n'
        b'def f():\n    "gpt-4o " "docs"\n    return hashlib.sha1(b"a" "b")\n',
    )
    write("ast_java", "nested.java", b"class A { void f() { g.initialize(" + b"h(" * 2000 + b"1024" + b")" * 2000 + b"); } }\n")
    write(
        "ast_java",
        "unterminated.java",
        b'class A { static final String T = "DESede/CBC/PKCS5Padding";\n/* Cipher.getInstance("DES")\n'
        b'String s = """\n  MessageDigest.getInstance("MD5")\nvoid f() { Cipher.getInstance(\n T\n',
    )
    write("ast_go", "nested.go", b"package a\nfunc f() { rsa.GenerateKey(rand.Reader, " + b"g(" * 2000 + b"1024" + b")" * 2000 + b") }\n")
    write(
        "ast_go",
        "unterminated.go",
        b"package a\nconst b = 1024\nvar s = `md5.Sum(x)\n/* sha1.New()\nfunc f() { rsa.GenerateKey(\n rand.Reader, b\n",
    )
    write("ast_ts", "signer.ts", bytes([TS_FILES.index("fuzz.ts")]) + read("examples/simulated-bank/services/custody/src/signer.ts"))
    write(
        "ast_ts",
        "unterminated.js",
        bytes([TS_FILES.index("fuzz.js")]) + b"const a = `${f({ modulusLength: B,\n/* createHash('md5') \n'\xc3\xa9\nnew X(\n",
    )
    # jar: the JAR fixture, its nested JAR, and each class file and key store
    # on its own (a class file is also parsed directly by fuzz_jar).
    jar_path = ROOT / "examples" / "artefacts" / "jar" / "bank-payments.jar"
    write("jar", "bank-payments.jar", jar_path.read_bytes())
    with zipfile.ZipFile(jar_path) as jar:
        for name in sorted(jar.namelist()):
            if name.endswith((".jar", ".class", ".p12", ".jks")):
                write("jar", name.replace("/", "-"), jar.read(name))
    # oci: both image fixtures, each layer on its own (a plain tar archive),
    # and one layer gzip-compressed (fuzz_oci reads gzip input by its magic).
    oci = ROOT / "examples" / "artefacts" / "oci"
    for name in ("bank-image.oci.tar", "bank-image.docker.tar"):
        write("oci", name, (oci / name).read_bytes())
    layers = []
    with tarfile.open(oci / "bank-image.docker.tar") as image:
        for member in sorted(image.getmembers(), key=lambda m: m.name):
            if member.isfile() and member.name.endswith("/layer.tar"):
                layers.append(image.extractfile(member).read())
    for i, layer in enumerate(layers):
        write("oci", f"layer-{i + 1}.tar", layer)
    write("oci", "layer-1.tar.gz", gzip.compress(layers[0], mtime=0))

    # hcl: each Terraform fixture (also read as state, which it is not), the
    # state fixture (also read as HCL, which it is not), and malformed input.
    for name in ["aws.tf", "gcp.tf", "azure.tf", "tls.tf", "terraform.tfstate"]:
        write("hcl", name, read(f"examples/kms/terraform/{name}"))
    write("hcl", "unterminated.tf", b'resource "aws_kms_key" "k" {\n  key_spec = "RSA_2048\n  policy = <<EOT\n')
    write("hcl", "nested.tf", b"a = " + b"[" * 80 + b"\n")

    # kms_json: each CLI export fixture, one in UTF-16 with a byte-order mark
    # (as PowerShell writes), a truncated export and deep nesting.
    cli = ROOT / "examples" / "kms" / "cli"
    for name in sorted(p.name for p in cli.iterdir() if p.suffix in (".json", ".txt")):
        write("kms_json", name, (cli / name).read_bytes())
    write("kms_json", "azure-key-show.utf16.json", b"\xff\xfe" + (cli / "azure-key-show.json").read_text().encode("utf-16-le"))
    write("kms_json", "truncated.json", b'{"KeyMetadata": {"KeyId": "k", "KeySpec": "RSA_2048", "Plaint')
    write("kms_json", "nested.json", b'{"KeyMetadata": ' + b"[" * 80 + b"\n")

    # smtp_reply: an SMTP server's greeting, EHLO reply and STARTTLS reply.
    # Must match smtp_script in crates/aegisq-probe/src/fuzz.rs: the first
    # byte sets the read size, then two big-endian lengths (greeting, EHLO
    # reply), then the replies.
    def smtp_session(chunk, greeting, ehlo, ready):
        return bytes([chunk]) + struct.pack(">HH", len(greeting), len(ehlo)) + greeting + ehlo + ready

    greeting = b"220-mx.bank.example ESMTP\r\n220 ready\r\n"
    ehlo = b"250-mx.bank.example\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-STARTTLS\r\n250 8BITMIME\r\n"
    write("smtp_reply", "starttls-ready", smtp_session(15, greeting, ehlo, b"220 2.0.0 Ready to start TLS\r\n"))
    write("smtp_reply", "starttls-454", smtp_session(3, greeting, ehlo, b"454 4.7.0 TLS not available\r\n"))
    write("smtp_reply", "not-advertised", smtp_session(255, b"220 mx\n", b"250-mx\n250 SIZE 1\n", b""))
    write("smtp_reply", "injected", smtp_session(255, b"220 mx\r\n", b"250 mx\r\n250-STARTTLS\r\n", b"220 go\r\n\x16\x03\x01"))
    write("smtp_reply", "long-reply", b"250-" + b"x" * 500 + b"\r\n" + b"250-STARTTLS\r\n" * 62 + b"250 end\r\n")

    # ldap_ber: an LDAP server's response to the StartTLS ExtendedRequest,
    # also played as a PostgreSQL server's answer to the SSLRequest. Must
    # match fuzz_ldap_ber in crates/aegisq-probe/src/fuzz.rs: the first byte
    # sets the read size, the rest is the reply.
    def ber(tag, value, long_form=False):
        if long_form:
            return bytes([tag, 0x84]) + struct.pack(">I", len(value)) + value
        if len(value) < 0x80:
            return bytes([tag, len(value)]) + value
        return bytes([tag, 0x82]) + struct.pack(">H", len(value)) + value

    def ldap_response(message_id, code, diagnostic=b"", extra=b"", long_form=False):
        op = ber(0x0A, bytes([code]), long_form) + ber(0x04, b"", long_form) + ber(0x04, diagnostic, long_form) + extra
        body = ber(0x02, bytes([message_id]), long_form) + ber(0x78, op, long_form)
        return ber(0x30, body, long_form)

    starttls_oid = b"1.3.6.1.4.1.1466.20037"
    write("ldap_ber", "success", b"\xff" + ldap_response(1, 0))
    write("ldap_ber", "success-named", b"\x02" + ldap_response(1, 0, extra=ber(0x8A, starttls_oid)))
    write("ldap_ber", "success-long-form", b"\x06" + ldap_response(1, 0, long_form=True))
    write("ldap_ber", "protocol-error", b"\xff" + ldap_response(1, 2, b"unsupported extended operation"))
    write("ldap_ber", "notice-of-disconnection", b"\xff" + ldap_response(0, 52, b"server shutting down", ber(0x8A, b"1.3.6.1.4.1.1466.20036")))
    write("ldap_ber", "other-message-id", b"\xff" + ldap_response(7, 0))
    write("ldap_ber", "injected", b"\xff" + ldap_response(1, 0) + b"\x16\x03\x01")
    write("ldap_ber", "indefinite", b"\xff\x30\x80" + ldap_response(1, 0)[2:] + b"\x00\x00")
    write("ldap_ber", "nested", b"\xff" + ber(0x30, ber(0x02, b"\x01") + ber(0x78, ber(0x0A, b"\x00") + ber(0x04, b"") * 2 + ber(0x8B, b"\x30\x02" * 60))))
    write("ldap_ber", "oversized", b"\xff\x30\x84\x7f\xff\xff\xff" + b"\x02\x01\x01")
    write("ldap_ber", "postgres-s", b"\x00S")
    write("ldap_ber", "postgres-n", b"\x00N")
    write("ldap_ber", "postgres-error", b"\xffE\x00\x00\x00\x2aSFATAL\x00C0A000\x00Munsupported frontend protocol\x00\x00")
    write("ldap_ber", "postgres-s-injected", b"\xffS\x16\x03\x01")

    # dotenv: the AI fixture's .env, and inputs that stress the parser (export,
    # quotes, an unclosed multi-line value, invalid names, a key-shaped value
    # built here so none is committed outside the corpus).
    ai = ROOT / "examples" / "ai-config"
    write("dotenv", "fixture.env", (ai / ".env").read_bytes())
    write("dotenv", "shapes.env", b"export OPENAI_API_KEY='abc def'\nHF_TOKEN=\"multi\nline\"\n9BAD=1\n=x\nA.B-C=v # c\nGROQ_API_KEY=${G}\n")
    write("dotenv", "patterns.txt", b"k = \"sk-ant-api03-" + b"Q7mZ2vK9" * 4 + b"\"\nos.environ[\"OPENAI_API_KEY\"] = \"" + b"Q7mZ2vK9" * 2 + b"\"\n")

    # ai_endpoint_url: a URL on its own, then configuration and source lines.
    write("ai_endpoint_url", "url", b"https://user:pass@API.OpenAI.com.:8443/v1/chat?key=x#frag")
    write("ai_endpoint_url", "ipv6", b"http://[::1]:11434/api/chat")
    write("ai_endpoint_url", "settings.yaml", (ai / "config" / "settings.yaml").read_bytes())
    write("ai_endpoint_url", "app.py", (ai / "src" / "app.py").read_bytes())
    write("ai_endpoint_url", "server.ts", (ai / "src" / "server.ts").read_bytes())

    # mcp_config: the first byte picks the file name (MCP_FILES in
    # crates/aegisq-discovery/src/fuzz.rs: .mcp.json, mcp.json,
    # claude_desktop_config.json, fuzz.json, and the per-user files of W1-09:
    # ~/.claude.json read with Claude Code's projects, ~/mcp.json).
    write("mcp_config", "mcp.json", b"\x00" + (ai / ".mcp.json").read_bytes())
    write("mcp_config", "vscode-mcp.jsonc", b"\x01" + (ai / ".vscode" / "mcp.json").read_bytes())
    write("mcp_config", "settings-shape.json", b"\x03" + b'{"mcp": {"servers": {"m": {"command": "C:\\\\tools\\\\srv.exe", "args": ["run"]}}}}')
    write("mcp_config", "truncated.json", b"\x02" + b'{"mcpServers": {"x": {"command": "npx", "args": ["-y", "pk')
    write("mcp_config", "nested.json", b"\x00" + b'{"mcpServers": ' + b"[" * 40 + b"]" * 40 + b"}")
    # W1-18a (PR-ai-discovery-1, -2, PR-outputs-3): launcher flags whose value
    # would be read as the package, and a command with embedded arguments.
    write(
        "mcp_config",
        "launchers.json",
        b"\x00"
        + b'{"mcpServers": {"p": {"command": "podman", "args": ["run", "--creds", "u:Q7mZ2vK9", "img"]},'
        + b' "n": {"command": "npx", "args": ["--//r.example/:_authToken", "npm_Q7mZ2vK9", "pkg"]},'
        + b' "e": {"command": "npx -y pkg --token Q7mZ2vK9"}, "u": {"url": "https://mcp.example/sse"}}}',
    )
    write(
        "mcp_config",
        "user-claude-code.json",
        b"\x04"
        + b'{"numStartups": 3, "projects": {"/home/u/app": {"allowedTools": [], "mcpServers": '
        + b'{"db": {"command": "/home/u/bin/db", "env": {"DB_PASSWORD": "pw-literal-1"}}}}, "/home/u/x": 1}, '
        + b'"mcpServers": {"gh": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], '
        + b'"env": {"OPENAI_API_KEY": "literal-value-1"}}}}',
    )
    write(
        "mcp_config",
        "user-mcp.json",
        b"\x05"
        + b'{"mcpServers": {"r": {"type": "http", "url": "https://mcp.example.com/sse", '
        + b'"headers": {"Authorization": "Bearer ${input:token}", "X-Api-Key": "literal-key-1"}}}}',
    )

if __name__ == "__main__":
    main()
