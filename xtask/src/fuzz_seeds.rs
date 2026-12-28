//! `cargo xtask fuzz-seeds`: write the seed inputs of fuzz/corpus/<target>/
//! from the repository's examples (formerly fuzz/seed_corpus.py).
//!
//! Seeds are named seed-<what>; crash regressions found later are committed
//! next to them as regression-<what>, and both are replayed on every push by
//! crates/aegisq-cli/tests/fuzz_corpus.rs.
//!
//!     cargo xtask fuzz-seeds [--out DIR]
//!
//! The command only reads files in this repository and writes under
//! fuzz/corpus/ (or DIR). It is deterministic, so re-running it leaves the
//! seeds unchanged. It writes the same bytes the Python script wrote, except
//! oci/seed-layer-1.tar.gz: a gzip of the same layer, compressed by
//! miniz_oxide rather than zlib.
//!
//! Exit status: 0 written, 1 a fixture is missing or malformed, 2 usage error.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use base64::Engine;

use crate::common::repo;
use crate::pyjson::{self, Style, COMPACT, DEFAULT, J};

/// C# with `#if`, which is read once more for each choice of its parts.
const DIRECTIVES: [(&str, &str); 7] = [
    ("directives-between-parts.cs", "using System.Security.Cryptography;\nclass A {\n  void F() { var h = SHA1\n#if NET\n .HashData(d);\n#else\n .Create().ComputeHash(d);\n#endif\n }\n}\n"),
    ("directives-nested.cs", "using System.Security.Cryptography;\nclass A {\nvoid F() { var h = CryptoConfig\n#if A\n#if B\n.CreateFromName(\"MD5\")\n#else\n.CreateFromName(\"SHA1\")\n#endif\n#elif C\n.CreateFromName(\"DES\")\n#else\n.CreateFromName(\"RC2\")\n#endif\n; }\n}\n"),
    ("directives-open-string.cs", "using System.Security.Cryptography;\nclass A {\n#if false\n  var p = @\"c:\\old\n#endif\n  string s = \"src/*.cs\";\n  object h = MD5.Create();\n  /* the end */\n  string t = \"x\";\n}\n"),
    ("directives-open-comment.cs", "using System.Security.Cryptography;\nclass A {\n#if false\nnotes: src/* and so\n#endif\nvar s = $\"{ MD5.Create().ComputeHash(x) } t\";\nvar g = CryptoConfig.CreateFromName(\n\"MD5\");\n}\n"),
    ("directives-open-raw-string.cs", "using System.Security.Cryptography;\nclass A {\n#if false\nsay \"\"\" now\n#endif\nvar g = CryptoConfig.CreateFromName(\n\"MD5\");\n}\n"),
    ("directives-run-time-name.cs", "using System.Security.Cryptography;\nclass A {\nvoid F(string name) { var h = HashAlgorithm\n#if A\n#endif\n.Create(name); log(\"HashAlgorithm.Create(name)\"); }\n}\n"),
    ("directives-without-pairs.cs", "using System.Security.Cryptography;\nclass A {\n#endif\n#else\nvoid F() { var h = MD5\n#if A\n.Create(); }\n}\n"),
];

/// Must match MANIFESTS and SUPPRESS_FILES in
/// crates/aegisq-discovery/src/fuzz.rs: the first byte of those targets'
/// inputs picks the file kind.
const MANIFESTS: [&str; 8] =
    ["Cargo.toml", "package.json", "pyproject.toml", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "requirements.txt"];
const SUPPRESS_FILES: [&str; 8] = ["fuzz.py", "Fuzz.java", "fuzz.go", "fuzz.ts", "fuzz.pem", "sshd_config", "nginx.conf", "Cargo.toml"];
/// Must match TS_FILES in crates/aegisq-discovery/src/fuzz.rs: the first byte
/// of ast_ts inputs picks the grammar.
const TS_FILES: [&str; 3] = ["fuzz.ts", "fuzz.tsx", "fuzz.js"];
/// Must match WRAPPER_FILES in crates/aegisq-discovery/src/fuzz.rs: the first
/// byte of ast_wrappers inputs picks the grammar.
const WRAPPER_FILES: [&str; 8] = ["fuzz.py", "Fuzz.java", "fuzz.go", "fuzz.ts", "fuzz.tsx", "fuzz.js", "Fuzz.cs", "fuzz.rs"];
/// Must match SCAN_FILES in crates/aegisq-discovery/src/fuzz.rs: the first
/// byte of scan_file inputs picks the file's name.
const SCAN_FILES: [&str; 28] = [
    "fuzz.py",
    "Fuzz.java",
    "fuzz.go",
    "fuzz.ts",
    "fuzz.js",
    "Fuzz.cs",
    "fuzz.rs",
    "fuzz.c",
    "fuzz.rb",
    "fuzz.php",
    "Fuzz.sol",
    "Fuzz.kt",
    "fuzz.ipynb",
    "fuzz.sh",
    "fuzz",
    "sshd_config",
    "nginx.conf",
    "fuzz.yaml",
    "fuzz.json",
    "mcp.json",
    ".env",
    "fuzz.txt",
    "package.json",
    "pom.xml",
    "requirements.txt",
    "authorized_keys",
    "fuzz.pem",
    "fuzz.key",
];

type R<T> = Result<T, String>;

/// The index of `name` in `list`, as the input's first byte.
fn idx(list: &[&str], name: &str) -> u8 {
    list.iter().position(|n| *n == name).expect("a listed kind") as u8
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn rep(b: &[u8], n: usize) -> Vec<u8> {
    b.repeat(n)
}

/// pathlib's suffix: the last `.ext` of a name, not counting a leading dot.
fn suffix(name: &str) -> &str {
    match name.rfind('.') {
        Some(i) if i > 0 && i < name.len() - 1 => &name[i..],
        _ => "",
    }
}

/// pathlib's stem.
fn stem(name: &str) -> &str {
    &name[..name.len() - suffix(name).len()]
}

fn ssh_string(b: &[u8]) -> Vec<u8> {
    cat(&[&(b.len() as u32).to_be_bytes(), b])
}

/// `authorized_keys` lines with an OpenSSH certificate for each way an RSA
/// authority signs, and one by an ECDSA authority. The keys and signatures
/// are filler of the right size: they belong to nobody and verify nothing.
fn ssh_certificates() -> String {
    let strings = |all: &[&[u8]]| all.iter().flat_map(|s| ssh_string(s)).collect::<Vec<u8>>();
    let modulus = cat(&[&[0, 0xc1], &[0x41; 127]]);
    let rsa = strings(&[b"ssh-rsa", &[1, 0, 1], &modulus]);
    let ecdsa = strings(&[b"ecdsa-sha2-nistp256", b"nistp256", &[4; 65]]);
    let mut signed: Vec<(&[u8], Vec<u8>)> =
        ["ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"].map(|name| (&rsa[..], strings(&[name.as_bytes(), &[1; 128]]))).into();
    signed.push((&ecdsa, strings(&[b"ecdsa-sha2-nistp256", &strings(&[&[1; 32], &[1; 32]])])));
    let mut text = String::new();
    for (authority, signature) in signed {
        let ty = "ssh-ed25519-cert-v01@openssh.com";
        let data = cat(&[
            &strings(&[ty.as_bytes(), &[7; 32], &[1; 32]]),
            &[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1],
            &strings(&[b"seed", b"seed"]),
            &[0; 16],
            &strings(&[b"", b"", b"", authority, &signature]),
        ]);
        text.push_str(&format!("{ty} {} seed\n", base64::engine::general_purpose::STANDARD.encode(data)));
    }
    text
}

/// An unencrypted SSH binary packet holding a KEXINIT (RFC 4253 7.1).
fn kexinit_packet(kex: &str, hostkeys: &str, ciphers: &str, macs: &str) -> Vec<u8> {
    let mut payload = vec![0x14];
    payload.extend(0u8..16);
    for list in [kex, hostkeys, ciphers, ciphers, macs, macs, "none", "none", "", ""] {
        payload.extend(ssh_string(list.as_bytes()));
    }
    payload.extend([0u8; 5]);
    let mut padding = 8 - ((payload.len() + 5) % 8);
    if padding < 4 {
        padding += 8;
    }
    cat(&[&((1 + payload.len() + padding) as u32).to_be_bytes(), &[padding as u8], &payload, &vec![0; padding]])
}

/// The DER bodies of the `label` PEM blocks in `text`.
fn pem_blocks(text: &str, label: &str) -> R<Vec<Vec<u8>>> {
    let (begin, end) = (format!("-----BEGIN {label}-----"), format!("-----END {label}-----"));
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(b) = rest.find(&begin) {
        let after = &rest[b + begin.len()..];
        let Some(e) = after.find(&end) else { break };
        let body: String = after[..e].split_whitespace().collect();
        out.push(base64::engine::general_purpose::STANDARD.decode(body).map_err(|e| format!("{label} block: {e}"))?);
        rest = &after[e + end.len()..];
    }
    Ok(out)
}

/// Python's str.strip() (whitespace at both ends).
fn strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace())
}

/// pathlib's read_text(): universal newlines.
fn universal_newlines(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

fn obj(pairs: Vec<(&str, J)>) -> J {
    J::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn s(v: &str) -> J {
    J::Str(v.to_string())
}

fn n(v: i64) -> J {
    J::Int(v)
}

/// One JSON line per object, as json.dumps(separators=(",", ":")) wrote them.
fn reply_lines(objs: &[J]) -> Vec<u8> {
    objs.iter().flat_map(|o| (pyjson::dumps(o, COMPACT) + "\n").into_bytes()).collect()
}

fn ber(tag: u8, value: &[u8], long_form: bool) -> Vec<u8> {
    if long_form {
        return cat(&[&[tag, 0x84], &(value.len() as u32).to_be_bytes(), value]);
    }
    if value.len() < 0x80 {
        return cat(&[&[tag, value.len() as u8], value]);
    }
    cat(&[&[tag, 0x82], &(value.len() as u16).to_be_bytes(), value])
}

fn ldap_response(message_id: u8, code: u8, diagnostic: &[u8], extra: &[u8], long_form: bool) -> Vec<u8> {
    let op = cat(&[&ber(0x0A, &[code], long_form), &ber(0x04, b"", long_form), &ber(0x04, diagnostic, long_form), extra]);
    let body = cat(&[&ber(0x02, &[message_id], long_form), &ber(0x78, &op, long_form)]);
    ber(0x30, &body, long_form)
}

/// A reply to the TLS 1.0/1.1 ClientHello.
fn server_hello(version: u16, suite: u16, session_id: &[u8]) -> Vec<u8> {
    let body = cat(&[&version.to_be_bytes(), &[7; 32], &[session_id.len() as u8], session_id, &suite.to_be_bytes(), &[0]]);
    let hs = cat(&[&[2], &(body.len() as u32).to_be_bytes()[1..], &body]);
    cat(&[&[0x16, 3, (version & 0xff) as u8], &(hs.len() as u16).to_be_bytes(), &hs])
}

/// Part of a TLS 1.0 handshake flight as one record.
fn handshake_record(part: &[u8]) -> Vec<u8> {
    cat(&[&[0x16, 3, 1], &(part.len() as u16).to_be_bytes(), part])
}

/// A TLS 1.0 Certificate message.
fn certificate_message(ders: &[Vec<u8>]) -> Vec<u8> {
    let list: Vec<u8> = ders.iter().flat_map(|d| cat(&[&(d.len() as u32).to_be_bytes()[1..], d])).collect();
    cat(&[&[11], &(list.len() as u32 + 3).to_be_bytes()[1..], &(list.len() as u32).to_be_bytes()[1..], &list])
}

fn socks_mode(dest: u8, creds: bool, chunk: u8) -> u8 {
    dest | if creds { 4 } else { 0 } | ((chunk - 1) << 3)
}

fn smtp_session(chunk: u8, greeting: &[u8], ehlo: &[u8], ready: &[u8]) -> Vec<u8> {
    cat(&[&[chunk], &(greeting.len() as u16).to_be_bytes(), &(ehlo.len() as u16).to_be_bytes(), greeting, ehlo, ready])
}

/// Where seeds are read from and written to.
struct Seeds {
    root: PathBuf,
    out: PathBuf,
    written: usize,
}

impl Seeds {
    fn read(&self, rel: &str) -> R<Vec<u8>> {
        let p = self.root.join(rel);
        fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))
    }

    fn write(&mut self, target: &str, name: &str, data: &[u8]) -> R<()> {
        let d = self.out.join(target);
        fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        let p = d.join(format!("seed-{name}"));
        fs::write(&p, data).map_err(|e| format!("{}: {e}", p.display()))?;
        self.written += 1;
        Ok(())
    }

    /// The names of the entries of `rel` (files and directories), sorted.
    fn list(&self, rel: &str) -> R<Vec<String>> {
        let d = self.root.join(rel);
        let mut names = Vec::new();
        for e in fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            let e = e.map_err(|e| format!("{}: {e}", d.display()))?;
            names.push(e.file_name().into_string().map_err(|_| format!("{}: a name is not UTF-8", d.display()))?);
        }
        names.sort();
        Ok(names)
    }

    /// The files of `rel` whose suffix is `ext`, sorted (pathlib's glob("*ext")).
    fn glob(&self, rel: &str, ext: &str) -> R<Vec<String>> {
        Ok(self.list(rel)?.into_iter().filter(|n| n.ends_with(ext) && n.len() > ext.len() - 1).collect())
    }

    fn is_file(&self, rel: &str) -> bool {
        self.root.join(rel).is_file()
    }

    /// Every path under `rel`, relative to it, in pathlib's sorted(rglob("*"))
    /// order: compared part by part.
    fn rglob(&self, rel: &str) -> R<Vec<Vec<String>>> {
        fn walk(dir: &Path, prefix: &[String], out: &mut Vec<Vec<String>>) -> R<()> {
            for e in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
                let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
                let name = e.file_name().into_string().map_err(|_| format!("{}: a name is not UTF-8", dir.display()))?;
                let mut parts = prefix.to_vec();
                parts.push(name);
                let ft = e.file_type().map_err(|e| e.to_string())?;
                out.push(parts.clone());
                if ft.is_dir() {
                    walk(&e.path(), &parts, out)?;
                }
            }
            Ok(())
        }
        let mut out = Vec::new();
        walk(&self.root.join(rel), &[], &mut out)?;
        out.sort();
        Ok(out)
    }
}

/// The first test of the first group of an ACVP vector set.
fn trimmed_vector_set(data: &[u8]) -> R<Vec<u8>> {
    let mut doc = pyjson::parse(data)?;
    let groups = doc.get("testGroups").and_then(J::as_array).ok_or("no testGroups")?;
    let mut group = groups.first().ok_or("no test group")?.clone();
    let first: Vec<J> = group.get("tests").and_then(J::as_array).ok_or("no tests")?.iter().take(1).cloned().collect();
    group.set("tests", J::Arr(first));
    doc.set("testGroups", J::Arr(vec![group]));
    Ok((pyjson::dumps(&doc, Style { indent: Some(1), sort_keys: true, ..DEFAULT }) + "\n").into_bytes())
}

fn seed(w: &mut Seeds) -> R<()> {
    let bank = "examples/simulated-bank";
    // PEM and DER material.
    let pems = w.glob(&format!("{bank}/pki"), ".pem")?;
    for name in &pems {
        let data = w.read(&format!("{bank}/pki/{name}"))?;
        w.write("material_pem", name, &data)?;
    }
    let data = w.read(&format!("{bank}/secrets/legacy-hsm-export.pem"))?;
    w.write("material_pem", "legacy-hsm-export.pem", &data)?;
    for name in &pems {
        let text = String::from_utf8(w.read(&format!("{bank}/pki/{name}"))?).map_err(|e| format!("{name}: {e}"))?;
        for (i, der) in pem_blocks(&universal_newlines(&text), "CERTIFICATE")?.iter().enumerate() {
            w.write("material_der", &format!("{}-{i}.der", stem(name)), der)?;
        }
    }
    let data = w.read("examples/simulated-bank/infra/ssh/authorized_keys")?;
    w.write("material_ssh_keys", "authorized_keys", &data)?;
    w.write("material_ssh_keys", "certificates", ssh_certificates().as_bytes())?;

    // Protocol configuration.
    let data = w.read("examples/simulated-bank/infra/nginx/nginx.conf")?;
    w.write("config_tls", "nginx.conf", &data)?;
    let data = w.read("examples/simulated-bank/infra/edge/openssl.cnf")?;
    w.write("config_tls", "openssl.cnf", &data)?;
    w.write(
        "config_tls",
        "httpd.conf",
        b"SSLProtocol all -SSLv3 +TLSv1.1\n\
          SSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA:!aNULL\n\
          SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:prime256v1\n",
    )?;
    // One line, quotes, a value over several lines, a template and a comment.
    w.write(
        "config_tls",
        "nginx-forms",
        b"http { server { ssl_protocols TLSv1 TLSv1.2; ssl_ciphers 'AES256-SHA:DES-CBC3-SHA'; } }\n\
          ssl_ciphers \"ECDHE-RSA-AES128-GCM-SHA256:\n  AES128-SHA\"; # RC4\n\
          ssl_ecdh_curve ${curves}; ssl_conf_command Groups X25519MLKEM768:X25519;\n\
          proxy_ssl_protocols {{ protocols }};\n",
    )?;
    w.write(
        "config_tls",
        "continued",
        b"SSLCipherSuite AES256-SHA:\\\n  RC4-SHA\nSSLOpenSSLConfCmd SignatureAlgorithms \"RSA+SHA1\"\n\
          CipherString = DEFAULT:\\\r\n @SECLEVEL=1\r\nMinProtocol = TLSv1 # old\n\
          bind :443 ssl crt /x.pem ciphers AES128-SHA\nKexAlgorithms curve25519-sha256\n",
    )?;
    let data = w.read("examples/simulated-bank/infra/ssh/sshd_config")?;
    w.write("config_ssh", "sshd_config", &data)?;
    w.write(
        "config_ssh",
        "signatures",
        b"HostKeyAlgorithms -ssh-dss,ssh-rsa\n\
          PubkeyAcceptedAlgorithms +ssh-rsa-cert-v01@openssh.com,rsa-sha2-256\n\
          CASignatureAlgorithms ^rsa-sha2-512,ssh-ed25519\n",
    )?;
    w.write(
        "config_ssh",
        "older-forms",
        b"Protocol 2,1\nCipher=3des\nKexAlgorithms rsa2048-sha256,mlkem768x25519-sha256 # x\n\
          GSSAPIKexAlgorithms gss-group1-sha1-\nHostbasedAcceptedKeyTypes ssh-dss\n\
          FingerprintHash md5\nRequiredRSASize 1024\nssl_protocols TLSv1;\n",
    )?;

    // Dependency manifests: first byte = index into MANIFESTS.
    for (kind, rel) in [
        ("requirements.txt", "examples/simulated-bank/requirements.txt"),
        ("package.json", "examples/simulated-bank/services/custody/package.json"),
        ("go.mod", "examples/simulated-bank/services/pq-pilot/go.mod"),
        ("Cargo.toml", "crates/aegisq-bench/Cargo.toml"),
    ] {
        let data = w.read(rel)?;
        w.write("deps_manifest", kind, &cat(&[&[idx(&MANIFESTS, kind)], &data]))?;
    }
    w.write(
        "deps_manifest",
        "pom.xml",
        &cat(&[
            &[idx(&MANIFESTS, "pom.xml")],
            b"<dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n<version>1.78</version>\n</dependency>\n",
        ]),
    )?;
    w.write(
        "deps_manifest",
        "pyproject.toml",
        &cat(&[&[idx(&MANIFESTS, "pyproject.toml")], b"[project]\ndependencies = [\"cryptography>=43\", \"web3>=6\"]\n"]),
    )?;

    // Suppressions: first byte = index into SUPPRESS_FILES.
    for (kind, rel) in [
        ("fuzz.py", "examples/simulated-bank/services/archive/archive.py"),
        ("Fuzz.java", "examples/simulated-bank/services/payments/src/main/java/bank/payments/PaymentSigner.java"),
        ("fuzz.go", "examples/simulated-bank/services/interbank/gateway.go"),
        ("fuzz.ts", "examples/simulated-bank/services/custody/src/signer.ts"),
        ("sshd_config", "examples/simulated-bank/infra/ssh/sshd_config"),
    ] {
        let data = w.read(rel)?;
        let name = rel.rsplit('/').next().unwrap_or(rel);
        w.write("suppress_apply", name, &cat(&[&[idx(&SUPPRESS_FILES, kind)], &data]))?;
    }
    w.write(
        "suppress_apply",
        "ignored.py",
        &cat(&[
            &[idx(&SUPPRESS_FILES, "fuzz.py")],
            b"import hashlib\nh = hashlib.md5(b'x')  # aegisq:ignore cache key only\n# aegisq:ignore legacy partner\nk = hashlib.sha1(b'y')\n",
        ]),
    )?;
    w.write(
        "suppress_apply",
        "ignored-private-key.pem",
        &cat(&[
            &[idx(&SUPPRESS_FILES, "fuzz.pem")],
            b"# aegisq:ignore not allowed for private keys\n-----BEGIN RSA PRIVATE KEY----- <!-- aegisq:ignore -->\nnot a key\n-----END RSA PRIVATE KEY-----\n",
        ]),
    )?;
    // W1-18a (PR-ast-2): suppression reasons next to, and made of, key-shaped
    // values (synthetic, never a real key).
    let k3 = rep(b"Q7mZ2vK9", 3);
    w.write(
        "suppress_apply",
        "ai-reasons.ts",
        &cat(&[
            &[idx(&SUPPRESS_FILES, "fuzz.ts")],
            b"/* aegisq:ignore */ new OpenAI({ apiKey: \"sk-proj-Ab3dEfGh_",
            &k3,
            b"-cdEFghIJ\" });\n",
            b"const u = \"https://api.mistral.ai\"; // aegisq:ignore sk-proj-",
            &k3,
            b"\n",
            b"x = 1 // aegisq:ignore token Ab3dEfGh_Q7mZ2vK9-cdEFghIJ12 */ y\n",
        ]),
    )?;

    // C# syntax analysis: the syntax cases, and small inputs that stress the
    // grammar (deep nesting, unterminated literals, interpolation holes).
    for name in w.glob("examples/syntax-cases/csharp", ".cs")? {
        let data = w.read(&format!("examples/syntax-cases/csharp/{name}"))?;
        w.write("ast_csharp", &name, &data)?;
    }
    w.write(
        "ast_csharp",
        "nested.cs",
        &cat(&[b"class A { int F() => RSA.Create(", &rep(b"G(", 2000), b"1024", &rep(b")", 2000), b"); }\n"]),
    )?;
    w.write(
        "ast_csharp",
        "unterminated.cs",
        b"class A { const int B = 1024; string s = @\"RSA.Create(B)\nvar t = $\"{MD5.Create(}\n/* DES.Create()\n",
    )?;
    w.write(
        "ast_csharp",
        "literals.cs",
        b"class A {\n  const string T = \"\"\"\n    DESede\n    \"\"\";\n  void F(int b) { G(out var k, ref b); var x = $@\"{SHA1.Create():X2} {RSA.Create(\n b)}\"; MLKem.GenerateKey(\n MLKemAlgorithm.MLKem512); char c = '\\''; }\n}\n",
    )?;

    // Directives between the parts of a call, and what a part leaves open.
    for (name, text) in DIRECTIVES {
        w.write("ast_csharp", name, text.as_bytes())?;
    }

    // SSH server streams: banner, then the KEXINIT packet.
    w.write(
        "probe_ssh",
        "openssh-mlkem",
        &cat(&[
            b"SSH-2.0-OpenSSH_9.9\r\n",
            &kexinit_packet(
                "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com",
                "ssh-ed25519,rsa-sha2-512,ecdsa-sha2-nistp256",
                "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
                "hmac-sha2-256-etm@openssh.com",
            ),
        ]),
    )?;
    w.write(
        "probe_ssh",
        "pre-banner-classical",
        &cat(&[
            b"Authorised use only\r\nSSH-1.99-legacy\r\n",
            &kexinit_packet("diffie-hellman-group14-sha1,ecdh-sha2-nistp256", "ssh-rsa,ssh-dss", "aes128-cbc,3des-cbc", "hmac-sha1"),
        ]),
    )?;

    let data = w.read("examples/probe/allow-list.toml")?;
    w.write("allow_list", "allow-list.toml", &data)?;

    // Replies to the TLS 1.0/1.1 ClientHello: the first byte picks the
    // version offered (even: TLS 1.0, odd: TLS 1.1), as in fuzz_server_hello
    // in crates/aegisq-probe/src/fuzz.rs.
    let sid = [9u8; 32];
    w.write("server_hello", "tls10-accepted", &cat(&[&[0], &server_hello(0x0301, 0xC013, &sid)]))?;
    w.write("server_hello", "tls11-accepted", &cat(&[&[1], &server_hello(0x0302, 0x002F, b"")]))?;
    w.write("server_hello", "tls11-lower", &cat(&[&[1], &server_hello(0x0301, 0xC009, &sid)]))?;
    w.write("server_hello", "alert-protocol-version", b"\x00\x15\x03\x01\x00\x02\x02\x46")?;
    w.write("server_hello", "alert-handshake-failure", b"\x01\x15\x03\x01\x00\x02\x02\x28")?;
    w.write("server_hello", "oversized", &cat(&[b"\x00\x16\x03\x01\x40\x01", &[2; 64]]))?;
    w.write("server_hello", "truncated", &cat(&[&[0], &server_hello(0x0301, 0xC013, &sid)[..30]]))?;
    w.write("server_hello", "http", b"\x00HTTP/1.1 400 Bad Request\r\n\r\n")?;
    // The certificates after a ServerHello: in records of their own, and one message over two of them.
    let leaf = String::from_utf8(w.read(&format!("{bank}/pki/payments-signing.pem"))?).map_err(|e| format!("payments-signing.pem: {e}"))?;
    let ders = pem_blocks(&universal_newlines(&leaf), "CERTIFICATE")?;
    let hello = server_hello(0x0301, 0xC013, &sid);
    let certs = certificate_message(&ders);
    w.write("server_hello", "tls10-certificate", &cat(&[&[0], &hello, &handshake_record(&certs)]))?;
    let (front, rest) = certs.split_at(certs.len() / 2);
    w.write("server_hello", "tls10-certificate-in-two", &cat(&[&[0], &hello, &handshake_record(front), &handshake_record(rest)]))?;

    // A SOCKS5 proxy's replies: the first byte picks the destination (bits
    // 0-1: IPv4 pin, IPv6 pin, host name), credentials (bit 2) and the read
    // size (bits 3-7: 1 to 32 bytes), as in fuzz_socks_reply in
    // crates/aegisq-probe/src/fuzz.rs; the rest is everything the proxy sends.
    let bound_v4: &[u8] = b"\x05\x00\x00\x01\x0a\x14\x00\x09\x04\x38";
    w.write("socks_reply", "ipv4-no-auth", &cat(&[&[socks_mode(0, false, 1)], b"\x05\x00", bound_v4, b"SSH-2.0-x\r\n"]))?;
    w.write(
        "socks_reply",
        "ipv6-auth",
        &cat(&[&[socks_mode(1, true, 7)], b"\x05\x02\x01\x00", b"\x05\x00\x00\x04", &[0; 16], b"\x01\xbb"]),
    )?;
    w.write("socks_reply", "domain-bound", &cat(&[&[socks_mode(2, false, 32)], b"\x05\x00", b"\x05\x00\x00\x03\x0bproxy.local\x01\xbb"]))?;
    w.write("socks_reply", "no-acceptable-method", &cat(&[&[socks_mode(0, true, 2)], b"\x05\xff"]))?;
    w.write("socks_reply", "auth-rejected", &cat(&[&[socks_mode(2, true, 3)], b"\x05\x02\x01\x01"]))?;
    w.write("socks_reply", "host-unreachable", &cat(&[&[socks_mode(2, false, 4)], b"\x05\x00", b"\x05\x04\x00\x01", &[0; 6]]))?;
    w.write("socks_reply", "truncated", &cat(&[&[socks_mode(0, false, 5)], b"\x05\x00\x05\x00\x00\x03\xc8abc"]))?;
    w.write("socks_reply", "http", &cat(&[&[socks_mode(0, false, 32)], b"HTTP/1.1 400 Bad Request\r\n\r\n"]))?;

    // ELF and PE executables (examples/artefacts/bin/, made by `cargo xtask artefacts bin`).
    for name in ["openssl-keygen", "plain", "cng-keygen.exe", "plain.exe"] {
        let data = w.read(&format!("examples/artefacts/bin/{name}"))?;
        w.write("elf_pe", name, &data)?;
    }

    // ACVP vector sets: one test of each embedded set.
    let vectors = "crates/aegisq-bench/vectors";
    for name in w.list(vectors)?.into_iter().filter(|n| n.ends_with(".json") && n.contains("-FIPS")) {
        let data = trimmed_vector_set(&w.read(&format!("{vectors}/{name}"))?).map_err(|e| format!("{vectors}/{name}: {e}"))?;
        w.write("acvp_json", &name, &data)?;
    }

    // Out-of-process provider responses: the first byte sets the line cap
    // (16 * (byte + 1) bytes); the lines answer the handshake (request 0) and
    // the requests after it in turn. Must match fuzz_external_reply in
    // crates/aegisq-bench/src/fuzz.rs.
    let hello =
        obj(vec![("id", n(0)), ("ok", J::Bool(true)), ("outputs", obj(vec![("name", s("go-mlkem")), ("about", s("Go crypto/mlkem"))]))]);
    let ok = |id: i64, outputs: Vec<(&str, J)>| obj(vec![("id", n(id)), ("ok", J::Bool(true)), ("outputs", obj(outputs))]);
    w.write(
        "external_reply",
        "session",
        &cat(&[
            &[0xff],
            &reply_lines(&[
                hello.clone(),
                ok(1, vec![("ek", s("00ff")), ("dk", s("0102"))]),
                obj(vec![("id", n(2)), ("unsupported", J::Bool(true)), ("reason", s("ML-KEM-512 is not offered"))]),
                obj(vec![("id", n(3)), ("error", s("the key is rejected"))]),
                ok(4, vec![("valid", J::Bool(false))]),
                ok(5, vec![("ek", s("00")), ("dk", s("01")), ("extra", s("02"))]),
                ok(6, vec![("accepted", s("yes"))]),
            ]),
        ]),
    )?;
    w.write("external_reply", "wrong-id", &cat(&[&[0xff], &reply_lines(&[hello.clone(), ok(2, vec![("ek", s("00")), ("dk", s("01"))])])]))?;
    w.write(
        "external_reply",
        "bad-name",
        &cat(&[&[0xff], &reply_lines(&[ok(0, vec![("name", s("my helper\x1b[2J")), ("about", s("x\ny"))])])]),
    )?;
    let crlf: Vec<u8> = String::from_utf8_lossy(&reply_lines(std::slice::from_ref(&hello))).replace('\n', "\r\n").into_bytes();
    w.write("external_reply", "crlf-and-truncated", &cat(&[&[0x7f], &crlf, b"{\"id\":1,\"error\":\"cut"]))?;
    w.write("external_reply", "over-cap", &cat(&[&[0], &reply_lines(&[hello])]))?;

    // experimental-signing: allowed-signers files, signatures and statements,
    // from the TEST ONLY fixtures (their README.md). For attest_verify the
    // first byte picks the case (0 a signature over before.json, 1 over
    // after.json, 2 a statement and its signature, the statement's length in
    // two big-endian bytes). Must match crates/aegisq-report/src/fuzz/signing.rs.
    let signing = "crates/aegisq-cli/tests/fixtures/signing/";
    let key = |w: &Seeds, k: &str| -> R<String> {
        let raw = w.read(&format!("{signing}{k}.pub"))?;
        Ok(strip(&String::from_utf8(raw).map_err(|e| format!("{k}.pub: {e}"))?).to_string())
    };
    let (alice, bob, carol, mallory) = (key(w, "alice")?, key(w, "bob")?, key(w, "carol")?, key(w, "mallory")?);
    let data = w.read(&format!("{signing}allowed_signers"))?;
    w.write("attest_allowed_signers", "allowed_signers", &data)?;
    w.write(
        "attest_allowed_signers",
        "options",
        format!(
            "\"a@x, b@x\" {alice}\nc@x namespaces=\"git,aegisq-report\" {bob}\nd@x NAMESPACES=\"file\" {mallory}\n# a comment\n\ne@x {carol}\nf@x ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ\n"
        )
        .as_bytes(),
    )?;
    w.write("attest_allowed_signers", "cert-authority", format!("a@x cert-authority,namespaces=\"aegisq-report\" {alice}\n").as_bytes())?;
    w.write("attest_allowed_signers", "validity", format!("a@x valid-after=\"20260101\" {alice}\n").as_bytes())?;

    let data = w.read(&format!("{signing}before.json.sig"))?;
    w.write("attest_verify", "before.json.sig", &cat(&[&[0], &data]))?;
    let data = w.read(&format!("{signing}after.json.sig"))?;
    w.write("attest_verify", "after.json.sig", &cat(&[&[1], &data]))?;
    for name in ["before.json.mallory.sig", "before.json.other-namespace.sig", "before.json.p384.sig"] {
        let data = w.read(&format!("{signing}{name}"))?;
        w.write("attest_verify", name, &cat(&[&[0], &data]))?;
    }
    let data = w.read(&format!("{signing}before.json.sig"))?;
    w.write("attest_verify", "swapped.sig", &cat(&[&[1], &data]))?;
    let statement = w.read(&format!("{signing}before.statement.json"))?;
    let statement_sig = w.read(&format!("{signing}before.statement.json.sig"))?;
    let len16 =
        |b: &[u8]| -> R<[u8; 2]> { u16::try_from(b.len()).map(u16::to_be_bytes).map_err(|_| "a statement over 65535 bytes".to_string()) };
    w.write("attest_verify", "before.statement.json", &cat(&[&[2], &len16(&statement)?, &statement, &statement_sig]))?;
    let envelope = pyjson::dumps(
        &obj(vec![
            ("payloadType", s("application/vnd.in-toto+json")),
            ("payload", J::Str(base64::engine::general_purpose::STANDARD.encode(&statement))),
            ("signatures", J::Arr(Vec::new())),
        ]),
        Style { indent: Some(2), ..DEFAULT },
    )
    .into_bytes();
    w.write("attest_verify", "before.statement.dsse.json", &cat(&[&[2], &len16(&envelope)?, &envelope, &statement_sig]))?;

    // Reports and CBOMs.
    for (target, name, rel) in [
        ("snapshot_json", "syntax-cases.json", "crates/aegisq-cli/tests/golden/syntax-cases.json"),
        ("snapshot_json", "pre-0.4-syntax-cases.json", "crates/aegisq-cli/tests/golden/pre-0.4/syntax-cases.json"),
        ("snapshot_json", "v0.4.0-simulated-bank.json", "tests/compat/v0.4.0/simulated-bank.json"),
        ("cbom_in", "other-tool.cdx.json", "examples/cbom/other-tool.cdx.json"),
        ("cbom_in", "syntax-cases.cdx.json", "crates/aegisq-cli/tests/golden/syntax-cases.cdx.json"),
        ("cbom_in", "v0.4.0-simulated-bank.cdx.json", "tests/compat/v0.4.0/simulated-bank.cdx.json"),
        // Policy rule files and aegisq.toml.
        ("policy_rules", "archive-key-transport.toml", "crates/aegisq-cli/tests/policy/archive-key-transport.toml"),
    ] {
        let data = w.read(rel)?;
        w.write(target, name, &data)?;
    }
    w.write(
        "policy_rules",
        "deny-and-waive.toml",
        b"schema_version = 1\nname = \"Seed\"\n\n\
          [[rule]]\nid = \"no-sha1\"\ndescription = \"No SHA-1\"\nmatch = { family = [\"sha1\"], asset = [\"algorithm\"] }\nseverity = \"critical\"\n\n\
          [[rule]]\nid = \"legacy-ssh\"\ndescription = \"Exception\"\naction = \"waive\"\npaths = [\"infra/ssh/**\"]\nuntil = 2027-09-30\n",
    )?;
    let data = w.read("examples/simulated-bank/aegisq.toml")?;
    w.write("policy_config", "aegisq.toml", &data)?;

    // Unified data-policy documents (experimental-data-policy): org, project
    // and waiver file, synthetic.
    for name in ["org.policy.toml", "support.policy.toml", "waivers.toml"] {
        let data = w.read(&format!("crates/aegisq-policy/tests/data_policy/{name}"))?;
        w.write("data_policy", name, &data)?;
    }
    // An effective policy, which carries its org policy with a digest that a
    // mutation from nothing would not hit.
    let data = w.read("crates/aegisq-policy/tests/data_policy/support.effective.toml")?;
    w.write("data_policy", "support.effective.toml", &data)?;
    // A limit window ending in a multi-byte character (W1-18b: it panicked
    // before), and an unquoted value that toml would quote in its error.
    let org = w.read("crates/aegisq-policy/tests/data_policy/org.policy.toml")?;
    let replace_first = |hay: &[u8], from: &[u8], to: &[u8]| -> R<Vec<u8>> {
        let at = hay
            .windows(from.len())
            .position(|x| x == from)
            .ok_or_else(|| format!("crates/aegisq-policy/tests/data_policy/org.policy.toml lacks {}", String::from_utf8_lossy(from)))?;
        Ok(cat(&[&hay[..at], to, &hay[at + from.len()..]]))
    };
    w.write("data_policy", "window-multibyte.policy.toml", &replace_first(&org, b"window = \"1h\"", "window = \"1é\"".as_bytes())?)?;
    w.write(
        "data_policy",
        "unquoted.policy.toml",
        &replace_first(&org, b"credential_ref = \"openai-eu-prod\"", b"credential_ref = openai-eu-prod")?,
    )?;
    // The same target reads its input as an `aegisq policy test` fixture file.
    for name in ["support.fixtures.toml", "org.fixtures.toml"] {
        let data = w.read(&format!("examples/data-policy/{name}"))?;
        w.write("data_policy", name, &data)?;
    }

    // Rust syntax analysis: the syntax cases, and small inputs that stress
    // the grammar (deep nesting, nested block comments, unterminated raw
    // strings, macros, method chains).
    for name in w.glob("examples/syntax-cases/rust", ".rs")? {
        let data = w.read(&format!("examples/syntax-cases/rust/{name}"))?;
        w.write("ast_rust", &name, &data)?;
    }
    w.write("ast_rust", "nested.rs", &cat(&[b"fn f() { RsaPrivateKey::new(r, ", &rep(b"g(", 2000), b"1024", &rep(b")", 2000), b"); }\n"]))?;
    w.write(
        "ast_rust",
        "unterminated.rs",
        b"const B: usize = 1024;\n/* /* Rsa::generate(512) */\nlet s = r##\"MessageDigest::md5()\"#;\nRsa::generate(\n B\n",
    )?;
    w.write(
        "ast_rust",
        "literals.rs",
        b"static mut M: u32 = 2048;\nconst G: &[u8] = b\"X25519\";\n\
          fn f<'a, const N: usize>(x: &'a str) -> char {\n\
          \x20   let k = Rsa::generate(M as u32)\n        .unwrap();\n\
          \x20   println!(\"{} {:?}\", Rsa::generate(N), vec![MessageDigest::sha1()]);\n\
          \x20   match x { b if b.len() > N => 'x', _ => '\\'' }\n}\n",
    )?;

    // TypeScript, TSX and JavaScript source: first byte = index into TS_FILES.
    let cases = "examples/syntax-cases";
    for dir in ["ts", "js"] {
        for name in w.list(&format!("{cases}/{dir}"))? {
            let kind = match suffix(&name) {
                ".ts" => "fuzz.ts",
                ".tsx" => "fuzz.tsx",
                _ => "fuzz.js",
            };
            let data = w.read(&format!("{cases}/{dir}/{name}"))?;
            w.write("ast_ts", &name, &cat(&[&[idx(&TS_FILES, kind)], &data]))?;
        }
    }

    // Wrapper following (ast/wrappers.rs) runs inside every grammar's
    // analysis: seed each target that has a grammar with its wrapper case.
    let wrappers = format!("{cases}/wrappers");
    let data = w.read(&format!("{wrappers}/keys.ts"))?;
    w.write("ast_ts", "wrappers-keys.ts", &cat(&[&[idx(&TS_FILES, "fuzz.ts")], &data]))?;
    let data = w.read(&format!("{wrappers}/KeyFactory.cs"))?;
    w.write("ast_csharp", "wrappers-KeyFactory.cs", &data)?;
    let data = w.read(&format!("{wrappers}/keys.rs"))?;
    w.write("ast_rust", "wrappers-keys.rs", &data)?;
    // ast_wrappers: first byte = index into WRAPPER_FILES. Every wrapper
    // case, the Python, Java and Go syntax cases (no other target parses
    // them), and nested definitions that each pass the parameter on.
    let kind_of = |name: &str| -> R<&'static str> {
        Ok(match suffix(name) {
            ".py" => "fuzz.py",
            ".java" => "Fuzz.java",
            ".go" => "fuzz.go",
            ".ts" => "fuzz.ts",
            ".cs" => "Fuzz.cs",
            ".rs" => "fuzz.rs",
            other => return Err(format!("{wrappers}/{name}: no wrapper kind for {other:?}")),
        })
    };
    let wrapper_names = w.list(&wrappers)?;
    for name in &wrapper_names {
        let data = w.read(&format!("{wrappers}/{name}"))?;
        w.write("ast_wrappers", name, &cat(&[&[idx(&WRAPPER_FILES, kind_of(name)?)], &data]))?;
    }
    let case_names = w.list(cases)?;
    for name in &case_names {
        if w.is_file(&format!("{cases}/{name}")) && matches!(suffix(name), ".py" | ".java" | ".go") {
            let data = w.read(&format!("{cases}/{name}"))?;
            w.write("ast_wrappers", &format!("syntax-{name}"), &cat(&[&[idx(&WRAPPER_FILES, kind_of(name)?)], &data]))?;
        }
    }
    let mut nested = vec![idx(&WRAPPER_FILES, "fuzz.py")];
    for i in 0..60 {
        nested.extend(rep(b"    ", i));
        nested.extend(format!("def k{i}(bits):\n").into_bytes());
    }
    nested.extend(rep(b"    ", 60));
    nested.extend(b"return rsa.generate_private_key(key_size=bits)\nk0(1024)\nk59(512)\n");
    w.write("ast_wrappers", "nested.py", &nested)?;
    w.write(
        "ast_wrappers",
        "wrapper-of-wrapper.go",
        &cat(&[
            &[idx(&WRAPPER_FILES, "fuzz.go")],
            b"package a\nconst b = 1024\nfunc k(bits int) { rsa.GenerateKey(rand.Reader, bits) }\n",
            b"func o(x int) { k(x) }\nfunc f(bits ...int) { k(b); o(512); k(bits...) }\n",
        ]),
    )?;
    // Python, Java and Go syntax analysis, each with its own target: the
    // syntax cases, the wrapper case, the simulated bank's files, and small
    // inputs that stress the grammar (deep nesting, unterminated literals and
    // comments).
    let own = |name: &str| match suffix(name) {
        ".py" => Some("ast_python"),
        ".java" => Some("ast_java"),
        ".go" => Some("ast_go"),
        _ => None,
    };
    for name in &case_names {
        if let Some(t) = own(name).filter(|_| w.is_file(&format!("{cases}/{name}"))) {
            let data = w.read(&format!("{cases}/{name}"))?;
            w.write(t, name, &data)?;
        }
    }
    for name in &wrapper_names {
        if let Some(t) = own(name) {
            let data = w.read(&format!("{wrappers}/{name}"))?;
            w.write(t, &format!("wrappers-{name}"), &data)?;
        }
    }
    for parts in w.rglob(bank)? {
        let name = parts.last().expect("a path has a name");
        let rel = format!("{bank}/{}", parts.join("/"));
        if let Some(t) = own(name).filter(|_| w.is_file(&rel)) {
            let data = w.read(&rel)?;
            w.write(t, &format!("bank-{name}"), &data)?;
        }
    }
    w.write(
        "ast_python",
        "nested.py",
        &cat(&[b"k = rsa.generate_private_key(key_size=", &rep(b"g(", 2000), b"1024", &rep(b")", 2000), b")\n"]),
    )?;
    w.write(
        "ast_python",
        "unterminated.py",
        b"B = 1024\ns = \"\"\"hashlib.md5(x)\nk = rsa.generate_private_key(\n  key_size=B,\nt = f\"{hashlib.sha1(b'x')!r:>{B}}\"\n",
    )?;
    // W1-18a (PR-ast-1): comments between the parts of implicitly
    // concatenated strings, and a concatenated docstring.
    w.write(
        "ast_python",
        "concatenated.py",
        b"u = (\"https://a.example\"  # see https://api.openai.com/v1\n     \"/path\" f\"{x}\"  # hashlib.md5(x)\n     b\"x\")\n\
          def f():\n    \"gpt-4o \" \"docs\"\n    return hashlib.sha1(b\"a\" \"b\")\n",
    )?;
    w.write(
        "ast_java",
        "nested.java",
        &cat(&[b"class A { void f() { g.initialize(", &rep(b"h(", 2000), b"1024", &rep(b")", 2000), b"); } }\n"]),
    )?;
    w.write(
        "ast_java",
        "unterminated.java",
        b"class A { static final String T = \"DESede/CBC/PKCS5Padding\";\n/* Cipher.getInstance(\"DES\")\n\
          String s = \"\"\"\n  MessageDigest.getInstance(\"MD5\")\nvoid f() { Cipher.getInstance(\n T\n",
    )?;
    w.write(
        "ast_go",
        "nested.go",
        &cat(&[b"package a\nfunc f() { rsa.GenerateKey(rand.Reader, ", &rep(b"g(", 2000), b"1024", &rep(b")", 2000), b") }\n"]),
    )?;
    w.write(
        "ast_go",
        "unterminated.go",
        b"package a\nconst b = 1024\nvar s = `md5.Sum(x)\n/* sha1.New()\nfunc f() { rsa.GenerateKey(\n rand.Reader, b\n",
    )?;
    // ast_answer: a file and what the parser process says about it. A test in
    // aegisq-discovery's fuzz.rs fails when these are not its answers any more;
    // `aegisq parser-process` gives the new ones.
    let answer = |file: &str, src: &[u8], answer: &[u8]| {
        cat(&[&[idx(&WRAPPER_FILES, file)], &u16::try_from(src.len()).expect("a short file").to_le_bytes(), src, answer])
    };
    let py: &[u8] = b"BITS = 1024\nk = rsa.generate_private_key(\n    key_size=BITS)\ns = \"hashlib.md5(x)\"  # md5\n";
    let py_answer = r##"{"inert":[{"start":65,"end":81},{"start":83,"end":88}],"literals":[{"start":65,"end":81}],"comments":[{"start":83,"end":88}],"consumed":[],"calls":{"1":[{"text":"rsa.generate_private_key( key_size=1024)","callee_end":24,"keys":[],"strings":[],"resolved":[{"name":"BITS","value":"1024","line":1}],"pieces":[[0,16],[3,19],[4,20],[24,40],[26,46],[34,54],[35,55],[39,59]],"cut":false}]},"constants":{"BITS":["1024",1],"s":["\"hashlib.md5(x)\"",4]},"scopes":{"all":[],"around":[],"bound":{"BITS":[[null,0]],"s":[[null,0]]},"top_is_local":false},"functions":[],"shadows":{}}"##;
    w.write("ast_answer", "constant.py", &answer("fuzz.py", py, py_answer.as_bytes()))?;
    let js: &[u8] = b"const B = 1024;\nfunction k(n) { return generateKeyPairSync('rsa', { modulusLength: n }); }\nk(B);\n";
    let js_answer = r##"{"inert":[{"start":59,"end":64}],"literals":[{"start":59,"end":64}],"comments":[],"consumed":[],"calls":{"2":[{"text":"k(1024)","callee_end":1,"keys":[],"strings":[],"resolved":[{"name":"B","value":"1024","line":1}],"pieces":[[0,91],[1,92],[2,93],[6,94]],"cut":false},{"text":"generateKeyPairSync('rsa', { modulusLength: 1024 })","callee_end":19,"keys":[{"start":29,"end":42}],"strings":[{"start":20,"end":25}],"resolved":[{"name":"B","value":"1024","line":1},{"name":"k(n)","value":"1024","line":2}],"pieces":[],"cut":false}]},"constants":{"B":["1024",1]},"scopes":{"all":[[{"start":16,"end":90},"Function"],[{"start":30,"end":90},"Block"]],"around":[null,0],"bound":{"B":[[null,0]]},"top_is_local":false},"functions":[{"name":"k","line":1,"body":{"start":1,"end":1}}],"shadows":{}}"##;
    w.write("ast_answer", "wrapper.js", &answer("fuzz.js", js, js_answer.as_bytes()))?;
    w.write("ast_answer", "none.go", &answer("fuzz.go", b"package a\nfunc f() { md5.New() }\n", b"null"))?;
    let unsorted = py_answer.replace("[0,16],[3,19]", "[3,19],[0,16]");
    w.write("ast_answer", "unsorted.py", &answer("fuzz.py", py, unsorted.as_bytes()))?;
    w.write("ast_answer", "outside.py", &answer("fuzz.py", py, py_answer.replace("\"end\":88", "\"end\":89000").as_bytes()))?;

    let data = w.read("examples/simulated-bank/services/custody/src/signer.ts")?;
    w.write("ast_ts", "signer.ts", &cat(&[&[idx(&TS_FILES, "fuzz.ts")], &data]))?;
    w.write(
        "ast_ts",
        "unterminated.js",
        &cat(&[&[idx(&TS_FILES, "fuzz.js")], b"const a = `${f({ modulusLength: B,\n/* createHash('md5') \n'\xc3\xa9\nnew X(\n"]),
    )?;

    // jar: the JAR fixture, its nested JAR, and each class file and key store
    // on its own (a class file is also parsed directly by fuzz_jar).
    let jar_rel = "examples/artefacts/jar/bank-payments.jar";
    let jar_bytes = w.read(jar_rel)?;
    w.write("jar", "bank-payments.jar", &jar_bytes)?;
    let mut jar = zip::ZipArchive::new(std::io::Cursor::new(jar_bytes)).map_err(|e| format!("{jar_rel}: {e}"))?;
    let mut names: Vec<String> =
        jar.file_names().map(|n| n.map(|n| n.into_owned())).collect::<Result<_, _>>().map_err(|e| format!("{jar_rel}: {e}"))?;
    names.sort();
    for name in names {
        if [".jar", ".class", ".p12", ".jks"].iter().any(|e| name.ends_with(e)) {
            let mut data = Vec::new();
            jar.by_name(&name).and_then(|mut f| Ok(f.read_to_end(&mut data)?)).map_err(|e| format!("{jar_rel} {name}: {e}"))?;
            w.write("jar", &name.replace('/', "-"), &data)?;
        }
    }
    // oci: both image fixtures, each layer on its own (a plain tar archive),
    // and one layer gzip-compressed (fuzz_oci reads gzip input by its magic).
    let oci = "examples/artefacts/oci";
    for name in ["bank-image.oci.tar", "bank-image.docker.tar"] {
        let data = w.read(&format!("{oci}/{name}"))?;
        w.write("oci", name, &data)?;
    }
    let docker = w.read(&format!("{oci}/bank-image.docker.tar"))?;
    let mut members: Vec<(String, Vec<u8>)> = Vec::new();
    let mut image = tar::Archive::new(docker.as_slice());
    for e in image.entries().map_err(|e| format!("{oci}/bank-image.docker.tar: {e}"))? {
        let mut e = e.map_err(|e| format!("{oci}/bank-image.docker.tar: {e}"))?;
        let name = e.path().map_err(|e| e.to_string())?.to_string_lossy().into_owned();
        if e.header().entry_type().is_file() && name.ends_with("/layer.tar") {
            let mut data = Vec::new();
            e.read_to_end(&mut data).map_err(|e| format!("{name}: {e}"))?;
            members.push((name, data));
        }
    }
    members.sort_by(|a, b| a.0.cmp(&b.0));
    for (i, (_, layer)) in members.iter().enumerate() {
        w.write("oci", &format!("layer-{}.tar", i + 1), layer)?;
    }
    let first = members.first().ok_or_else(|| format!("{oci}/bank-image.docker.tar has no layer"))?;
    let mut gz = flate2::GzBuilder::new().mtime(0).write(Vec::new(), flate2::Compression::best());
    gz.write_all(&first.1).map_err(|e| e.to_string())?;
    w.write("oci", "layer-1.tar.gz", &gz.finish().map_err(|e| e.to_string())?)?;

    // hcl: each Terraform fixture (also read as state, which it is not), the
    // state fixture (also read as HCL, which it is not), and malformed input.
    for name in ["aws.tf", "gcp.tf", "azure.tf", "tls.tf", "terraform.tfstate"] {
        let data = w.read(&format!("examples/kms/terraform/{name}"))?;
        w.write("hcl", name, &data)?;
    }
    w.write("hcl", "unterminated.tf", b"resource \"aws_kms_key\" \"k\" {\n  key_spec = \"RSA_2048\n  policy = <<EOT\n")?;
    w.write("hcl", "nested.tf", &cat(&[b"a = ", &rep(b"[", 80), b"\n"]))?;

    // kms_json: each CLI export fixture, one in UTF-16 with a byte-order mark
    // (as PowerShell writes), a truncated export and deep nesting.
    let cli = "examples/kms/cli";
    for name in w.list(cli)?.into_iter().filter(|n| matches!(suffix(n), ".json" | ".txt")) {
        let data = w.read(&format!("{cli}/{name}"))?;
        w.write("kms_json", &name, &data)?;
    }
    let azure = String::from_utf8(w.read(&format!("{cli}/azure-key-show.json"))?).map_err(|e| format!("azure-key-show.json: {e}"))?;
    let mut utf16 = vec![0xff, 0xfe];
    utf16.extend(universal_newlines(&azure).encode_utf16().flat_map(u16::to_le_bytes));
    w.write("kms_json", "azure-key-show.utf16.json", &utf16)?;
    w.write("kms_json", "truncated.json", b"{\"KeyMetadata\": {\"KeyId\": \"k\", \"KeySpec\": \"RSA_2048\", \"Plaint")?;
    w.write("kms_json", "nested.json", &cat(&[b"{\"KeyMetadata\": ", &rep(b"[", 80), b"\n"]))?;

    // smtp_reply: an SMTP server's greeting, EHLO reply and STARTTLS reply.
    // Must match smtp_script in crates/aegisq-probe/src/fuzz.rs: the first
    // byte sets the read size, then two big-endian lengths (greeting, EHLO
    // reply), then the replies.
    let greeting: &[u8] = b"220-mx.bank.example ESMTP\r\n220 ready\r\n";
    let ehlo: &[u8] = b"250-mx.bank.example\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-STARTTLS\r\n250 8BITMIME\r\n";
    w.write("smtp_reply", "starttls-ready", &smtp_session(15, greeting, ehlo, b"220 2.0.0 Ready to start TLS\r\n"))?;
    w.write("smtp_reply", "starttls-454", &smtp_session(3, greeting, ehlo, b"454 4.7.0 TLS not available\r\n"))?;
    w.write("smtp_reply", "not-advertised", &smtp_session(255, b"220 mx\n", b"250-mx\n250 SIZE 1\n", b""))?;
    w.write("smtp_reply", "injected", &smtp_session(255, b"220 mx\r\n", b"250 mx\r\n250-STARTTLS\r\n", b"220 go\r\n\x16\x03\x01"))?;
    w.write("smtp_reply", "long-reply", &cat(&[b"250-", &rep(b"x", 500), b"\r\n", &rep(b"250-STARTTLS\r\n", 62), b"250 end\r\n"]))?;

    // ldap_ber: an LDAP server's response to the StartTLS ExtendedRequest,
    // also played as a PostgreSQL server's answer to the SSLRequest. Must
    // match fuzz_ldap_ber in crates/aegisq-probe/src/fuzz.rs: the first byte
    // sets the read size, the rest is the reply.
    let starttls_oid: &[u8] = b"1.3.6.1.4.1.1466.20037";
    let plain = |id: u8, code: u8| ldap_response(id, code, b"", b"", false);
    w.write("ldap_ber", "success", &cat(&[&[0xff], &plain(1, 0)]))?;
    w.write("ldap_ber", "success-named", &cat(&[&[2], &ldap_response(1, 0, b"", &ber(0x8A, starttls_oid, false), false)]))?;
    w.write("ldap_ber", "success-long-form", &cat(&[&[6], &ldap_response(1, 0, b"", b"", true)]))?;
    w.write("ldap_ber", "protocol-error", &cat(&[&[0xff], &ldap_response(1, 2, b"unsupported extended operation", b"", false)]))?;
    w.write(
        "ldap_ber",
        "notice-of-disconnection",
        &cat(&[&[0xff], &ldap_response(0, 52, b"server shutting down", &ber(0x8A, b"1.3.6.1.4.1.1466.20036", false), false)]),
    )?;
    w.write("ldap_ber", "other-message-id", &cat(&[&[0xff], &plain(7, 0)]))?;
    w.write("ldap_ber", "injected", &cat(&[&[0xff], &plain(1, 0), b"\x16\x03\x01"]))?;
    w.write("ldap_ber", "indefinite", &cat(&[b"\xff\x30\x80", &plain(1, 0)[2..], b"\x00\x00"]))?;
    let inner = cat(&[&ber(0x0A, b"\x00", false), &rep(&ber(0x04, b"", false), 2), &ber(0x8B, &rep(b"\x30\x02", 60), false)]);
    w.write("ldap_ber", "nested", &cat(&[&[0xff], &ber(0x30, &cat(&[&ber(0x02, b"\x01", false), &ber(0x78, &inner, false)]), false)]))?;
    w.write("ldap_ber", "oversized", b"\xff\x30\x84\x7f\xff\xff\xff\x02\x01\x01")?;
    w.write("ldap_ber", "postgres-s", b"\x00S")?;
    w.write("ldap_ber", "postgres-n", b"\x00N")?;
    w.write("ldap_ber", "postgres-error", b"\xffE\x00\x00\x00\x2aSFATAL\x00C0A000\x00Munsupported frontend protocol\x00\x00")?;
    w.write("ldap_ber", "postgres-s-injected", b"\xffS\x16\x03\x01")?;

    // dotenv: the AI fixture's .env, and inputs that stress the parser
    // (export, quotes, an unclosed multi-line value, invalid names, a
    // key-shaped value built here so none is committed outside the corpus).
    let ai = "examples/ai-config";
    let data = w.read(&format!("{ai}/.env"))?;
    w.write("dotenv", "fixture.env", &data)?;
    w.write(
        "dotenv",
        "shapes.env",
        b"export OPENAI_API_KEY='abc def'\nHF_TOKEN=\"multi\nline\"\n9BAD=1\n=x\nA.B-C=v # c\nGROQ_API_KEY=${G}\n",
    )?;
    w.write(
        "dotenv",
        "patterns.txt",
        &cat(&[b"k = \"sk-ant-api03-", &rep(b"Q7mZ2vK9", 4), b"\"\nos.environ[\"OPENAI_API_KEY\"] = \"", &rep(b"Q7mZ2vK9", 2), b"\"\n"]),
    )?;

    // ai_endpoint_url: a URL on its own, then configuration and source lines.
    w.write("ai_endpoint_url", "url", b"https://user:pass@API.OpenAI.com.:8443/v1/chat?key=x#frag")?;
    w.write("ai_endpoint_url", "ipv6", b"http://[::1]:11434/api/chat")?;
    for (name, rel) in [("settings.yaml", "config/settings.yaml"), ("app.py", "src/app.py"), ("server.ts", "src/server.ts")] {
        let data = w.read(&format!("{ai}/{rel}"))?;
        w.write("ai_endpoint_url", name, &data)?;
    }

    // mcp_config: the first byte picks the file name (MCP_FILES in
    // crates/aegisq-discovery/src/fuzz.rs: .mcp.json, mcp.json,
    // claude_desktop_config.json, fuzz.json, and the per-user files of W1-09:
    // ~/.claude.json read with Claude Code's projects, ~/mcp.json).
    let data = w.read(&format!("{ai}/.mcp.json"))?;
    w.write("mcp_config", "mcp.json", &cat(&[&[0], &data]))?;
    let data = w.read(&format!("{ai}/.vscode/mcp.json"))?;
    w.write("mcp_config", "vscode-mcp.jsonc", &cat(&[&[1], &data]))?;
    w.write(
        "mcp_config",
        "settings-shape.json",
        b"\x03{\"mcp\": {\"servers\": {\"m\": {\"command\": \"C:\\\\tools\\\\srv.exe\", \"args\": [\"run\"]}}}}",
    )?;
    w.write("mcp_config", "truncated.json", b"\x02{\"mcpServers\": {\"x\": {\"command\": \"npx\", \"args\": [\"-y\", \"pk")?;
    w.write("mcp_config", "nested.json", &cat(&[b"\x00{\"mcpServers\": ", &rep(b"[", 40), &rep(b"]", 40), b"}"]))?;
    // W1-18a (PR-ai-discovery-1, -2, PR-outputs-3): launcher flags whose
    // value would be read as the package, and a command with embedded
    // arguments.
    w.write(
        "mcp_config",
        "launchers.json",
        b"\x00{\"mcpServers\": {\"p\": {\"command\": \"podman\", \"args\": [\"run\", \"--creds\", \"u:Q7mZ2vK9\", \"img\"]}, \
          \"n\": {\"command\": \"npx\", \"args\": [\"--//r.example/:_authToken\", \"npm_Q7mZ2vK9\", \"pkg\"]}, \
          \"e\": {\"command\": \"npx -y pkg --token Q7mZ2vK9\"}, \"u\": {\"url\": \"https://mcp.example/sse\"}}}",
    )?;
    w.write(
        "mcp_config",
        "user-claude-code.json",
        b"\x04{\"numStartups\": 3, \"projects\": {\"/home/u/app\": {\"allowedTools\": [], \"mcpServers\": \
          {\"db\": {\"command\": \"/home/u/bin/db\", \"env\": {\"DB_PASSWORD\": \"pw-literal-1\"}}}}, \"/home/u/x\": 1}, \
          \"mcpServers\": {\"gh\": {\"command\": \"npx\", \"args\": [\"-y\", \"@modelcontextprotocol/server-github\"], \
          \"env\": {\"OPENAI_API_KEY\": \"literal-value-1\"}}}}",
    )?;
    w.write(
        "mcp_config",
        "user-mcp.json",
        b"\x05{\"mcpServers\": {\"r\": {\"type\": \"http\", \"url\": \"https://mcp.example.com/sse\", \
          \"headers\": {\"Authorization\": \"Bearer ${input:token}\", \"X-Api-Key\": \"literal-key-1\"}}}}",
    )?;

    // One file through the whole scan: first byte = index into SCAN_FILES.
    for (name, text) in &DIRECTIVES[..3] {
        w.write("scan_file", name, &cat(&[&[idx(&SCAN_FILES, "Fuzz.cs")], text.as_bytes()]))?;
    }
    for (kind, name, rel) in [
        ("fuzz.py", "archive.py", "examples/simulated-bank/services/archive/archive.py"),
        ("Fuzz.java", "PaymentSigner.java", "examples/simulated-bank/services/payments/src/main/java/bank/payments/PaymentSigner.java"),
        ("fuzz.go", "gateway.go", "examples/simulated-bank/services/interbank/gateway.go"),
        ("fuzz.ts", "signer.ts", "examples/simulated-bank/services/custody/src/signer.ts"),
        ("sshd_config", "sshd_config", "examples/simulated-bank/infra/ssh/sshd_config"),
        ("requirements.txt", "requirements.txt", "examples/simulated-bank/requirements.txt"),
    ] {
        let data = w.read(rel)?;
        w.write("scan_file", name, &cat(&[&[idx(&SCAN_FILES, kind)], &data]))?;
    }
    for (kind, name, text) in [
        ("Fuzz.cs", "rsa.cs", "class K { void F() { var k = RSA.Create(1024); var m = MD5.Create(); } }\n"),
        ("fuzz.rs", "keys.rs", "use md5::Md5;\nfn f() { let h = Md5::new(); let k = RsaPrivateKey::new(&mut rng, 1024); }\n"),
        ("fuzz.js", "hash.js", "const c = require('crypto');\nconst h = c.createHash('md5');\nconst k = c.createHash(name);\n"),
        ("fuzz.c", "evp.c", "#include <openssl/evp.h>\nvoid f(void) { EVP_MD_CTX *c; EVP_DigestInit(c, EVP_md5()); RSA_generate_key_ex(r, 1024, e, 0); }\n"),
        ("fuzz.rb", "digest.rb", "require 'openssl'\nd = OpenSSL::Digest.new('MD5')\nk = OpenSSL::PKey::RSA.new(1024)\n"),
        ("fuzz.php", "hash.php", "<?php\n$h = hash('md5', $x);\n$c = openssl_encrypt($d, 'des-ede3-cbc', $k);\n"),
        ("Fuzz.sol", "recover.sol", "contract C { function f() public { address a = ecrecover(h, v, r, s); } }\n"),
        ("Fuzz.kt", "cipher.kt", "val c = Cipher.getInstance(\"DES/ECB/PKCS5Padding\")\nval d = MessageDigest.getInstance(name)\n"),
        ("fuzz.ipynb", "cells.ipynb", "{\"cells\": [{\"cell_type\": \"code\", \"source\": [\"import hashlib\\n\", \"hashlib.md5(b'x')\\n\"], \"outputs\": []}], \"metadata\": {\"language_info\": {\"name\": \"python\"}}, \"nbformat\": 4}\n"),
        ("fuzz.sh", "openssl.sh", "openssl genrsa -out k.pem 1024\nssh -oCiphers=aes128-cbc host\n"),
        ("fuzz", "shebang", "#!/usr/bin/env python3\nimport hashlib\nhashlib.new('md5', b'x')\n"),
        ("nginx.conf", "nginx.conf", "server { ssl_protocols TLSv1 TLSv1.2; ssl_ciphers RC4-SHA:AES128-SHA; }\n"),
        ("fuzz.yaml", "keys.yaml", "dsn: \"user:EXAMPLE-ONLY@tcp(db:3306)/app\"\nbase_url: https://api.openai.com/v1\nmodel: gpt-4o\n"),
        ("fuzz.json", "jwk.json", "{\"keys\": [{\"kty\": \"RSA\", \"n\": \"AQAB\", \"e\": \"AQAB\", \"alg\": \"RS256\"}]}\n"),
        ("mcp.json", "mcp.json", "{\"mcpServers\": {\"a\": {\"command\": \"npx\", \"args\": [\"-y\", \"mcp-remote\", \"https://mcp.example.com/sse\"]}}}\n"),
        (".env", "env", "OPENAI_API_KEY=EXAMPLE-ONLY\nDATABASE_URL=postgres://u:EXAMPLE-ONLY@db/app\n"),
        ("package.json", "package.json", "{\"dependencies\": {\"openai\": \"^4.0.0\", \"node-forge\": \"^1.3.1\"}}\n"),
    ] {
        w.write("scan_file", name, &cat(&[&[idx(&SCAN_FILES, kind)], text.as_bytes()]))?;
    }

    // Text for the masking rules: first byte = where the excerpt starts. The
    // secrets are not secrets.
    for (name, text) in [
        ("assignment", "password = \"EXAMPLE-ONLY-1\"; h = md5(x)\n"),
        ("call", "k = hmac.new(b\"EXAMPLE-ONLY-1\", msg, hashlib.sha256)\n"),
        ("url", "db = \"postgres://user:EXAMPLE-ONLY-1@db.example/app?sslmode=off&token=EXAMPLE-ONLY-2\"\n"),
        ("dsn", "dsn := \"user:EXAMPLE-ONLY-1@tcp(db:3306)/app\"\n"),
        ("command", "openssl enc -aes-256-cbc -k EXAMPLE-ONLY-1 -in f; curl -u user:EXAMPLE-ONLY-2 https://h/\n"),
        ("header", "curl -H 'Authorization: Bearer EXAMPLE-ONLY-1' https://h/\n"),
        ("json", "{\"kty\": \"oct\", \"k\": \"EXAMPLE-ONLY-1\", \"alg\": \"HS256\"}\n"),
        ("sql", "CREATE USER a IDENTIFIED BY 'EXAMPLE-ONLY-1';\n"),
        ("run", "x = SHA1(0123456789abcdef0123) + \"q7Xz2LpV9m/Kd4RtYb8W+sNc3HfJg6Z\"\n"),
        ("suites", "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:!aNULL; # \u{e9}\u{20ac}\n"),
    ] {
        w.write("redact", name, &cat(&[&[0], text.as_bytes()]))?;
    }
    Ok(())
}

const USAGE: &str = "usage: cargo xtask fuzz-seeds [--out DIR]

Writes the seed-* inputs of fuzz/corpus/<target>/ (or DIR/<target>/) from the
repository's examples. Deterministic: re-running leaves the seeds unchanged.";

pub fn main(args: Vec<String>) -> u8 {
    let mut out = None;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return 0;
            }
            "--out" => match it.next() {
                Some(d) => out = Some(PathBuf::from(d)),
                None => {
                    eprintln!("{USAGE}\nerror: --out needs a directory");
                    return 2;
                }
            },
            other => {
                eprintln!("{USAGE}\nerror: unexpected argument {other:?}");
                return 2;
            }
        }
    }
    let root = repo();
    let out = out.unwrap_or_else(|| root.join("fuzz").join("corpus"));
    let mut seeds = Seeds { root, out, written: 0 };
    match seed(&mut seeds) {
        Ok(()) => {
            println!("wrote {} seeds under {}", seeds.written, seeds.out.display());
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::TempDir;
    use std::collections::BTreeMap;

    /// Every seed-* file under `dir`, by target/name.
    fn seeds_in(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        for t in fs::read_dir(dir).unwrap() {
            let t = t.unwrap();
            if !t.file_type().unwrap().is_dir() {
                continue;
            }
            for f in fs::read_dir(t.path()).unwrap() {
                let f = f.unwrap();
                let name = f.file_name().into_string().unwrap();
                if name.starts_with("seed-") {
                    out.insert(format!("{}/{name}", t.file_name().into_string().unwrap()), fs::read(f.path()).unwrap());
                }
            }
        }
        out
    }

    #[test]
    fn the_committed_seeds_are_what_the_command_writes() {
        // Every seed the command writes is committed, byte for byte (so a
        // change to an example that feeds a seed fails here until the corpus
        // is regenerated), and every committed seed but those of `by_hand` is one it writes.
        let t = TempDir::new("fuzz-seeds");
        let mut w = Seeds { root: repo(), out: t.0.clone(), written: 0 };
        seed(&mut w).unwrap();
        let fresh = seeds_in(&t.0);
        assert_eq!(fresh.len(), w.written, "a seed name is written twice");
        let committed = seeds_in(&repo().join("fuzz/corpus"));
        let names = |m: &BTreeMap<String, Vec<u8>>| m.keys().cloned().collect::<Vec<_>>();
        // These seeds were committed by hand, not by the seeder; they are named
        // here so that any other committed seed it does not write fails.
        let by_hand = [
            "allow_list/seed-allow-list-v2.toml",
            "policy_rules/seed-ai-gate.toml",
            "hcl/seed-keys.tf.json",
            "hcl/seed-flat.tfstate",
            "kms_json/seed-two-outputs.json",
        ];
        let mut expected = names(&fresh);
        expected.extend(by_hand.iter().map(|s| s.to_string()));
        expected.sort();
        assert_eq!(expected, names(&committed));
        for (name, data) in &fresh {
            assert!(data == &committed[name], "{name} differs from the committed seed: run cargo xtask fuzz-seeds");
        }
        // The compressed layer is the plain layer, gzipped.
        let mut layer = Vec::new();
        flate2::read::GzDecoder::new(&fresh["oci/seed-layer-1.tar.gz"][..]).read_to_end(&mut layer).unwrap();
        assert!(layer == fresh["oci/seed-layer-1.tar"]);
        // Deterministic.
        let again = TempDir::new("fuzz-seeds-again");
        seed(&mut Seeds { root: repo(), out: again.0.clone(), written: 0 }).unwrap();
        assert_eq!(seeds_in(&again.0), fresh);
    }

    #[test]
    fn helpers_match_pathlib_and_the_wire_formats() {
        assert_eq!((suffix("a.tar.gz"), stem("a.tar.gz")), (".gz", "a.tar"));
        assert_eq!((suffix(".env"), stem(".env")), ("", ".env"));
        assert_eq!((suffix("x."), suffix("noext")), ("", ""));
        assert_eq!(ssh_string(b"ab"), b"\x00\x00\x00\x02ab");
        let p = kexinit_packet("k", "h", "c", "m");
        let len = u32::from_be_bytes(p[..4].try_into().unwrap()) as usize;
        assert_eq!(p.len(), len + 4);
        assert_eq!((p.len() % 8, p[5]), (0, 0x14));
        assert!(p[4] >= 4);
        assert_eq!(ber(0x04, &[1; 200], false)[..4], [0x04, 0x82, 0, 200]);
        assert_eq!(ber(0x04, b"x", true), b"\x04\x84\x00\x00\x00\x01x");
        assert_eq!(socks_mode(2, true, 32), 2 | 4 | (31 << 3));
        assert_eq!(
            pem_blocks("x\n-----BEGIN C-----\nYW\nJj\n-----END C-----\n-----BEGIN C-----\nZA==\n-----END C-----", "C").unwrap(),
            [b"abc".to_vec(), b"d".to_vec()]
        );
        assert_eq!(reply_lines(&[obj(vec![("a", s("\x1b")), ("b", J::Bool(true))])]), b"{\"a\":\"\\u001b\",\"b\":true}\n");
    }

    #[test]
    fn usage() {
        assert_eq!(main(vec!["--out".into()]), 2);
        assert_eq!(main(vec!["extra".into()]), 2);
        assert_eq!(main(vec!["--help".into()]), 0);
    }
}
