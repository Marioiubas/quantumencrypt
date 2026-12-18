//! `cargo xtask synth-repo`: generate a deterministic synthetic repository,
//! and measure `aegisq scan` on it.
//!
//!     cargo xtask synth-repo generate --lines 1000000 OUT
//!     cargo xtask synth-repo measure --aegisq target/release/aegisq --lines 1000000 \
//!         --max-seconds 600 --max-rss-mib 1024 --record perf.json
//!
//! `generate` writes exactly --lines lines of source and configuration into
//! OUT (which must not exist or be empty): Python, Java, Go, TypeScript, TSX,
//! JavaScript, C# and Rust files of 150 to 1,000 lines, plus an nginx.conf,
//! sshd_config and four dependency manifests per service of 24 files. About
//! one line in twenty calls a cryptographic API (hashes, ciphers, RSA and EC
//! key generation) or configures one, and a few comments and strings name
//! algorithms without using them. The output depends only on --lines and
//! --seed: it is byte-for-byte the same on every machine (the generator uses
//! its own splitmix64 sequence), and its SHA-256 is printed in the summary.
//! It is the same tree, byte for byte, as the Python generator this command
//! replaced wrote, so the pinned SHA-256 and the measured bounds in
//! docs/PERFORMANCE.md still hold. It holds no key material, no PEM block and
//! nothing that looks like a secret.
//!
//! `measure` generates the repository into --work (a temporary directory by
//! default), runs `/usr/bin/time -v aegisq scan REPO --reproducible --format
//! json --output REPORT`, and writes a JSON record: the workload (lines,
//! files, bytes, SHA-256), wall, user and system time, peak resident set
//! size, the report's finding count and scan statistics, and the machine. It
//! exits 1 when the scan fails, misses a file, finds nothing, or exceeds
//! --max-seconds or --max-rss-mib, and 2 on a usage error.
//! docs/PERFORMANCE.md records the bounds and the measurements;
//! .github/workflows/perf.yml and ci.yml run it.
//!
//! Nothing is fetched.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::common::{hex, py_str, split_flag};

pub const MAX_LINES: u64 = 20_000_000;
const FILES_PER_SERVICE: u64 = 24;
const MIN_FILE_LINES: u64 = 150;
const MAX_FILE_LINES: u64 = 1000;
const WORKLOAD: &str = "cargo xtask synth-repo";

/// splitmix64: a fixed, portable sequence (not for anything secret).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len() as u64) as usize]
    }

    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }

    /// The numbers {a}, {b} and {c}, drawn in that order.
    fn nums(&mut self) -> [(&'static str, u64); 3] {
        let a = 1 + self.below(4096);
        let b = 1 + self.below(512);
        let c = 2 + self.below(97);
        [("a", a), ("b", b), ("c", c)]
    }
}

/// Python's `str.format` for the templates here: `{{` and `}}` are braces,
/// `{name}` is replaced by the value of `name`.
fn format(template: &str, values: &[(&str, u64)]) -> String {
    let mut out = String::with_capacity(template.len() + 8);
    let mut rest = template;
    while let Some(i) = rest.find(['{', '}']) {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if tail.starts_with("{{") || tail.starts_with("}}") {
            out.push_str(&tail[..1]);
            rest = &tail[2..];
        } else if let Some(end) = tail.strip_prefix('{').and_then(|t| t.find('}')) {
            let name = &tail[1..=end];
            let value = values.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
            out.push_str(&value.expect("a template names a value it is not given").to_string());
            rest = &tail[end + 2..];
        } else {
            panic!("unbalanced brace in template {template:?}");
        }
    }
    out.push_str(rest);
    out
}

struct Lang {
    name: &'static str,
    ext: &'static str,
    dir: &'static str,
    comment: &'static str,
    header: &'static [&'static str],
    footer: &'static [&'static str],
    open: &'static str,
    close: &'static [&'static str],
    indent: &'static str,
    plain: &'static [&'static str],
    ret: &'static str,
    crypto: &'static [&'static str],
    mention: &'static [&'static str],
}

struct Config {
    name: &'static str,
    kind: &'static str,
    template: &'static [&'static str],
    hot: u64,
}

/// Per language: file extension, directory, comment prefix, header and footer
/// (formatted with {s} for the service and {n} for the file number), function
/// open and close, the body indent, ordinary statements ({a}, {b}, {c} are
/// numbers), cryptographic calls, and lines that only mention an algorithm.
const LANGS: &[Lang] = &[
    Lang {
        name: r#"python"#,
        ext: r#".py"#,
        dir: r#"app"#,
        comment: r#"#"#,
        header: &[
            r#"import hashlib"#,
            r#"import hmac"#,
            r#"import json"#,
            r#"from cryptography.hazmat.primitives.asymmetric import ec, rsa"#,
            r#""#,
        ],
        footer: &[],
        open: r#"def handler_{n}_{f}(payload, secret, iv):"#,
        close: &[r#""#, r#""#],
        indent: r#"    "#,
        plain: &[
            r#"value = len(payload) + {a}"#,
            r#"if value > {b}:"#,
            r#"items = [x * {a} for x in range({b})]"#,
            r#"record = {{"id": {a}, "size": value, "ok": True}}"#,
            r#"text = json.dumps(record, sort_keys=True)"#,
            r#"total = sum(items) % {c}"#,
        ],
        ret: r#"return value"#,
        crypto: &[
            r#"digest = hashlib.md5(payload).hexdigest()"#,
            r#"digest = hashlib.sha256(payload).hexdigest()"#,
            r#"key = rsa.generate_private_key(public_exponent=65537, key_size=2048)"#,
            r#"key = ec.generate_private_key(ec.SECP256R1())"#,
            r#"mac = hmac.new(secret, payload, hashlib.sha1).digest()"#,
        ],
        mention: &[r#"# hashlib.md5 was replaced here in {a}"#, r#"note = "do not use hashlib.sha1(x) for {b}""#],
    },
    Lang {
        name: r#"java"#,
        ext: r#".java"#,
        dir: r#"src/main/java"#,
        comment: r#"//"#,
        header: &[
            r#"package com.example.svc{s};"#,
            r#""#,
            r#"import java.security.*;"#,
            r#"import javax.crypto.*;"#,
            r#""#,
            r#"public class Handler{n} {{"#,
        ],
        footer: &[r#"}}"#],
        open: r#"    public int handle{f}(byte[] payload, byte[] secret) throws Exception {{"#,
        close: &[r#"    }"#, r#""#],
        indent: r#"        "#,
        plain: &[
            r#"int value = payload.length + {a};"#,
            r#"if (value > {b}) {{ value -= {c}; }}"#,
            r#"StringBuilder sb = new StringBuilder("r{a}");"#,
            r#"sb.append(value).append(':').append({b});"#,
            r#"long total = value * {c}L;"#,
            r#"java.util.List<Integer> items = java.util.List.of({a}, {b}, {c});"#,
        ],
        ret: r#"return value;"#,
        crypto: &[
            r#"MessageDigest md = MessageDigest.getInstance("SHA-1");"#,
            r#"Cipher c = Cipher.getInstance("AES/GCM/NoPadding");"#,
            r#"KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");"#,
            r#"Signature s = Signature.getInstance("SHA256withECDSA");"#,
            r#"Cipher d = Cipher.getInstance("DESede/CBC/PKCS5Padding");"#,
        ],
        mention: &[r#"// MessageDigest.getInstance("MD5") was removed in {a}"#, r#"String note = "never DES for {b}";"#],
    },
    Lang {
        name: r#"go"#,
        ext: r#".go"#,
        dir: r#"internal"#,
        comment: r#"//"#,
        header: &[
            r#"package svc{s}"#,
            r#""#,
            r#"import ("#,
            r#"	"crypto/aes""#,
            r#"	"crypto/ecdsa""#,
            r#"	"crypto/elliptic""#,
            r#"	"crypto/md5""#,
            r#"	"crypto/rand""#,
            r#"	"crypto/rsa""#,
            r#"	"crypto/sha256""#,
            r#")"#,
            r#""#,
        ],
        footer: &[],
        open: r#"func handle{n}x{f}(payload, secret []byte) int {{"#,
        close: &[r#"}"#, r#""#],
        indent: r#"	"#,
        plain: &[
            r#"value := len(payload) + {a}"#,
            r#"if value > {b} {{ value -= {c} }}"#,
            r#"items := []int{{{a}, {b}, {c}}}"#,
            r#"for i := range items {{ value += items[i] }}"#,
            r#"label := "r{a}""#,
            r#"_ = label"#,
        ],
        ret: r#"return value"#,
        crypto: &[
            r#"k, _ := rsa.GenerateKey(rand.Reader, 2048)"#,
            r#"sum := sha256.Sum256(payload)"#,
            r#"h := md5.New()"#,
            r#"c, _ := aes.NewCipher(secret)"#,
            r#"p, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)"#,
        ],
        mention: &[r#"// md5.New() is gone since {a}"#, r#"note := "no sha1.New() for {b}""#],
    },
    Lang {
        name: r#"typescript"#,
        ext: r#".ts"#,
        dir: r#"src"#,
        comment: r#"//"#,
        header: &[r#"import {{ createCipheriv, createECDH, createHash, generateKeyPairSync }} from "crypto";"#, r#""#],
        footer: &[],
        open: r#"export function handle{n}x{f}(payload: Buffer, secret: Buffer, iv: Buffer): number {{"#,
        close: &[r#"}"#, r#""#],
        indent: r#"  "#,
        plain: &[
            r#"let value: number = payload.length + {a};"#,
            r#"if (value > {b}) {{ value -= {c}; }}"#,
            r#"const items = [{a}, {b}, {c}].map((x) => x * 2);"#,
            r#"const record = {{ id: {a}, size: value, ok: true }};"#,
            r#"const text = JSON.stringify(record);"#,
        ],
        ret: r#"return value;"#,
        crypto: &[
            r#"const h = createHash("sha1").update(payload).digest("hex");"#,
            r#"const k = generateKeyPairSync("rsa", {{ modulusLength: 2048 }});"#,
            r#"const c = createCipheriv("aes-256-gcm", secret, iv);"#,
            r#"const e = createECDH("prime256v1");"#,
            r#"const d = createHash("sha256").update(payload).digest();"#,
        ],
        mention: &[r#"// createHash("md5") was removed in {a}"#, r#"const note = "no sha1 for {b}";"#],
    },
    Lang {
        name: r#"tsx"#,
        ext: r#".tsx"#,
        dir: r#"web"#,
        comment: r#"//"#,
        header: &[r#"import {{ createHash }} from "crypto";"#, r#""#],
        footer: &[],
        open: r#"export function View{n}x{f}(props: {{ payload: string; secret: string }}) {{"#,
        close: &[r#"}"#, r#""#],
        indent: r#"  "#,
        plain: &[
            r#"const size = props.payload.length + {a};"#,
            r#"const items = [{a}, {b}, {c}];"#,
            r#"const label = <span className="r{a}">{{size}}</span>;"#,
        ],
        ret: r#"return <div>{{label}}</div>;"#,
        crypto: &[
            r#"const h = createHash("sha1").update(props.payload).digest("hex");"#,
            r#"const d = createHash("md5").update(props.secret).digest("hex");"#,
        ],
        mention: &[r#"// createHash("sha1") is display-only here ({a})"#],
    },
    Lang {
        name: r#"javascript"#,
        ext: r#".js"#,
        dir: r#"lib"#,
        comment: r#"//"#,
        header: &[r#"const {{ createCipheriv, createHash, generateKeyPairSync }} = require("crypto");"#, r#""#],
        footer: &[],
        open: r#"function handle{n}x{f}(payload, secret, iv) {{"#,
        close: &[r#"}"#, r#""#],
        indent: r#"  "#,
        plain: &[
            r#"let value = payload.length + {a};"#,
            r#"if (value > {b}) {{ value -= {c}; }}"#,
            r#"const items = [{a}, {b}, {c}].map((x) => x + 1);"#,
            r#"const text = JSON.stringify({{ id: {a}, value }});"#,
        ],
        ret: r#"return value;"#,
        crypto: &[
            r#"const h = createHash("md5").update(payload).digest("hex");"#,
            r#"const k = generateKeyPairSync("rsa", {{ modulusLength: 1024 }});"#,
            r#"const c = createCipheriv("des-ede3-cbc", secret, iv);"#,
        ],
        mention: &[r#"// createHash("md5") removed in {a}"#, r#"const note = "rsa 1024 is gone ({b})";"#],
    },
    Lang {
        name: r#"csharp"#,
        ext: r#".cs"#,
        dir: r#"Services"#,
        comment: r#"//"#,
        header: &[
            r#"using System;"#,
            r#"using System.Security.Cryptography;"#,
            r#""#,
            r#"namespace Svc{s}"#,
            r#"{{"#,
            r#"    public class Handler{n}"#,
            r#"    {{"#,
        ],
        footer: &[r#"    }}"#, r#"}}"#],
        open: r#"        public int Handle{f}(byte[] payload, byte[] secret) {{"#,
        close: &[r#"        }"#, r#""#],
        indent: r#"            "#,
        plain: &[
            r#"int value = payload.Length + {a};"#,
            r#"if (value > {b}) {{ value -= {c}; }}"#,
            r#"var items = new[] {{ {a}, {b}, {c} }};"#,
            r#"var text = $"r{a}:{{value}}";"#,
        ],
        ret: r#"return value;"#,
        crypto: &[
            r#"using var sha = SHA1.Create();"#,
            r#"using var rsa = RSA.Create(2048);"#,
            r#"using var aes = Aes.Create();"#,
            r#"using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);"#,
            r#"using var md5 = MD5.Create();"#,
        ],
        mention: &[r#"// MD5.Create() was removed in {a}"#, r#"var note = "no SHA1 for {b}";"#],
    },
    Lang {
        name: r#"rust"#,
        ext: r#".rs"#,
        dir: r#"src"#,
        comment: r#"//"#,
        header: &[r#"use rsa::RsaPrivateKey;"#, r#"use sha2::{{Digest, Sha256}};"#, r#""#],
        footer: &[],
        open: r#"pub fn handle_{n}_{f}(payload: &[u8], secret: &[u8]) -> usize {{"#,
        close: &[r#"}"#, r#""#],
        indent: r#"    "#,
        plain: &[
            r#"let mut value = payload.len() + {a};"#,
            r#"if value > {b} {{ value -= {c}; }}"#,
            r#"let items = [{a}usize, {b}, {c}];"#,
            r#"value += items.iter().sum::<usize>() % {c};"#,
            r#"let label = format!("r{a}-{{}}", secret.len());"#,
        ],
        ret: r#"value"#,
        crypto: &[
            r#"let digest = Sha256::digest(payload);"#,
            r#"let key = RsaPrivateKey::new(&mut rand::thread_rng(), 2048);"#,
            r#"let h = md5::compute(payload);"#,
            r#"let s = sha1::Sha1::digest(secret);"#,
        ],
        mention: &[r#"// md5::compute was removed in {a}"#, r#"let note = "no Sha1 for {b}";"#],
    },
];

/// Lines of code per language out of 100.
const WEIGHTS: &[(&str, u64)] =
    &[("python", 20), ("java", 18), ("go", 15), ("typescript", 12), ("tsx", 3), ("javascript", 7), ("csharp", 13), ("rust", 12)];

/// Files at each service's root: configuration and dependency manifests.
/// The lines that configure or pull in cryptography are counted as crypto lines.
const CONFIGS: &[Config] = &[
    Config {
        name: r#"nginx.conf"#,
        kind: r#"nginx"#,
        template: &[
            r#"server {{"#,
            r#"    listen 443 ssl;"#,
            r#"    server_name svc{s}.example.internal;"#,
            r#"    ssl_protocols TLSv1.2 TLSv1.3;"#,
            r#"    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA;"#,
            r#"    ssl_ecdh_curve X25519:prime256v1;"#,
            r#"    location / {{ proxy_pass http://127.0.0.1:{a}; }}"#,
            r#"}}"#,
        ],
        hot: 3,
    },
    Config {
        name: r#"sshd_config"#,
        kind: r#"sshd"#,
        template: &[
            r#"Port 22"#,
            r#"KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1"#,
            r#"Ciphers aes256-gcm@openssh.com,aes128-cbc"#,
            r#"MACs hmac-sha2-256,hmac-sha1"#,
            r#"HostKeyAlgorithms ssh-ed25519,ssh-rsa"#,
        ],
        hot: 4,
    },
    Config {
        name: r#"requirements.txt"#,
        kind: r#"manifest"#,
        template: &[r#"requests==2.32.3"#, r#"cryptography==42.0.5"#, r#"pycryptodome==3.20.0"#, r#"pyjwt==2.8.0"#],
        hot: 3,
    },
    Config {
        name: r#"package.json"#,
        kind: r#"manifest"#,
        template: &[
            r#"{{"#,
            r#"  "name": "svc{s}","#,
            r#"  "version": "1.0.{a}","#,
            r#"  "dependencies": {{"#,
            r#"    "jsonwebtoken": "9.0.2","#,
            r#"    "node-forge": "1.3.1""#,
            r#"  }}"#,
            r#"}}"#,
        ],
        hot: 2,
    },
    Config {
        name: r#"go.mod"#,
        kind: r#"manifest"#,
        template: &[r#"module example.internal/svc{s}"#, r#""#, r#"go 1.24"#, r#""#, r#"require golang.org/x/crypto v0.31.0"#],
        hot: 1,
    },
    Config {
        name: r#"Cargo.toml"#,
        kind: r#"manifest"#,
        template: &[
            r#"[package]"#,
            r#"name = "svc{s}""#,
            r#"version = "0.1.{a}""#,
            r#"edition = "2021""#,
            r#""#,
            r#"[dependencies]"#,
            r#"rsa = "0.9""#,
            r#"sha2 = "0.10""#,
            r#"md-5 = "0.10""#,
        ],
        hot: 3,
    },
];

fn lang(name: &str) -> &'static Lang {
    LANGS.iter().find(|l| l.name == name).expect("a weighted language has a table")
}

/// Exactly `target` lines of `lang`, and how many call cryptography.
fn code_file(spec: &Lang, rng: &mut Rng, target: u64, s: u64, n: u64) -> (Vec<String>, u64) {
    let fmt = [("s", s), ("n", n)];
    let header: Vec<String> = spec.header.iter().map(|h| format(h, &fmt)).collect();
    let footer: Vec<String> = spec.footer.iter().map(|f| format(f, &fmt)).collect();
    let (mut body, mut crypto, mut f) = (Vec::<String>::new(), 0, 0);
    let room = target as i64 - header.len() as i64 - footer.len() as i64;
    loop {
        let mut block = vec![format(spec.open, &[("n", n), ("f", f)])];
        let mut c = 0;
        for _ in 0..2 + rng.below(6) {
            let mut line = rng.pick(spec.plain);
            if line.ends_with(':') && spec.ext == ".py" {
                block.push(format!("{}{}", spec.indent, format(line, &rng.nums())));
                line = "    pass";
            }
            block.push(format!("{}{}", spec.indent, format(line, &rng.nums())));
            if rng.chance(9) {
                let call = rng.pick(spec.crypto);
                block.push(format!("{}{}", spec.indent, format(call, &rng.nums())));
                c += 1;
            } else if rng.chance(60) {
                let mention = rng.pick(spec.mention);
                block.push(format!("{}{}", spec.indent, format(mention, &rng.nums())));
            }
        }
        block.push(format!("{}{}", spec.indent, format(spec.ret, &rng.nums())));
        block.extend(spec.close.iter().map(|l| l.to_string()));
        if (body.len() + block.len()) as i64 > room {
            break;
        }
        body.extend(block);
        crypto += c;
        f += 1;
    }
    let pad = (0..(room - body.len() as i64).max(0)).map(|i| format!("{} padding {i}", spec.comment));
    let mut lines: Vec<String> = header.into_iter().chain(body).chain(pad).chain(footer).collect();
    if lines.len() as u64 > target {
        lines = (0..target).map(|i| format!("{} line {i}", spec.comment)).collect();
        crypto = 0;
    }
    (lines, crypto)
}

/// One generated file: relative path, kind, lines and crypto lines.
struct Planned {
    rel: String,
    kind: &'static str,
    body: Vec<String>,
    crypto: u64,
}

/// Every file of the repository, in order, until `lines` lines.
fn plan(lines: u64, seed: u64, mut emit: impl FnMut(Planned) -> std::io::Result<()>) -> std::io::Result<()> {
    let mut rng = Rng(seed);
    let (mut left, mut s) = (lines, 0u64);
    while left > 0 {
        for config in CONFIGS {
            if config.template.len() as u64 > left {
                continue;
            }
            let [a, b, c] = rng.nums();
            let fmt = [("s", s), a, b, c];
            let body: Vec<String> = config.template.iter().map(|t| format(t, &fmt)).collect();
            left -= body.len() as u64;
            emit(Planned { rel: format!("services/svc{s:04}/{}", config.name), kind: config.kind, body, crypto: config.hot })?;
        }
        for n in 0..FILES_PER_SERVICE {
            if left == 0 {
                break;
            }
            let mut r = rng.below(100);
            let mut chosen = WEIGHTS[WEIGHTS.len() - 1].0;
            for (name, w) in WEIGHTS {
                if r < *w {
                    chosen = name;
                    break;
                }
                r -= w;
            }
            let size = left.min(MIN_FILE_LINES + rng.below(MAX_FILE_LINES - MIN_FILE_LINES + 1));
            let spec = lang(chosen);
            let (body, crypto) = code_file(spec, &mut rng, size, s, n);
            left -= body.len() as u64;
            let stem = if matches!(chosen, "java" | "csharp") { format!("Handler{n:02}") } else { format!("handler_{n:02}") };
            emit(Planned { rel: format!("services/svc{s:04}/{}/{stem}{}", spec.dir, spec.ext), kind: spec.name, body, crypto })?;
        }
        s += 1;
    }
    Ok(())
}

/// Writes the repository into `out` and returns its summary.
pub fn generate(out: &Path, lines: u64, seed: i128) -> Result<Value, String> {
    if out.exists() {
        let empty = out.is_dir() && std::fs::read_dir(out).map_err(|e| e.to_string())?.next().is_none();
        if !empty {
            return Err(format!("{} exists and is not empty", out.display()));
        }
    }
    let mut digest = Sha256::new();
    let (mut total, mut files, mut bytes, mut crypto_lines) = (0u64, 0u64, 0u64, 0u64);
    let mut by_kind: BTreeMap<&str, u64> = BTreeMap::new();
    // Python's `seed & (2**64 - 1)`: the low 64 bits of the seed.
    plan(lines, seed as u64, |p| {
        let mut data = p.body.join("\n");
        data.push('\n');
        let path = out.join(&p.rel);
        std::fs::create_dir_all(path.parent().expect("a file under OUT"))?;
        std::fs::write(&path, &data)?;
        digest.update(p.rel.as_bytes());
        digest.update(b"\0");
        digest.update(data.as_bytes());
        digest.update(b"\0");
        total += p.body.len() as u64;
        files += 1;
        bytes += data.len() as u64;
        crypto_lines += p.crypto;
        *by_kind.entry(p.kind).or_default() += p.body.len() as u64;
        Ok(())
    })
    .map_err(|e| format!("cannot write the repository: {e}"))?;
    Ok(json!({
        "lines": total,
        "files": files,
        "bytes": bytes,
        "crypto_lines": crypto_lines,
        "lines_by_kind": by_kind,
        "seed": seed,
        "sha256": hex(&digest.finalize()),
    }))
}

/// GNU time -v field -> record field.
const TIME_FIELDS: [(&str, &str); 5] = [
    ("User time (seconds)", "user_seconds"),
    ("System time (seconds)", "system_seconds"),
    ("Elapsed (wall clock) time (h:mm:ss or m:ss)", "wall_seconds"),
    ("Maximum resident set size (kbytes)", "max_rss_kib"),
    ("Exit status", "exit_status"),
];

/// Python's round(x, digits) for the values here.
fn round(x: f64, digits: i32) -> f64 {
    let scale = 10f64.powi(digits);
    (x * scale).round() / scale
}

/// The fields of GNU time's -v output that a record keeps.
pub fn parse_time_v(text: &str) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for line in text.lines() {
        let Some((key, value)) = line.trim().rsplit_once(": ") else { continue };
        let Some((_, field)) = TIME_FIELDS.iter().find(|(k, _)| *k == key) else { continue };
        let value = value.trim();
        let bad = || format!("GNU time -v: {key}: not a number: {value:?}");
        let parsed = match *field {
            "wall_seconds" => {
                let mut secs = 0.0;
                for part in value.split(':') {
                    secs = secs * 60.0 + part.parse::<f64>().map_err(|_| bad())?;
                }
                json!(round(secs, 3))
            }
            "max_rss_kib" | "exit_status" => json!(value.parse::<i64>().map_err(|_| bad())?),
            _ => json!(value.parse::<f64>().map_err(|_| bad())?),
        };
        out.insert(field.to_string(), parsed);
    }
    let mut missing: Vec<&str> = TIME_FIELDS.iter().map(|(_, f)| *f).filter(|f| !out.contains_key(*f)).collect();
    missing.sort_unstable();
    if !missing.is_empty() {
        return Err(format!("GNU time -v output without {}", missing.join(", ")));
    }
    Ok(out)
}

/// What the measurement ran on.
fn machine() -> Value {
    let system = match std::env::consts::OS {
        "linux" => "Linux",
        "macos" => "Darwin",
        "windows" => "Windows",
        other => other,
    };
    let mut info = Map::new();
    info.insert("system".into(), json!(system));
    info.insert("machine".into(), json!(std::env::consts::ARCH));
    info.insert("cpus".into(), json!(std::thread::available_parallelism().map(|n| n.get()).ok()));
    if let Ok(cpu) = std::fs::read_to_string("/proc/cpuinfo") {
        let model = cpu.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim_end() == "model name").then(|| v.trim().to_string())
        });
        if let Some(model) = model {
            info.insert("cpu".into(), json!(model));
        }
        let mem = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|m| m.lines().find_map(|l| l.strip_prefix("MemTotal:")?.trim().strip_suffix(" kB")?.trim().parse::<u64>().ok()));
        if let Some(kib) = mem {
            info.insert("memory_mib".into(), json!(kib / 1024));
        }
    }
    if std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true") {
        info.insert("runner".into(), json!(std::env::var("RUNNER_NAME").unwrap_or_else(|_| "github-hosted".into())));
    }
    Value::Object(info)
}

struct Measure {
    aegisq: PathBuf,
    lines: u64,
    seed: i128,
    work: Option<PathBuf>,
    time: PathBuf,
    max_seconds: Option<f64>,
    max_rss_mib: Option<f64>,
    record: Option<PathBuf>,
}

/// The last `n` characters of `text`.
fn tail(text: &str, n: usize) -> &str {
    let count = text.chars().count();
    let skip = count.saturating_sub(n);
    text.char_indices().nth(skip).map_or("", |(i, _)| &text[i..])
}

fn measure(m: Measure, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let work = m.work.unwrap_or_else(|| {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("aegisq-perf-{}-{nanos}", std::process::id()))
    });
    let (repo, report, log) = (work.join("repo"), work.join("report.json"), work.join("time.txt"));
    let summary = match std::fs::create_dir_all(&work).map_err(|e| e.to_string()).and_then(|_| generate(&repo, m.lines, m.seed)) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(err, "error: {e}");
            return 2;
        }
    };
    let proc = std::process::Command::new(&m.time)
        .arg("-v")
        .arg("-o")
        .arg(&log)
        .arg(&m.aegisq)
        .args(["scan"])
        .arg(&repo)
        .args(["--reproducible", "--format", "json", "--output"])
        .arg(&report)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output();
    let (status, stderr) = match proc {
        Ok(p) => (p.status.code().unwrap_or(-1), String::from_utf8_lossy(&p.stderr).into_owned()),
        Err(e) => (-1, format!("cannot run {}: {e}", m.time.display())),
    };
    let timing = match std::fs::read_to_string(&log).map_err(|e| e.to_string()).and_then(|t| parse_time_v(&t)) {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(err, "error: no timing from {}: {e}\n{}", m.time.display(), tail(&stderr, 2000));
            return 1;
        }
    };
    let mut problems = vec![];
    let mut record = Map::new();
    record.insert("tool".into(), json!("aegisq-perf"));
    record.insert("workload".into(), json!(WORKLOAD));
    if let Value::Object(s) = &summary {
        record.extend(s.clone());
    }
    record.extend(timing.clone());
    let rss_kib = timing["max_rss_kib"].as_f64().unwrap_or(0.0);
    let rss_mib = round(rss_kib / 1024.0, 1);
    record.insert("max_rss_mib".into(), json!(rss_mib));
    let exit_status = timing["exit_status"].as_i64().unwrap_or(-1);
    if status != 0 || exit_status != 0 {
        let shown = if exit_status != 0 { exit_status } else { i64::from(status) };
        problems.push(format!("the scan failed with exit status {shown}: {}", tail(stderr.trim(), 500)));
    } else {
        let rep: Value = std::fs::read_to_string(&report).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Value::Null);
        let stats = rep.get("stats").cloned().unwrap_or_else(|| json!({}));
        let findings = rep.get("summary").and_then(|s| s.get("total")).cloned().unwrap_or(json!(0));
        record.insert("aegisq_version".into(), rep.get("version").cloned().unwrap_or(Value::Null));
        record.insert("findings".into(), findings.clone());
        for key in ["files_scanned", "syntax_analysed", "syntax_fallbacks"] {
            record.insert(key.into(), stats.get(key).cloned().unwrap_or(Value::Null));
        }
        if record["files_scanned"] != summary["files"] {
            problems.push(format!("the scan read {} of {} files", py_str(record.get("files_scanned")), py_str(summary.get("files"))));
        }
        if !crate::common::truthy(Some(&findings)) {
            problems.push("the scan reported no findings".into());
        }
    }
    record.insert("bounds".into(), json!({"max_seconds": m.max_seconds, "max_rss_mib": m.max_rss_mib}));
    let wall = timing["wall_seconds"].as_f64().unwrap_or(f64::INFINITY);
    if let Some(max) = m.max_seconds.filter(|max| wall > *max) {
        problems.push(format!("wall time {} s is over the bound of {} s", timing["wall_seconds"], json!(max)));
    }
    if let Some(max) = m.max_rss_mib.filter(|max| rss_mib > *max) {
        problems.push(format!("peak RSS {} MiB is over the bound of {} MiB", json!(rss_mib), json!(max)));
    }
    record.insert("within_bounds".into(), json!(problems.is_empty()));
    record.insert("machine".into(), machine());
    let mut text = serde_json::to_string_pretty(&Value::Object(record)).expect("a JSON value serialises");
    text.push('\n');
    if let Some(path) = &m.record {
        if let Err(e) = std::fs::write(path, &text) {
            let _ = writeln!(err, "error: cannot write {}: {e}", path.display());
            return 1;
        }
    }
    let _ = write!(out, "{text}");
    for p in &problems {
        let _ = writeln!(err, "error: {p}");
    }
    u8::from(!problems.is_empty())
}

const HELP: &str = "usage: cargo xtask synth-repo generate --lines N [--seed S] OUT
       cargo xtask synth-repo measure --aegisq BIN --lines N [--seed S] [--work DIR] [--time GNU_TIME]
                                      [--max-seconds S] [--max-rss-mib M] [--record FILE]

Generate a deterministic synthetic repository, and measure `aegisq scan` on it.

measure options:
  --aegisq BIN       the aegisq binary (a release build)
  --work DIR         directory for the repository and report (default: a new temporary one)
  --time GNU_TIME    GNU time (default: /usr/bin/time)
  --max-seconds S    fail when the scan's wall time is longer
  --max-rss-mib M    fail when the scan's peak RSS is larger
  --record FILE      also write the JSON record here";

fn check_lines(value: &str) -> Result<u64, String> {
    let n: i128 = value.trim().parse().map_err(|_| format!("not a whole number: {value:?}"))?;
    if !(1..=i128::from(MAX_LINES)).contains(&n) {
        return Err(format!("--lines must be from 1 to {MAX_LINES}, got {n}"));
    }
    Ok(n as u64)
}

fn number(flag: &str, value: &str) -> Result<f64, String> {
    value.trim().parse().map_err(|_| format!("{flag}: not a number: {value:?}"))
}

/// Runs the command with its output streams.
pub fn run(args: Vec<String>, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    match parse_and_run(args, out, err) {
        Ok(code) => code,
        Err(why) => {
            let _ = writeln!(err, "error: {why}\n{HELP}");
            2
        }
    }
}

fn parse_and_run(args: Vec<String>, out: &mut dyn Write, err: &mut dyn Write) -> Result<u8, String> {
    let mut it = args.into_iter();
    let cmd = it.next().ok_or("a command is required: generate or measure")?;
    if cmd == "-h" || cmd == "--help" {
        let _ = writeln!(out, "{HELP}");
        return Ok(0);
    }
    if cmd != "generate" && cmd != "measure" {
        return Err(format!("unknown command: {cmd}"));
    }
    let mut lines = None;
    let mut seed: i128 = 1;
    let mut positional: Vec<String> = vec![];
    let mut m = Measure {
        aegisq: PathBuf::new(),
        lines: 0,
        seed: 1,
        work: None,
        time: "/usr/bin/time".into(),
        max_seconds: None,
        max_rss_mib: None,
        record: None,
    };
    let mut aegisq = None;
    while let Some(arg) = it.next() {
        let (flag, inline) = split_flag(&arg);
        let mut value = || inline.clone().or_else(|| it.next()).ok_or(format!("{flag} needs a value"));
        let measure_only = |f: &str| if cmd == "measure" { Ok(()) } else { Err(format!("unknown argument for generate: {f}")) };
        match flag.as_str() {
            "--lines" => lines = Some(check_lines(&value()?)?),
            "--seed" => seed = value()?.trim().parse().map_err(|_| "--seed: not a whole number".to_string())?,
            "--aegisq" => {
                measure_only(&flag)?;
                aegisq = Some(PathBuf::from(value()?));
            }
            "--work" => {
                measure_only(&flag)?;
                m.work = Some(value()?.into());
            }
            "--time" => {
                measure_only(&flag)?;
                m.time = value()?.into();
            }
            "--max-seconds" => {
                measure_only(&flag)?;
                m.max_seconds = Some(number(&flag, &value()?)?);
            }
            "--max-rss-mib" => {
                measure_only(&flag)?;
                m.max_rss_mib = Some(number(&flag, &value()?)?);
            }
            "--record" => {
                measure_only(&flag)?;
                m.record = Some(value()?.into());
            }
            "-h" | "--help" => {
                let _ = writeln!(out, "{HELP}");
                return Ok(0);
            }
            f if f.starts_with('-') && f != "-" => return Err(format!("unknown argument: {arg}")),
            _ => positional.push(arg),
        }
    }
    let lines = lines.ok_or("--lines is required")?;
    if cmd == "generate" {
        let [dir] = positional.as_slice() else { return Err("generate takes exactly one OUT directory".into()) };
        return Ok(match generate(Path::new(dir), lines, seed) {
            Ok(summary) => {
                let _ = writeln!(out, "{}", serde_json::to_string_pretty(&summary).expect("a JSON value serialises"));
                0
            }
            Err(e) => {
                let _ = writeln!(err, "error: {e}");
                2
            }
        });
    }
    if !positional.is_empty() {
        return Err(format!("unexpected argument: {}", positional[0]));
    }
    m.aegisq = aegisq.ok_or("--aegisq is required")?;
    m.lines = lines;
    m.seed = seed;
    if let Some(work) = &m.work {
        if work.join("repo").exists() {
            let _ = writeln!(err, "error: {}/repo already exists", work.display());
            return Ok(2);
        }
    }
    Ok(measure(m, out, err))
}

/// Runs the command; returns the exit status.
pub fn main(args: Vec<String>) -> u8 {
    run(args, &mut std::io::stdout(), &mut std::io::stderr())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::TempDir;

    /// The SHA-256 of the default 50,000-line tree (seed 1). The perf smoke
    /// and the bound in docs/PERFORMANCE.md are measured on this exact
    /// workload: a change to the generator must change this pin in the same
    /// commit, and the bound must be measured again.
    const PINNED_50K: &str = "5c52ab87254628d82e8263e8e0464f17856d844a53c4e99510aedbb5a53198f6";

    /// {relative path: bytes} of every file under root.
    fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    let rel = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
                    out.insert(rel, std::fs::read(&path).unwrap());
                }
            }
        }
        out
    }

    fn gen(lines: u64, seed: i128) -> (TempDir, PathBuf, Value) {
        let tmp = TempDir::new("synth");
        let out = tmp.0.join("repo");
        let summary = generate(&out, lines, seed).unwrap();
        (tmp, out, summary)
    }

    #[test]
    fn format_follows_python_str_format() {
        assert_eq!(format("a{{b}}c{x}d", &[("x", 7)]), "a{b}c7d");
        assert_eq!(format("{a}{b}", &[("a", 1), ("b", 22)]), "122");
        assert_eq!(format("plain", &[]), "plain");
    }

    #[test]
    fn rng_is_splitmix64() {
        // The first outputs of splitmix64 from seed 1, as Python's generator computes them.
        let mut rng = Rng(1);
        assert_eq!(rng.next(), 0x910a_2dec_8902_5cc1);
        assert_eq!(rng.next(), 0xbeeb_8da1_658e_ec67);
    }

    #[test]
    fn writes_exactly_the_lines_asked_for() {
        for n in [1, 7, 999, 12_345, 50_000] {
            let (_t, out, summary) = gen(n, 1);
            let files = tree(&out);
            assert_eq!(files.values().map(|b| b.iter().filter(|c| **c == b'\n').count() as u64).sum::<u64>(), n);
            assert_eq!(summary["lines"], n);
            assert_eq!(summary["files"], files.len());
            assert_eq!(summary["bytes"], files.values().map(Vec::len).sum::<usize>());
            for (path, b) in &files {
                assert!(b.ends_with(b"\n"), "{path} does not end with a newline");
            }
        }
    }

    #[test]
    fn is_deterministic_and_the_seed_changes_it() {
        let (_ta, a, sa) = gen(20_000, 1);
        let (_tb, b, sb) = gen(20_000, 1);
        assert_eq!(tree(&a), tree(&b));
        assert_eq!(sa, sb);
        let (_tc, _, sc) = gen(20_000, 2);
        assert_ne!(sa["sha256"], sc["sha256"]);
    }

    #[test]
    fn the_50k_workload_is_pinned() {
        let (_t, out, summary) = gen(50_000, 1);
        assert_eq!(summary["sha256"], PINNED_50K, "the generator changed: re-pin and re-measure (docs/PERFORMANCE.md)");
        let files = tree(&out);
        let mut exts = std::collections::BTreeSet::new();
        for path in files.keys() {
            let name = path.rsplit('/').next().unwrap();
            exts.insert(name.rfind('.').map_or(name.to_string(), |i| name[i..].to_string()));
        }
        for want in [".py", ".java", ".go", ".ts", ".tsx", ".js", ".cs", ".rs", ".conf", "sshd_config", ".toml", ".json", ".txt", ".mod"] {
            assert!(exts.contains(want), "{want}");
        }
        let crypto = summary["crypto_lines"].as_u64().unwrap();
        assert!(crypto > 50_000 / 100 && crypto < 50_000 / 10, "{crypto}");
        let by_kind: u64 = summary["lines_by_kind"].as_object().unwrap().values().map(|v| v.as_u64().unwrap()).sum();
        assert_eq!(by_kind, 50_000);
        for (path, b) in &files {
            assert!(b.len() < 256 * 1024, "{path}");
            let text = String::from_utf8_lossy(b);
            assert!(!text.contains("PRIVATE KEY") && !text.contains("-----BEGIN"), "{path}");
        }
    }

    fn run_args(args: &[&str]) -> (u8, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(args.iter().map(|a| a.to_string()).collect(), &mut out, &mut err);
        (code, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    #[test]
    fn generate_prints_a_summary_and_refuses_bad_input() {
        let t = TempDir::new("synth-cli");
        let r = t.0.join("r").display().to_string();
        let (code, out, _) = run_args(&["generate", "--lines", "500", &r]);
        assert_eq!(code, 0);
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["lines"], 500);

        let keep = TempDir::new("synth-keep");
        std::fs::write(keep.0.join("keep"), "x\n").unwrap();
        let (code, _, err) = run_args(&["generate", "--lines", "10", &keep.0.display().to_string()]);
        assert_eq!(code, 2);
        assert!(err.contains("not empty"), "{err}");
        assert_eq!(std::fs::read_dir(&keep.0).unwrap().count(), 1);

        let absent = t.0.join("absent").display().to_string();
        for bad in ["0", "-5", "x", &(MAX_LINES + 1).to_string()] {
            assert_eq!(run_args(&["generate", "--lines", bad, &absent]).0, 2, "{bad}");
            assert!(!Path::new(&absent).exists());
        }
        assert_eq!(run_args(&["generate", "--lines", "5", "--aegisq", "x", &absent]).0, 2);
        assert_eq!(run_args(&["bogus"]).0, 2);
    }

    const TIME_V: &str = "\tCommand being timed: \"aegisq scan repo\"
\tUser time (seconds): 3.50
\tSystem time (seconds): 0.25
\tPercent of CPU this job got: 98%
\tElapsed (wall clock) time (h:mm:ss or m:ss): WALL
\tAverage shared text size (kbytes): 0
\tMaximum resident set size (kbytes): RSS
\tExit status: STATUS
";

    fn time_v(wall: &str, rss: &str, status: &str) -> String {
        TIME_V.replace("WALL", wall).replace("RSS", rss).replace("STATUS", status)
    }

    #[test]
    fn parses_gnu_time_verbose_output() {
        let t = parse_time_v(&time_v("0:03.81", "123456", "0")).unwrap();
        assert_eq!(
            Value::Object(t),
            json!({"wall_seconds": 3.81, "user_seconds": 3.5, "system_seconds": 0.25, "max_rss_kib": 123456, "exit_status": 0})
        );
        assert_eq!(parse_time_v(&time_v("1:02:03.5", "1", "0")).unwrap()["wall_seconds"], 3723.5);
        assert_eq!(parse_time_v(&time_v("12:00.00", "1", "1")).unwrap()["wall_seconds"], 720.0);
        assert!(parse_time_v("Command exited with non-zero status 1\n").is_err());
    }

    /// A stand-in for aegisq: writes a report counting the repository's files.
    fn stub_aegisq(findings: u64, missed: u64, exit: u8) -> String {
        format!(
            r#"#!/bin/sh
while [ "$1" != "scan" ]; do shift; done
repo=$2
while [ "$1" != "--output" ]; do shift; done
out=$2
files=$(find "$repo" -type f | wc -l)
files=$((files - {missed}))
printf '{{"version": "0.0.0-stub", "summary": {{"total": {findings}}}, "stats": {{"files_scanned": %d, "syntax_analysed": 3, "syntax_fallbacks": 0}}}}' "$files" > "$out"
exit {exit}
"#
        )
    }

    /// A stand-in for GNU time -v.
    fn stub_time(wall: &str, rss: &str) -> String {
        format!(
            r#"#!/bin/sh
[ "$1" = "-v" ] && [ "$2" = "-o" ] || exit 99
log=$3
shift 3
"$@"
code=$?
printf '\tUser time (seconds): 1.00\n\tSystem time (seconds): 0.10\n' > "$log"
printf '\tElapsed (wall clock) time (h:mm:ss or m:ss): {wall}\n' >> "$log"
printf '\tMaximum resident set size (kbytes): {rss}\n' >> "$log"
printf '\tExit status: %d\n' "$code" >> "$log"
exit $code
"#
        )
    }

    fn executable(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Runs `measure` with the stubs; returns the exit status, the record and stderr.
    fn measure_with(aegisq: &str, time: &str, extra: &[&str]) -> (u8, Option<Value>, String) {
        let t = TempDir::new("synth-measure");
        let (a, tm) = (t.0.join("aegisq"), t.0.join("time"));
        executable(&a, aegisq);
        executable(&tm, time);
        let record = t.0.join("record.json");
        let work = t.0.join("work");
        let (a, tm, record_s, work) =
            (a.display().to_string(), tm.display().to_string(), record.display().to_string(), work.display().to_string());
        let mut args = vec!["measure", "--aegisq", &a, "--time", &tm, "--lines", "2000", "--work", &work, "--record", &record_s];
        args.extend_from_slice(extra);
        let (code, _, err) = run_args(&args);
        let rec = std::fs::read_to_string(&record).ok().map(|t| serde_json::from_str(&t).unwrap());
        (code, rec, err)
    }

    #[cfg(unix)]
    #[test]
    fn records_time_memory_and_the_report() {
        let (code, rec, err) =
            measure_with(&stub_aegisq(40, 0, 0), &stub_time("0:02.00", "51200"), &["--max-seconds", "10", "--max-rss-mib", "100"]);
        assert_eq!(code, 0, "{err}");
        let rec = rec.unwrap();
        assert_eq!(rec["lines"], 2000);
        assert_eq!(rec["wall_seconds"], 2.0);
        assert_eq!(rec["max_rss_kib"], 51200);
        assert_eq!(rec["max_rss_mib"], 50.0);
        assert_eq!(rec["findings"], 40);
        assert_eq!(rec["files_scanned"], rec["files"]);
        assert_eq!(rec["within_bounds"], true);
        assert_eq!(rec["workload"], WORKLOAD);
        assert!(rec.get("machine").is_some());
    }

    #[cfg(unix)]
    #[test]
    fn a_bound_exceeded_fails_with_exit_1() {
        let (code, rec, err) = measure_with(&stub_aegisq(40, 0, 0), &stub_time("0:02.00", "51200"), &["--max-seconds", "1"]);
        assert_eq!(code, 1);
        assert_eq!(rec.unwrap()["within_bounds"], false);
        assert!(err.contains("wall time"), "{err}");
        let (code, _, err) = measure_with(&stub_aegisq(40, 0, 0), &stub_time("0:02.00", "51200"), &["--max-rss-mib", "10"]);
        assert_eq!(code, 1);
        assert!(err.contains("peak RSS"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_or_incomplete_scan_fails() {
        let time = stub_time("0:02.00", "51200");
        let (code, _, err) = measure_with(&stub_aegisq(40, 0, 3), &time, &[]);
        assert_eq!(code, 1);
        assert!(err.contains("exit status 3"), "{err}");
        let (code, _, err) = measure_with(&stub_aegisq(40, 1, 0), &time, &[]);
        assert_eq!(code, 1);
        assert!(err.contains("files"), "{err}");
        let (code, _, err) = measure_with(&stub_aegisq(0, 0, 0), &time, &[]);
        assert_eq!(code, 1);
        assert!(err.contains("findings"), "{err}");
    }

    #[test]
    fn an_existing_work_repository_is_refused() {
        let t = TempDir::new("synth-work");
        std::fs::create_dir_all(t.0.join("repo")).unwrap();
        let work = t.0.display().to_string();
        let (code, _, err) = run_args(&["measure", "--aegisq", "x", "--lines", "10", "--work", &work]);
        assert_eq!(code, 2);
        assert!(err.contains("already exists"), "{err}");
    }
}
