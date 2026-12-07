//! Dependency manifests: which cryptographic libraries does a project pull in?
//!
//! A dependency alone says little about *how* cryptography is used, so these
//! findings are informational. Their value is the inventory (CBOM `library`
//! components) and flagging libraries that are explicitly experimental.

use aegisq_core::algorithm::{self as alg, Algorithm};
use aegisq_core::{AssetKind, Confidence, Finding, LibraryInfo, Location, Usage};
use regex::Regex;
use std::sync::LazyLock;

struct Known {
    ecosystem: &'static str,
    name: &'static str,
    description: &'static str,
    algorithm: Option<fn() -> Algorithm>,
    usage: Usage,
    experimental: bool,
}

const fn k(ecosystem: &'static str, name: &'static str, description: &'static str, algorithm: Option<fn() -> Algorithm>) -> Known {
    Known { ecosystem, name, description, algorithm, usage: Usage::Unknown, experimental: false }
}
const fn chain(ecosystem: &'static str, name: &'static str, description: &'static str) -> Known {
    Known { ecosystem, name, description, algorithm: Some(secp256k1), usage: Usage::TransactionSigning, experimental: false }
}
const fn experimental(ecosystem: &'static str, name: &'static str, description: &'static str) -> Known {
    Known { ecosystem, name, description, algorithm: Some(mlkem), usage: Usage::Unknown, experimental: true }
}

fn rsa() -> Algorithm {
    alg::rsa(None)
}
fn p256() -> Algorithm {
    alg::ecdsa(Some("P-256"))
}
fn p384() -> Algorithm {
    alg::ecdsa(Some("P-384"))
}
fn secp256k1() -> Algorithm {
    alg::ecdsa(Some("secp256k1"))
}
fn ecdsa() -> Algorithm {
    alg::ecdsa(None)
}
fn mlkem() -> Algorithm {
    alg::ml_kem(768)
}
fn mldsa() -> Algorithm {
    alg::ml_dsa(65)
}
fn slhdsa() -> Algorithm {
    alg::slh_dsa(None)
}
fn x25519_hybrid() -> Algorithm {
    alg::identify("X25519MLKEM768").expect("hybrid")
}

static KNOWN: &[Known] = &[
    // Rust
    k("cargo", "rsa", "RSA (RustCrypto)", Some(rsa)),
    k("cargo", "p256", "ECDSA/ECDH on P-256 (RustCrypto)", Some(p256)),
    k("cargo", "p384", "ECDSA/ECDH on P-384 (RustCrypto)", Some(p384)),
    k("cargo", "k256", "secp256k1 (RustCrypto)", Some(secp256k1)),
    k("cargo", "secp256k1", "secp256k1 (libsecp256k1 bindings)", Some(secp256k1)),
    k("cargo", "ed25519-dalek", "Ed25519 signatures", Some(alg::ed25519)),
    k("cargo", "x25519-dalek", "X25519 key agreement", Some(alg::x25519)),
    k("cargo", "ml-kem", "ML-KEM (FIPS 203, RustCrypto)", Some(mlkem)),
    k("cargo", "ml-dsa", "ML-DSA (FIPS 204, RustCrypto)", Some(mldsa)),
    k("cargo", "slh-dsa", "SLH-DSA (FIPS 205, RustCrypto)", Some(slhdsa)),
    k("cargo", "md5", "MD5", Some(alg::md5)),
    k("cargo", "md-5", "MD5", Some(alg::md5)),
    k("cargo", "sha1", "SHA-1", Some(alg::sha1)),
    k("cargo", "des", "DES/3DES", Some(alg::triple_des)),
    k("cargo", "ring", "general-purpose (no PQ KEM in ring 0.17)", None),
    k("cargo", "openssl", "OpenSSL bindings (PQ requires OpenSSL >= 3.5)", None),
    k("cargo", "aws-lc-rs", "AWS-LC bindings (includes ML-KEM)", None),
    k("cargo", "rustls", "TLS (X25519MLKEM768 with the aws-lc-rs provider)", None),
    experimental("cargo", "oqs", "liboqs bindings (Open Quantum Safe)"),
    experimental("cargo", "pqcrypto", "PQClean bindings"),
    chain("cargo", "ethers", "Ethereum client (secp256k1 transaction signing)"),
    chain("cargo", "alloy-signer", "Ethereum signer (secp256k1)"),
    chain("cargo", "bitcoin", "Bitcoin (secp256k1 / Schnorr)"),
    // JavaScript
    k("npm", "node-forge", "general-purpose (RSA-centric, pure JS)", None),
    k("npm", "node-rsa", "RSA", Some(rsa)),
    k("npm", "elliptic", "elliptic-curve signatures", Some(ecdsa)),
    k("npm", "tweetnacl", "Ed25519 / X25519", Some(alg::ed25519)),
    k("npm", "@noble/curves", "elliptic curves", Some(ecdsa)),
    k("npm", "@noble/ed25519", "Ed25519", Some(alg::ed25519)),
    k("npm", "@noble/secp256k1", "secp256k1", Some(secp256k1)),
    k("npm", "@noble/post-quantum", "ML-KEM / ML-DSA / SLH-DSA (pure JS)", Some(mlkem)),
    k("npm", "jsonwebtoken", "JWT (RSA/ECDSA/HMAC)", None),
    k("npm", "jose", "JOSE / JWT", None),
    k("npm", "crypto-js", "general-purpose, discontinued upstream", None),
    k("npm", "md5", "MD5", Some(alg::md5)),
    k("npm", "sha1", "SHA-1", Some(alg::sha1)),
    k("npm", "openpgp", "OpenPGP", None),
    chain("npm", "ethers", "Ethereum client (secp256k1 transaction signing)"),
    chain("npm", "web3", "Ethereum client (secp256k1 transaction signing)"),
    chain("npm", "viem", "Ethereum client (secp256k1 transaction signing)"),
    chain("npm", "bitcoinjs-lib", "Bitcoin (secp256k1)"),
    // Python
    k("pypi", "cryptography", "general-purpose (pyca)", None),
    k("pypi", "pycryptodome", "general-purpose", None),
    k("pypi", "pycryptodomex", "general-purpose", None),
    k("pypi", "rsa", "RSA (pure Python)", Some(rsa)),
    k("pypi", "ecdsa", "ECDSA (pure Python)", Some(ecdsa)),
    k("pypi", "pynacl", "Ed25519 / X25519 (libsodium)", Some(alg::ed25519)),
    k("pypi", "pyjwt", "JWT", None),
    k("pypi", "paramiko", "SSH", None),
    experimental("pypi", "liboqs-python", "liboqs bindings (Open Quantum Safe)"),
    experimental("pypi", "oqs", "liboqs bindings (Open Quantum Safe)"),
    experimental("pypi", "kyber-py", "educational pure-Python ML-KEM"),
    experimental("pypi", "dilithium-py", "educational pure-Python ML-DSA"),
    chain("pypi", "web3", "Ethereum client (secp256k1 transaction signing)"),
    chain("pypi", "eth-account", "Ethereum accounts (secp256k1)"),
    chain("pypi", "eth-keys", "Ethereum keys (secp256k1)"),
    chain("pypi", "coincurve", "secp256k1 (libsecp256k1 bindings)"),
    chain("pypi", "bitcoinlib", "Bitcoin (secp256k1)"),
    // Go
    k("go", "golang.org/x/crypto", "extended Go crypto (SSH, legacy ciphers)", None),
    k("go", "github.com/cloudflare/circl", "Cloudflare CIRCL (includes ML-KEM, ML-DSA, hybrids)", Some(x25519_hybrid)),
    experimental("go", "github.com/open-quantum-safe/liboqs-go", "liboqs bindings (Open Quantum Safe)"),
    chain("go", "github.com/ethereum/go-ethereum", "Ethereum (secp256k1 transaction signing)"),
    chain("go", "github.com/btcsuite/btcd", "Bitcoin (secp256k1)"),
    chain("go", "github.com/decred/dcrd/dcrec/secp256k1", "secp256k1"),
    // JVM (groupId:artifactId prefixes)
    k("maven", "org.bouncycastle:bcprov", "Bouncy Castle (includes PQC algorithms)", None),
    k("maven", "org.bouncycastle:bcpkix", "Bouncy Castle PKIX", None),
    k("maven", "io.jsonwebtoken:jjwt", "JWT", None),
    chain("maven", "org.web3j:core", "Ethereum (secp256k1 transaction signing)"),
    experimental("maven", "org.openquantumsafe:liboqs-java", "liboqs bindings (Open Quantum Safe)"),
];

fn lookup(ecosystem: &str, name: &str) -> Option<&'static Known> {
    let lname = name.to_ascii_lowercase();
    KNOWN.iter().find(|k| {
        k.ecosystem == ecosystem
            && match ecosystem {
                "maven" => lname.starts_with(k.name),
                "pypi" => lname.replace('_', "-") == k.name,
                _ => lname == k.name,
            }
    })
}

fn purl(ecosystem: &str, name: &str, version: Option<&str>) -> Option<String> {
    let ty = match ecosystem {
        "cargo" => "cargo",
        "npm" => "npm",
        "pypi" => "pypi",
        "go" => "golang",
        "maven" => "maven",
        _ => return None,
    };
    let name = match ecosystem {
        "npm" => name.replace('@', "%40"),
        "maven" => name.replacen(':', "/", 1),
        _ => name.to_string(),
    };
    let version = version
        .map(|v| v.trim_start_matches(['^', '~', '=', '>', '<', ' ', 'v']).to_string())
        .filter(|v| v.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false));
    Some(match version {
        Some(v) => format!("pkg:{ty}/{name}@{v}"),
        None => format!("pkg:{ty}/{name}"),
    })
}

fn finding(path: &str, line: Option<usize>, ecosystem: &str, name: &str, version: Option<&str>) -> Option<Finding> {
    let known = lookup(ecosystem, name)?;
    let mut f = Finding::new(
        AssetKind::Library(LibraryInfo {
            ecosystem: ecosystem.into(),
            name: name.into(),
            version: version.map(str::to_string),
            purl: purl(ecosystem, name, version),
            description: known.description.into(),
            experimental: known.experimental,
        }),
        known.algorithm.map(|f| f()),
        known.usage,
        Location { path: path.into(), line },
        "manifest.dependency",
    )
    .with_evidence(&format!("{name} {}", version.unwrap_or("")))
    .with_confidence(Confidence::Medium);
    if known.experimental {
        f = f.with_note("upstream advises against relying on it to protect production data");
    }
    Some(f)
}

fn line_of(text: &str, needle: &str) -> Option<usize> {
    text.lines().position(|l| l.contains(needle)).map(|i| i + 1)
}

pub fn scan_cargo_toml(path: &str, text: &str) -> Vec<Finding> {
    let Ok(doc) = text.parse::<toml::Table>() else { return vec![] };
    let mut out = Vec::new();
    let mut tables: Vec<&toml::Table> = Vec::new();
    for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(t) = doc.get(key).and_then(|v| v.as_table()) {
            tables.push(t);
        }
    }
    if let Some(t) = doc.get("workspace").and_then(|w| w.get("dependencies")).and_then(|v| v.as_table()) {
        tables.push(t);
    }
    for t in tables {
        for (name, spec) in t {
            let pkg = spec.get("package").and_then(|p| p.as_str()).unwrap_or(name);
            let version = spec.as_str().or_else(|| spec.get("version").and_then(|v| v.as_str()));
            if let Some(f) = finding(path, line_of(text, &format!("{name} ")).or_else(|| line_of(text, name)), "cargo", pkg, version) {
                out.push(f);
            }
        }
    }
    out
}

pub fn scan_package_json(path: &str, text: &str) -> Vec<Finding> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else { return vec![] };
    let mut out = Vec::new();
    for key in ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] {
        if let Some(obj) = v.get(key).and_then(|d| d.as_object()) {
            for (name, ver) in obj {
                if let Some(f) = finding(path, line_of(text, &format!("\"{name}\"")), "npm", name, ver.as_str()) {
                    out.push(f);
                }
            }
        }
    }
    out
}

static REQ: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(?:==|>=|~=|<=|>|<)\s*(?P<ver>[0-9][^\s,;#]*))?").unwrap()
});

pub fn scan_requirements(path: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with('-') {
            continue;
        }
        if let Some(c) = REQ.captures(l) {
            if let Some(f) = finding(path, Some(i + 1), "pypi", &c["name"], c.name("ver").map(|m| m.as_str())) {
                out.push(f);
            }
        }
    }
    out
}

pub fn scan_pyproject(path: &str, text: &str) -> Vec<Finding> {
    let Ok(doc) = text.parse::<toml::Table>() else { return vec![] };
    let mut out = Vec::new();
    if let Some(deps) = doc.get("project").and_then(|p| p.get("dependencies")).and_then(|d| d.as_array()) {
        for d in deps.iter().filter_map(|d| d.as_str()) {
            if let Some(c) = REQ.captures(d) {
                if let Some(f) = finding(path, line_of(text, d), "pypi", &c["name"], c.name("ver").map(|m| m.as_str())) {
                    out.push(f);
                }
            }
        }
    }
    if let Some(deps) = doc.get("tool").and_then(|t| t.get("poetry")).and_then(|p| p.get("dependencies")).and_then(|d| d.as_table()) {
        for (name, spec) in deps {
            let version = spec.as_str().or_else(|| spec.get("version").and_then(|v| v.as_str()));
            if let Some(f) = finding(path, line_of(text, name), "pypi", name, version) {
                out.push(f);
            }
        }
    }
    out
}

static GOMOD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?:require\s+)?(?P<mod>[a-z0-9][\w.\-]*\.[a-z]{2,}/[\w.\-/]+)\s+(?P<ver>v[\w.\-+]+)").unwrap());

pub fn scan_go_mod(path: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if let Some(c) = GOMOD.captures(line) {
            let module = &c["mod"];
            // Match the module or a known parent module.
            let name = KNOWN
                .iter()
                .filter(|k| k.ecosystem == "go")
                .find(|k| module == k.name || module.starts_with(&format!("{}/", k.name)))
                .map(|k| k.name);
            if let Some(name) = name {
                if let Some(f) = finding(path, Some(i + 1), "go", name, Some(&c["ver"])) {
                    out.push(f);
                }
            }
        }
    }
    out
}

static POM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)<dependency>\s*<groupId>\s*(?P<g>[^<\s]+)\s*</groupId>\s*<artifactId>\s*(?P<a>[^<\s]+)\s*</artifactId>(?:\s*<version>\s*(?P<v>[^<\s]+)\s*</version>)?").unwrap()
});
static GRADLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:implementation|api|compile|runtimeOnly|testImplementation)\s*\(?\s*['"](?P<g>[^:'"]+):(?P<a>[^:'"]+)(?::(?P<v>[^'"]+))?['"]"#,
    )
    .unwrap()
});

pub fn scan_jvm_build(path: &str, text: &str) -> Vec<Finding> {
    let re: &Regex = if path.ends_with(".xml") { &POM } else { &GRADLE };
    re.captures_iter(text)
        .filter_map(|c| {
            let name = format!("{}:{}", &c["g"], &c["a"]);
            let line = line_of(text, &c["a"]);
            finding(path, line, "maven", &name, c.name("v").map(|m| m.as_str()))
        })
        .collect()
}

/// Dispatch on manifest file name.
pub fn scan_manifest(file_name: &str, path: &str, text: &str) -> Option<Vec<Finding>> {
    let n = file_name.to_ascii_lowercase();
    Some(match n.as_str() {
        "cargo.toml" => scan_cargo_toml(path, text),
        "package.json" => scan_package_json(path, text),
        "pyproject.toml" => scan_pyproject(path, text),
        "go.mod" => scan_go_mod(path, text),
        "pom.xml" | "build.gradle" | "build.gradle.kts" => scan_jvm_build(path, text),
        _ if n.starts_with("requirements") && n.ends_with(".txt") => scan_requirements(path, text),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &[Finding]) -> Vec<String> {
        v.iter()
            .map(|f| match &f.asset {
                AssetKind::Library(l) => l.name.clone(),
                _ => unreachable!(),
            })
            .collect()
    }

    #[test]
    fn cargo() {
        let f = scan_cargo_toml("Cargo.toml", "[dependencies]\nrsa = \"0.9\"\nserde = \"1\"\noqs = { version = \"0.10\" }\n");
        assert_eq!(names(&f), ["oqs", "rsa"]);
        let oqs = f.iter().find(|f| matches!(&f.asset, AssetKind::Library(l) if l.name == "oqs")).unwrap();
        assert!(matches!(&oqs.asset, AssetKind::Library(l) if l.experimental && l.purl.as_deref() == Some("pkg:cargo/oqs@0.10")));
    }

    #[test]
    fn npm() {
        let f = scan_package_json(
            "package.json",
            r#"{"dependencies":{"ethers":"^6.13.0","react":"18"},"devDependencies":{"@noble/post-quantum":"0.2.0"}}"#,
        );
        assert_eq!(names(&f), ["ethers", "@noble/post-quantum"]);
        assert_eq!(f[0].usage, Usage::TransactionSigning);
        assert!(matches!(&f[1].asset, AssetKind::Library(l) if l.purl.as_deref() == Some("pkg:npm/%40noble/post-quantum@0.2.0")));
    }

    #[test]
    fn python() {
        let f = scan_requirements("requirements.txt", "cryptography==43.0.1\n# comment\nliboqs_python>=0.10\nrequests\n");
        assert_eq!(names(&f), ["cryptography", "liboqs_python"]);
        let f = scan_pyproject("pyproject.toml", "[project]\ndependencies = [\"web3>=6\", \"numpy\"]\n");
        assert_eq!(names(&f), ["web3"]);
    }

    #[test]
    fn go_and_jvm() {
        let f = scan_go_mod(
            "go.mod",
            "module x\n\nrequire (\n\tgithub.com/cloudflare/circl v1.5.0\n\tgithub.com/ethereum/go-ethereum v1.14.0\n)\n",
        );
        assert_eq!(names(&f), ["github.com/cloudflare/circl", "github.com/ethereum/go-ethereum"]);
        let f = scan_jvm_build("pom.xml", "<dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n<version>1.78</version>\n</dependency>");
        assert_eq!(names(&f), ["org.bouncycastle:bcprov-jdk18on"]);
        let f = scan_jvm_build("build.gradle", "implementation 'org.web3j:core:4.12.0'");
        assert_eq!(f[0].usage, Usage::TransactionSigning);
    }
}
