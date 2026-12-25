//! Dependency manifests: which cryptographic libraries does a project pull in?
//!
//! A dependency alone says little about *how* cryptography is used, so these
//! findings are informational. Their value is the inventory (CBOM `library`
//! components) and flagging libraries that are explicitly experimental.

use aegisq_core::algorithm::{self as alg, Algorithm};
use aegisq_core::{AssetKind, Confidence, Finding, LibraryInfo, Location, Usage};
use regex::Regex;
use std::collections::HashMap;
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

pub(crate) fn purl(ecosystem: &str, name: &str, version: Option<&str>) -> Option<String> {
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

/// The first line of each name in a manifest whose parser gives no position.
/// Made once: a manifest with many dependencies must not be searched from its
/// start for each.
struct Lines<'t> {
    /// Names before `=`, and the last name of a table (`[dependencies.rsa]`).
    keys: HashMap<&'t str, usize>,
    /// What stands between two quotation marks.
    quoted: HashMap<&'t str, usize>,
}

impl<'t> Lines<'t> {
    fn new(text: &'t str, quotes: &[char]) -> Self {
        let (mut keys, mut quoted) = (HashMap::new(), HashMap::new());
        for (i, line) in text.lines().enumerate() {
            let start = line.trim_start();
            let key = match start.strip_prefix('[') {
                Some(table) => table.split(']').next().and_then(|t| t.rsplit('.').next()),
                None => start.split('=').next().filter(|k| k.len() < start.len()),
            };
            if let Some(key) = key {
                keys.entry(key.trim().trim_matches(['"', '\''])).or_insert(i + 1);
                // `rsa.version = "0.9"`, `rsa.workspace = true`.
                keys.entry(key.split('.').next().unwrap_or(key).trim()).or_insert(i + 1);
            }
            for part in line.split(quotes).skip(1) {
                quoted.entry(part.trim_end_matches('\\')).or_insert(i + 1);
            }
        }
        Self { keys, quoted }
    }

    fn of_toml(text: &'t str) -> Self {
        Self::new(text, &['"', '\''])
    }

    fn key(&self, name: &str) -> Option<usize> {
        self.keys.get(name).or_else(|| self.quoted.get(name)).copied()
    }

    /// The line of a text in quotation marks, which can hold some itself:
    /// `"rsa; python_version < '3'"`.
    fn text(&self, text: &str) -> Option<usize> {
        let first = text.split(['"', '\'']).next().unwrap_or(text);
        self.quoted.get(first).copied()
    }
}

/// The line of each offset, asked for in order.
fn line_counter(text: &str) -> impl FnMut(usize) -> usize + '_ {
    let (mut at, mut line) = (0, 1);
    move |offset| {
        line += text.as_bytes()[at..offset].iter().filter(|b| **b == b'\n').count();
        at = offset;
        line
    }
}

/// One dependency declared in a manifest, as the manifest parsers below
/// read it: before any table decides whether it matters. The crypto table
/// ([`scan_manifest`]) and the AI package table (`crate::ai::manifests`)
/// both read manifests through [`dependencies`], so both see the same
/// dependencies at the same lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    /// `cargo`, `npm`, `pypi`, `go` or `maven`.
    pub ecosystem: &'static str,
    /// The package name as declared (Go: the module path; Maven:
    /// `groupId:artifactId`).
    pub name: String,
    /// The version or requirement as declared, unchecked.
    pub version: Option<String>,
    pub line: Option<usize>,
}

fn dep(ecosystem: &'static str, name: &str, version: Option<&str>, line: Option<usize>) -> Dependency {
    Dependency { ecosystem, name: name.to_string(), version: version.map(str::to_string), line }
}

fn cargo_deps(text: &str) -> Vec<Dependency> {
    let Ok(doc) = text.parse::<toml::Table>() else { return vec![] };
    let mut out = Vec::new();
    let lines = Lines::of_toml(text);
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
            out.push(dep("cargo", pkg, version, lines.key(name)));
        }
    }
    out
}

fn npm_deps(text: &str) -> Vec<Dependency> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(without_bom(text)) else { return vec![] };
    let mut out = Vec::new();
    let lines = Lines::new(text, &['"']);
    for key in ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] {
        if let Some(obj) = v.get(key).and_then(|d| d.as_object()) {
            for (name, ver) in obj {
                out.push(dep("npm", name, ver.as_str(), lines.quoted.get(name.as_str()).copied()));
            }
        }
    }
    out
}

static REQ: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(?:==|>=|~=|<=|>|<)\s*(?P<ver>[0-9][^\s,;#]*))?").unwrap()
});

fn requirements_deps(text: &str) -> Vec<Dependency> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with('-') {
            continue;
        }
        if let Some(c) = REQ.captures(l) {
            out.push(dep("pypi", &c["name"], c.name("ver").map(|m| m.as_str()), Some(i + 1)));
        }
    }
    out
}

fn pyproject_deps(text: &str) -> Vec<Dependency> {
    let Ok(doc) = text.parse::<toml::Table>() else { return vec![] };
    let mut out = Vec::new();
    let lines = Lines::of_toml(text);
    if let Some(deps) = doc.get("project").and_then(|p| p.get("dependencies")).and_then(|d| d.as_array()) {
        for d in deps.iter().filter_map(|d| d.as_str()) {
            if let Some(c) = REQ.captures(d) {
                out.push(dep("pypi", &c["name"], c.name("ver").map(|m| m.as_str()), lines.text(d)));
            }
        }
    }
    if let Some(deps) = doc.get("tool").and_then(|t| t.get("poetry")).and_then(|p| p.get("dependencies")).and_then(|d| d.as_table()) {
        for (name, spec) in deps {
            let version = spec.as_str().or_else(|| spec.get("version").and_then(|v| v.as_str()));
            out.push(dep("pypi", name, version, lines.key(name)));
        }
    }
    out
}

static GOMOD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?:require\s+)?(?P<mod>[a-z0-9][\w.\-]*\.[a-z]{2,}/[\w.\-/]+)\s+(?P<ver>v[\w.\-+]+)").unwrap());

fn go_mod_deps(text: &str) -> Vec<Dependency> {
    text.lines()
        .enumerate()
        .filter_map(|(i, line)| GOMOD.captures(line).map(|c| dep("go", &c["mod"], Some(&c["ver"]), Some(i + 1))))
        .collect()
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

fn jvm_deps(path: &str, text: &str) -> Vec<Dependency> {
    let re: &Regex = if path.ends_with(".xml") { &POM } else { &GRADLE };
    let mut line = line_counter(text);
    re.captures_iter(text)
        .map(|c| {
            let at = c.name("a").map(|a| line(a.start()));
            dep("maven", &format!("{}:{}", &c["g"], &c["a"]), c.name("v").map(|m| m.as_str()), at)
        })
        .collect()
}

/// The dependencies a manifest declares, dispatched on its file name
/// (`path` tells `pom.xml` from Gradle files). `None` when the file is not a
/// manifest; a manifest that does not parse declares none.
pub fn dependencies(file_name: &str, path: &str, text: &str) -> Option<Vec<Dependency>> {
    let n = file_name.to_ascii_lowercase();
    Some(match n.as_str() {
        "cargo.toml" => cargo_deps(text),
        "package.json" => npm_deps(text),
        "pyproject.toml" => pyproject_deps(text),
        "go.mod" => go_mod_deps(text),
        "pom.xml" | "build.gradle" | "build.gradle.kts" => jvm_deps(path, text),
        _ if n.starts_with("requirements") && n.ends_with(".txt") => requirements_deps(text),
        _ => return None,
    })
}

/// Whether a manifest does not parse, so that [`dependencies`] reads nothing
/// from it. The other formats are read by pattern and cannot fail; a blank
/// file declares nothing.
pub(crate) fn is_unreadable(file_name: &str, text: &str) -> bool {
    let blank = without_bom(text).trim().is_empty();
    !blank
        && match file_name.to_ascii_lowercase().as_str() {
            "cargo.toml" | "pyproject.toml" => text.parse::<toml::Table>().is_err(),
            "package.json" => serde_json::from_str::<serde::de::IgnoredAny>(without_bom(text)).is_err(),
            _ => false,
        }
}

/// npm reads a `package.json` that starts with a byte-order mark.
fn without_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

/// The crypto library finding for one dependency, if the crypto table
/// knows it. A Go module matches a known module or one below it, and is
/// reported under the known module's name.
fn crypto_finding(path: &str, d: &Dependency) -> Option<Finding> {
    if d.ecosystem == "go" {
        let module = d.name.as_str();
        let name = KNOWN
            .iter()
            .filter(|k| k.ecosystem == "go")
            .find(|k| module == k.name || module.starts_with(&format!("{}/", k.name)))
            .map(|k| k.name)?;
        return finding(path, d.line, "go", name, d.version.as_deref());
    }
    finding(path, d.line, d.ecosystem, &d.name, d.version.as_deref())
}

fn crypto_findings(path: &str, deps: Vec<Dependency>) -> Vec<Finding> {
    deps.iter().filter_map(|d| crypto_finding(path, d)).collect()
}

pub fn scan_cargo_toml(path: &str, text: &str) -> Vec<Finding> {
    crypto_findings(path, cargo_deps(text))
}

pub fn scan_package_json(path: &str, text: &str) -> Vec<Finding> {
    crypto_findings(path, npm_deps(text))
}

pub fn scan_requirements(path: &str, text: &str) -> Vec<Finding> {
    crypto_findings(path, requirements_deps(text))
}

pub fn scan_pyproject(path: &str, text: &str) -> Vec<Finding> {
    crypto_findings(path, pyproject_deps(text))
}

pub fn scan_go_mod(path: &str, text: &str) -> Vec<Finding> {
    crypto_findings(path, go_mod_deps(text))
}

pub fn scan_jvm_build(path: &str, text: &str) -> Vec<Finding> {
    crypto_findings(path, jvm_deps(path, text))
}

/// Dispatch on manifest file name.
pub fn scan_manifest(file_name: &str, path: &str, text: &str) -> Option<Vec<Finding>> {
    dependencies(file_name, path, text).map(|deps| crypto_findings(path, deps))
}

/// The crypto table's entries as (ecosystem, name), for tests that keep the
/// AI package table apart from it.
#[doc(hidden)]
pub fn known_crypto_packages() -> impl Iterator<Item = (&'static str, &'static str)> {
    KNOWN.iter().map(|k| (k.ecosystem, k.name))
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
    fn a_manifest_that_does_not_parse_is_unreadable() {
        for (name, text) in [("package.json", "{bad"), ("Cargo.toml", "[dependencies\n"), ("pyproject.toml", "= 1\n")] {
            assert!(is_unreadable(name, text), "{name}");
            assert!(!is_unreadable(name, " \n"), "{name}");
        }
        for (name, text) in
            [("package.json", "\u{feff}{}"), ("Cargo.toml", "\u{feff}[dependencies]\n"), ("go.mod", "{bad"), ("x.json", "{bad")]
        {
            assert!(!is_unreadable(name, text), "{name}");
        }
        let f = scan_package_json("package.json", "\u{feff}{\"dependencies\": {\"ethers\": \"6\"}}");
        assert_eq!(names(&f), ["ethers"]);
    }

    #[test]
    fn python() {
        let f = scan_requirements("requirements.txt", "cryptography==43.0.1\n# comment\nliboqs_python>=0.10\nrequests\n");
        assert_eq!(names(&f), ["cryptography", "liboqs_python"]);
        let f = scan_pyproject("pyproject.toml", "[project]\ndependencies = [\"web3>=6\", \"numpy\"]\n");
        assert_eq!(names(&f), ["web3"]);
    }

    #[test]
    fn the_line_of_a_dependency_is_the_one_that_declares_it() {
        let lines = |name: &str, text: &str| {
            let deps = dependencies(name, name, text).unwrap();
            deps.into_iter().map(|d| (d.name, d.line.unwrap_or(0))).collect::<Vec<_>>()
        };
        let own = |v: &[(&str, usize)]| v.iter().map(|(n, l)| (n.to_string(), *l)).collect::<Vec<_>>();
        let cargo = "[package]\nname = \"rsa-tool\" # rsa\n[dependencies]\nrsa = \"0.9\"\n\"md-5\" = \"0.10\"\nsha1.workspace = true\n[dependencies.des]\nversion = \"0.8\"\n";
        assert_eq!(lines("Cargo.toml", cargo), own(&[("des", 7), ("md-5", 5), ("rsa", 4), ("sha1", 6)]));
        let npm = "{\"dependencies\": {\n\"a\": \"1\", \"elliptic\": \"6\",\n\"node-forge\": \"1\"}}";
        assert_eq!(lines("package.json", npm), own(&[("a", 2), ("elliptic", 2), ("node-forge", 3)]));
        let python = "[project]\ndependencies = [\n  \"web3>=6\",\n  'rsa; python_version < \"3\"',\n  \"ecdsa; x == \\\"3\\\"\"]\n[tool.poetry.dependencies]\npycrypto = \"2\"\n";
        assert_eq!(lines("pyproject.toml", python), own(&[("web3", 3), ("rsa", 4), ("ecdsa", 5), ("pycrypto", 7)]));
        let gradle = "// core\nimplementation 'org.web3j:core:4'\nimplementation 'org.web3j:core:5'\n";
        assert_eq!(lines("build.gradle", gradle), own(&[("org.web3j:core", 2), ("org.web3j:core", 3)]));
    }

    /// Each dependency was searched from the start of the file.
    #[test]
    fn a_manifest_of_many_dependencies_is_read_in_linear_time() {
        let many = |n: usize, one: &dyn Fn(usize) -> String| (0..n).map(one).collect::<String>();
        let run = |(name, text): &(&str, String)| {
            assert!(dependencies(name, name, text).is_some_and(|d| d.len() > 100));
        };
        type Make = Box<dyn Fn(usize) -> (&'static str, String)>;
        let forms: [Make; 5] = [
            Box::new(move |n| {
                ("package.json", format!("{{\"dependencies\": {{{}\n\"z\": \"1\"}}}}", many(n, &|i| format!("\n\"a{i}\": \"{i}\","))))
            }),
            Box::new(move |n| ("Cargo.toml", format!("[dependencies]\n{}", many(n, &|i| format!("a{i} = \"{i}\"\n"))))),
            Box::new(move |n| ("pyproject.toml", format!("[project]\ndependencies = [{}]", many(n, &|i| format!("\n'a{i}==1',"))))),
            Box::new(move |n| ("pyproject.toml", format!("[tool.poetry.dependencies]\n{}", many(n, &|i| format!("a{i} = \"{i}\"\n"))))),
            Box::new(move |n| ("build.gradle", many(n, &|i| format!("api 'g:a{i}:1'\n")))),
        ];
        for make in forms {
            crate::growth::assert_linear(make(1).0, 4_000, &make, run);
        }
    }

    /// V1-3: the evidence of a dependency says no more than its version.
    #[test]
    fn a_credential_in_the_address_of_a_dependency_is_masked_everywhere() {
        for name in ["key", "sig", "code", "auth", "t", "access", "token"] {
            let address = format!("https://h/x.tgz?{name}=lr01sunflower");
            let mut all = scan_package_json("package.json", &format!("{{\"dependencies\": {{\"crypto-js\": \"{address}\"}}}}"));
            all.extend(scan_cargo_toml("Cargo.toml", &format!("[dependencies]\nrsa = {{ version = \"{address}\" }}\n")));
            all.extend(scan_jvm_build("pom.xml", &format!("<dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>{address}</version></dependency>")));
            assert_eq!(all.len(), 3);
            for f in all {
                let shown = serde_json::to_string(&f).unwrap();
                assert!(!shown.contains("sunflower"), "{shown}");
                let AssetKind::Library(l) = &f.asset else { unreachable!() };
                assert_eq!(f.evidence, format!("{} {}", l.name, l.version.as_deref().unwrap()));
            }
        }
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
