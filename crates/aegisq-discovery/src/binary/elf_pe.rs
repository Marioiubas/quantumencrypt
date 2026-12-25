//! ELF and PE executables and libraries (workstream 07-02).
//!
//! What a binary links tells which cryptographic libraries it can call, and
//! often which public-key operations: `RSA_generate_key_ex` from
//! `libcrypto.so.3`, `BCryptGenerateKeyPair` from `bcrypt.dll`. This module
//! reads, with `object`, only:
//!
//! - the library list (ELF `DT_NEEDED`, the PE import and delay-load import
//!   tables), matched against the libraries in [`known_library`];
//! - the imported symbols (ELF undefined dynamic symbols, attributed to a
//!   library by their GNU symbol version or, without one, by name; PE
//!   import-table names), matched against the per-library rules in
//!   [`classify_symbol`];
//! - the bytes of the file, for PEM headers.
//!
//! A linked library becomes a `binary.linked-library` finding (a CBOM
//! library component) listing its imports whose algorithm is chosen at
//! runtime (`EVP_PKEY_keygen`, `BCryptGenerateKeyPair`); imports that name an
//! algorithm (`RSA_*`, `EVP_PKEY_CTX_set_rsa_keygen_bits`, `EC_KEY_*`) add a
//! `binary.imported-symbol` finding per algorithm. Both are library-level,
//! with low confidence and the note "linked, usage unknown": linking says a
//! call is possible, not that it is made, nor with which keys.
//!
//! A PEM header anywhere in the file goes through the PEM rules
//! (`material::read_pem_text`) like a PEM file: a private key as its header
//! line only (the body is never read, so it cannot be decoded or copied:
//! THREAT_MODEL T32), a certificate or public key as its block. Its evidence
//! names the section, if it is in one, and the file offset. The whole file is
//! searched, once, because the section table is only a claim: the loader does
//! not read it, a packed or stripped file has none, and a crafted one can
//! list the same bytes a thousand times or not at all.
//!
//! A zip archive at the end of the file (a JAR behind a launcher, a
//! self-extracting archive) is walked as a JAR. Other data after the last
//! part the headers name, a compressed section, and a dynamic table or dynamic
//! symbols that only the program headers lead to, or that the section headers
//! cut or give other names, are counted as not analysed.
//!
//! Bounds (THREAT_MODEL T31): a file is read up to
//! [`super::Limits::max_artefact_bytes`] (64 MiB; the 2 MiB text cap does not
//! apply, because the file never goes through the text rules); at most
//! [`MAX_IMPORTS`] library and symbol entries, [`MAX_LIBRARIES`] known
//! libraries and [`MAX_PEM_HEADERS`] PEM headers per file, and
//! [`MAX_PEM_BLOCK`] bytes per certificate block.
//! A file `object` cannot parse is a warning and stays a skipped binary;
//! malformed tables inside a parsed file are warnings, never panics.

use super::archive::{self, Claimed};
use super::{jar, ArtefactKind, Scanned, Session};
use crate::{material, ScanStats};
use aegisq_core::algorithm::{self as alg, Algorithm};
use aegisq_core::{AssetKind, Confidence, Finding, LibraryInfo, Location, Usage};
use object::read::{Import, ImportFlags};
use object::{Object, ObjectSection};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;

/// Whether an executable larger than the text size cap is read (see
/// [`super::ArtefactKind::reads_large_files`]): yes, up to
/// [`super::Limits::max_artefact_bytes`].
pub(crate) const READS_LARGE_FILES: bool = true;

/// Library and imported-symbol entries read per file.
pub const MAX_IMPORTS: usize = 200_000;
/// Cryptographic libraries kept per file. A real one links a handful; names
/// that differ only in a version can be made without end.
pub const MAX_LIBRARIES: usize = 256;
/// PEM headers reported per file.
pub const MAX_PEM_HEADERS: usize = 64;
/// Bytes from a certificate or public-key header to its END line.
pub const MAX_PEM_BLOCK: usize = 64 * 1024;
/// Imports named in one finding; the rest are counted.
pub const MAX_LISTED: usize = 32;
/// Longest library, symbol or section name kept; longer names are ignored.
const MAX_NAME: usize = 128;

/// The note on every library-level finding.
pub const LINKED_NOTE: &str =
    "linked, usage unknown: the binary imports this library; which algorithms and keys it uses at runtime is not determined";

pub const DETECTOR_LIBRARY: &str = "binary.linked-library";
pub const DETECTOR_SYMBOL: &str = "binary.imported-symbol";

/// A cryptographic library, by what its file name says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// OpenSSL (or LibreSSL, BoringSSL) libcrypto.
    OpenSsl,
    /// OpenSSL libssl.
    OpenSslTls,
    GnuTls,
    Nss,
    MbedTls,
    WolfSsl,
    Sodium,
    Gcrypt,
    Nettle,
    Botan,
    CryptoPp,
    /// liboqs (Open Quantum Safe): experimental.
    Oqs,
    /// Windows CNG primitives, `bcrypt.dll`.
    Cng,
    /// Windows CNG key storage, `ncrypt.dll`.
    NCrypt,
    /// Windows certificates and CryptoAPI messages, `crypt32.dll`.
    Crypt32,
    /// The legacy Windows CryptoAPI in `advapi32.dll`.
    CryptoApi,
}

impl Family {
    pub fn description(self) -> &'static str {
        match self {
            Family::OpenSsl => "OpenSSL libcrypto (dynamically linked)",
            Family::OpenSslTls => "OpenSSL libssl, TLS (dynamically linked)",
            Family::GnuTls => "GnuTLS (dynamically linked)",
            Family::Nss => "Mozilla NSS (dynamically linked)",
            Family::MbedTls => "Mbed TLS (dynamically linked)",
            Family::WolfSsl => "wolfSSL (dynamically linked)",
            Family::Sodium => "libsodium (dynamically linked)",
            Family::Gcrypt => "Libgcrypt (dynamically linked)",
            Family::Nettle => "Nettle (dynamically linked)",
            Family::Botan => "Botan (dynamically linked)",
            Family::CryptoPp => "Crypto++ (dynamically linked)",
            Family::Oqs => "liboqs, Open Quantum Safe (dynamically linked)",
            Family::Cng => "Windows CNG primitives (bcrypt.dll)",
            Family::NCrypt => "Windows CNG key storage (ncrypt.dll)",
            Family::Crypt32 => "Windows CryptoAPI certificates and messages (crypt32.dll)",
            Family::CryptoApi => "Windows legacy CryptoAPI (advapi32.dll)",
        }
    }

    /// Whether linking the library is reported without a cryptographic
    /// import. `advapi32.dll` is linked by nearly every Windows program, so
    /// it counts only with a CryptoAPI import.
    fn reported_when_linked(self) -> bool {
        self != Family::CryptoApi
    }

    fn experimental(self) -> bool {
        self == Family::Oqs
    }
}

/// A name from the file, kept only when it is short and made of characters
/// that library, symbol and section names use.
fn clean_name(raw: &[u8]) -> Option<&str> {
    let ok = !raw.is_empty() && raw.len() <= MAX_NAME && raw.iter().all(|&b| b.is_ascii_alphanumeric() || b"._-+@$?/\\".contains(&b));
    ok.then(|| std::str::from_utf8(raw).ok()).flatten()
}

/// The longest section name repeated in the evidence of a PEM header: with
/// it, the offset and the longest header, the evidence stays under its limit
/// and is never cut off inside the header.
const MAX_SECTION_NAME: usize = 48;

/// What the evidence calls a section.
fn section_label(raw: Option<&[u8]>) -> String {
    match raw.and_then(clean_name) {
        Some(n) if n.len() <= MAX_SECTION_NAME => n.to_string(),
        Some(_) => "(long name)".to_string(),
        None => "(unnamed)".to_string(),
    }
}

/// A version made of digits and dots (`3`, `1.1`, `1.0.2`); one of three
/// parts may end in letters, as OpenSSL's did (`1.0.2zg`).
fn dotted_version(v: &str) -> Option<String> {
    let number = v.trim_end_matches(|c: char| c.is_ascii_lowercase());
    let digits = number.bytes().all(|b| b.is_ascii_digit() || b == b'.') && number.bytes().next().is_some_and(|b| b.is_ascii_digit());
    let letters = match v.len() - number.len() {
        0 => true,
        n => n <= 2 && number.matches('.').count() == 2 && !number.ends_with('.'),
    };
    (digits && letters).then(|| v.to_string())
}

/// `stem` without the hash that the tools which put libraries into Python
/// wheels add (`libcrypto-d3570994.so.1.1`: auditwheel, delvewheel).
fn without_hash(stem: &str) -> &str {
    let hash = |h: &str| (8..=64).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_hexdigit());
    stem.rsplit_once('-').filter(|(_, h)| hash(h)).map_or(stem, |(stem, _)| stem)
}

/// The library family and the version its file name carries, for a library
/// an ELF (`libcrypto.so.3`) or PE (`libcrypto-3-x64.dll`, `bcrypt.dll`)
/// file links. `None` for any other library.
pub fn known_library(format: ArtefactKind, name: &str) -> Option<(Family, Option<String>)> {
    let base = name.rsplit(['/', '\\']).next()?.to_ascii_lowercase();
    match format {
        ArtefactKind::Elf => {
            let at = base.find(".so")?;
            let (stem, rest) = (without_hash(&base[..at]), &base[at + 3..]);
            let version = match rest {
                "" => None,
                _ => Some(dotted_version(rest.strip_prefix('.')?)?),
            };
            let family = match stem {
                "libcrypto" => Family::OpenSsl,
                "libssl" => Family::OpenSslTls,
                "libgnutls" => Family::GnuTls,
                "libnss3" | "libssl3" | "libsmime3" => Family::Nss,
                "libmbedcrypto" | "libmbedtls" | "libmbedx509" => Family::MbedTls,
                "libwolfssl" => Family::WolfSsl,
                "libsodium" => Family::Sodium,
                "libgcrypt" => Family::Gcrypt,
                "libnettle" | "libhogweed" => Family::Nettle,
                "libbotan-2" | "libbotan-3" => Family::Botan,
                "libcryptopp" | "libcrypto++" => Family::CryptoPp,
                "liboqs" => Family::Oqs,
                _ => return None,
            };
            Some((family, version))
        }
        ArtefactKind::Pe => {
            let stem = without_hash(base.strip_suffix(".dll")?);
            // OpenSSL 1.1 and 3 on Windows: libcrypto-3-x64.dll, libssl-1_1.dll.
            for (prefix, family) in [("libcrypto-", Family::OpenSsl), ("libssl-", Family::OpenSslTls)] {
                if let Some(rest) = stem.strip_prefix(prefix) {
                    let version = rest.split('-').next().unwrap_or_default().replace('_', ".");
                    return Some((family, Some(dotted_version(&version)?)));
                }
            }
            let family = match stem {
                "bcrypt" => Family::Cng,
                "ncrypt" => Family::NCrypt,
                "crypt32" => Family::Crypt32,
                "advapi32" => Family::CryptoApi,
                // OpenSSL 1.0.2 and earlier.
                "libeay32" | "libcrypto" => Family::OpenSsl,
                "ssleay32" | "libssl" => Family::OpenSslTls,
                "libgnutls-30" => Family::GnuTls,
                "nss3" => Family::Nss,
                "mbedcrypto" | "mbedtls" | "libmbedcrypto" => Family::MbedTls,
                "wolfssl" | "libwolfssl" => Family::WolfSsl,
                "libsodium" | "libsodium-23" | "libsodium-26" => Family::Sodium,
                "libgcrypt-20" => Family::Gcrypt,
                "botan" | "botan-3" => Family::Botan,
                "cryptopp" => Family::CryptoPp,
                "oqs" | "liboqs" => Family::Oqs,
                _ => return None,
            };
            Some((family, None))
        }
        _ => None,
    }
}

/// The algorithm a symbol's `_`-separated words name: `rsa`, `ec`/`ecc`/
/// `ecdsa`, `ecdh`, `dh`/`dhm` or `dsa`.
fn algorithm_word(name: &str) -> Option<Algorithm> {
    name.split('_').find_map(|w| match w.to_ascii_lowercase().as_str() {
        "rsa" => Some(alg::rsa(None)),
        "ec" | "ecc" | "ecdsa" => Some(alg::ecdsa(None)),
        "ecdh" => Some(alg::ecdh(None)),
        "dh" | "dhm" => Some(alg::dh(None)),
        "dsa" => Some(alg::dsa(None)),
        _ => None,
    })
}

fn has_prefix(name: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| name.starts_with(p))
}

/// What an import from a `family` library says. `None`: not a public-key or
/// legacy-algorithm call worth listing (`BN_new`, `RAND_bytes`,
/// `BCryptGenRandom`, `RegOpenKeyExW`). `Some(None)`: a cryptographic call
/// whose algorithm is chosen at runtime (`EVP_PKEY_keygen`,
/// `BCryptGenerateKeyPair`). `Some(Some(a))`: the name names `a`
/// (`RSA_generate_key_ex`, `EVP_PKEY_CTX_set_rsa_keygen_bits`, `MD5_Init`).
pub fn classify_symbol(family: Family, name: &str) -> Option<Option<Algorithm>> {
    let some = |a: Algorithm| Some(Some(a));
    match family {
        Family::OpenSsl => {
            if name.starts_with("EVP_PKEY") {
                return Some(algorithm_word(name));
            }
            if name == "EVP_RSA_gen" || name.starts_with("RSA_") {
                return some(alg::rsa(None));
            }
            if name == "EVP_EC_gen" || has_prefix(name, &["EC_", "ECDSA_"]) {
                return some(alg::ecdsa(None));
            }
            if name.starts_with("ECDH_") {
                return some(alg::ecdh(None));
            }
            if name.starts_with("DH_") {
                return some(alg::dh(None));
            }
            if name.starts_with("DSA_") {
                return some(alg::dsa(None));
            }
            if matches!(name, "EVP_md5" | "MD5") || name.starts_with("MD5_") {
                return some(alg::md5());
            }
            if matches!(name, "EVP_md4" | "MD4") || name.starts_with("MD4_") {
                return some(alg::md4());
            }
            if matches!(name, "EVP_sha1" | "SHA1") || name.starts_with("SHA1_") {
                return some(alg::sha1());
            }
            if has_prefix(name, &["EVP_des_ede3", "DES_ede3"]) {
                return some(alg::triple_des());
            }
            if has_prefix(name, &["EVP_des_", "DES_"]) {
                return some(alg::des());
            }
            if name == "RC4" || has_prefix(name, &["EVP_rc4", "RC4_"]) {
                return some(alg::rc4());
            }
            let public_key = [
                "EVP_DigestSign",
                "EVP_DigestVerify",
                "EVP_Sign",
                "EVP_Verify",
                "EVP_Seal",
                "EVP_Open",
                "EVP_KEM_",
                "EVP_SIGNATURE_",
                "EVP_ASYM_CIPHER_",
                "EVP_KEYMGMT_",
            ];
            has_prefix(name, &public_key).then_some(None)
        }
        Family::OpenSslTls => has_prefix(
            name,
            &[
                "SSL_CTX_new",
                "SSL_CTX_set1_groups",
                "SSL_CTX_set1_curves",
                "SSL_set1_groups",
                "SSL_set1_curves",
                "SSL_CTX_set_cipher_list",
                "SSL_CTX_set_ciphersuites",
                "SSL_CTX_use_PrivateKey",
                "SSL_CTX_use_certificate",
                "TLS_",
                "DTLS_",
            ],
        )
        .then_some(None),
        Family::GnuTls => has_prefix(
            name,
            &[
                "gnutls_privkey_",
                "gnutls_pubkey_",
                "gnutls_x509_privkey_",
                "gnutls_pk_",
                "gnutls_priority_set",
                "gnutls_certificate_set_x509_key",
            ],
        )
        .then(|| algorithm_word(name)),
        Family::MbedTls => {
            if name.starts_with("mbedtls_rsa_") {
                some(alg::rsa(None))
            } else if name.starts_with("mbedtls_ecdsa_") {
                some(alg::ecdsa(None))
            } else if name.starts_with("mbedtls_ecdh_") {
                some(alg::ecdh(None))
            } else if name.starts_with("mbedtls_dhm_") {
                some(alg::dh(None))
            } else {
                has_prefix(name, &["mbedtls_pk_", "mbedtls_ssl_conf_curves", "mbedtls_ssl_conf_groups"]).then_some(None)
            }
        }
        Family::WolfSsl => {
            if name == "wc_MakeRsaKey" || name.starts_with("wc_Rsa") {
                some(alg::rsa(None))
            } else if name.starts_with("wc_ecc_") {
                some(alg::ecdsa(None))
            } else if name.starts_with("wc_ed25519_") {
                some(alg::ed25519())
            } else if name.starts_with("wc_curve25519_") {
                some(alg::x25519())
            } else if name.starts_with("wc_Dh") {
                some(alg::dh(None))
            } else {
                has_prefix(name, &["wolfSSL_CTX_new", "wolfSSL_CTX_use_PrivateKey", "wolfSSL_CTX_set_groups"]).then_some(None)
            }
        }
        Family::Sodium => {
            if name.starts_with("crypto_sign") {
                some(alg::ed25519())
            } else if has_prefix(name, &["crypto_box", "crypto_kx_", "crypto_scalarmult"]) {
                some(alg::x25519())
            } else {
                None
            }
        }
        Family::Gcrypt => name.starts_with("gcry_pk_").then_some(None),
        Family::Nettle => {
            if name.starts_with("nettle_rsa_") {
                some(alg::rsa(None))
            } else if name.starts_with("nettle_ecdsa_") {
                some(alg::ecdsa(None))
            } else if name.starts_with("nettle_dsa_") {
                some(alg::dsa(None))
            } else if name.starts_with("nettle_ed25519_") {
                some(alg::ed25519())
            } else if name.starts_with("nettle_curve25519_") {
                some(alg::x25519())
            } else {
                None
            }
        }
        Family::Nss => has_prefix(
            name,
            &["SECKEY_", "PK11_GenerateKeyPair", "PK11_Sign", "PK11_Verify", "PK11_PubEncrypt", "PK11_PrivDecrypt", "PK11_PubDerive"],
        )
        .then_some(None),
        Family::Botan => has_prefix(name, &["botan_privkey_", "botan_pubkey_", "botan_pk_op_"]).then(|| algorithm_word(name)),
        // C++ names are mangled: the library is reported, its symbols are not read.
        Family::CryptoPp => None,
        Family::Oqs => has_prefix(name, &["OQS_KEM_", "OQS_SIG_"]).then_some(None),
        Family::Cng => (name.starts_with("BCrypt") && name != "BCryptGenRandom").then_some(None),
        Family::NCrypt => name.starts_with("NCrypt").then_some(None),
        Family::Crypt32 => has_prefix(name, &["Crypt", "Cert", "PFX"]).then_some(None),
        Family::CryptoApi => (name.starts_with("Crypt") && name != "CryptGenRandom").then_some(None),
    }
}

/// A cryptographic library the binary links, and what it imports from it.
struct Linked {
    name: String,
    family: Family,
    version: Option<String>,
    /// Imports whose algorithm is chosen at runtime.
    generic: BTreeSet<String>,
    /// Imports that name an algorithm, by algorithm id.
    by_algorithm: BTreeMap<String, (Algorithm, BTreeSet<String>)>,
    /// GNU symbol versions required from it (`OPENSSL_3.0.0`).
    symbol_versions: BTreeSet<String>,
    /// Some imports come through the PE delay-load import table.
    delay_loaded: bool,
}

/// The libraries of one file, in the order the file lists them.
struct Libraries {
    kind: ArtefactKind,
    order: Vec<String>,
    by_key: BTreeMap<String, Linked>,
    /// The first library of each family, in the file's order: the only ones
    /// an import that names no library can go to.
    first_of_family: Vec<(Family, String)>,
    /// A library past [`MAX_LIBRARIES`] was left out.
    capped: bool,
}

impl Libraries {
    fn new(kind: ArtefactKind) -> Self {
        Libraries { kind, order: Vec::new(), by_key: BTreeMap::new(), first_of_family: Vec::new(), capped: false }
    }

    /// Record a linked library; returns its key when it is a known one.
    fn link(&mut self, raw: &[u8]) -> Option<String> {
        let name = clean_name(raw)?;
        let (family, version) = known_library(self.kind, name)?;
        // Windows resolves DLL names without regard to case.
        let name = if self.kind == ArtefactKind::Pe { name.to_ascii_lowercase() } else { name.to_string() };
        if !self.by_key.contains_key(&name) {
            if self.order.len() >= MAX_LIBRARIES {
                self.capped = true;
                return None;
            }
            self.order.push(name.clone());
            if !self.first_of_family.iter().any(|(f, _)| *f == family) {
                self.first_of_family.push((family, name.clone()));
            }
            let linked = Linked {
                name: name.clone(),
                family,
                version,
                generic: BTreeSet::new(),
                by_algorithm: BTreeMap::new(),
                symbol_versions: BTreeSet::new(),
                delay_loaded: false,
            };
            self.by_key.insert(name.clone(), linked);
        }
        Some(name)
    }

    /// Record an imported symbol against its library.
    fn import(&mut self, import: &Import<'_>) {
        let Some(symbol) = import.name().into_name().and_then(clean_name) else {
            // An import by ordinal still links its library.
            self.link(import.library());
            return;
        };
        let key = if import.library().is_empty() {
            // ELF without symbol versions: the first linked library whose
            // rules know the name.
            self.first_of_family.iter().find(|(f, _)| classify_symbol(*f, symbol).is_some()).map(|(_, k)| k.clone())
        } else {
            self.link(import.library())
        };
        let Some(lib) = key.and_then(|k| self.by_key.get_mut(&k)) else { return };
        match import.flags() {
            ImportFlags::Elf { version: Some(v), .. } => {
                if let Some(v) = clean_name(v) {
                    lib.symbol_versions.insert(v.to_string());
                }
            }
            ImportFlags::Pe { delay: true } => lib.delay_loaded = true,
            _ => {}
        }
        match classify_symbol(lib.family, symbol) {
            Some(Some(a)) => {
                lib.by_algorithm.entry(a.id()).or_insert_with(|| (a, BTreeSet::new())).1.insert(symbol.to_string());
            }
            Some(None) => {
                lib.generic.insert(symbol.to_string());
            }
            None => {}
        }
    }

    fn into_findings(self, rel_path: &str) -> Vec<Finding> {
        let Libraries { kind, order, mut by_key, .. } = self;
        let mut out = Vec::new();
        for key in order {
            let Some(lib) = by_key.remove(&key) else { continue };
            if !lib.family.reported_when_linked() && lib.generic.is_empty() && lib.by_algorithm.is_empty() {
                continue;
            }
            let info = LibraryInfo {
                ecosystem: kind.label().into(),
                name: lib.name.clone(),
                version: lib.version.clone(),
                purl: None,
                description: lib.family.description().into(),
                experimental: lib.family.experimental(),
            };
            let at = || Location { path: rel_path.into(), line: None };
            let how = match kind {
                ArtefactKind::Elf => "DT_NEEDED",
                _ if lib.delay_loaded => "delay-load import table",
                _ => "import table",
            };
            let evidence = match lib.generic.is_empty() {
                true => format!("{} ({how})", lib.name),
                false => format!("{}: {}", lib.name, listing(&lib.generic)),
            };
            let mut f = Finding::new(AssetKind::Library(info.clone()), None, Usage::Unknown, at(), DETECTOR_LIBRARY)
                .with_evidence(&evidence)
                .with_confidence(Confidence::Low)
                .with_note(LINKED_NOTE)
                .with_note(format!("linked through the {how}"));
            if !lib.generic.is_empty() {
                f = f.with_note(format!("imports: {}", listing(&lib.generic)));
            }
            if !lib.symbol_versions.is_empty() {
                f = f.with_note(format!("symbol versions required: {}", listing(&lib.symbol_versions)));
            }
            if lib.family.experimental() {
                f = f.with_note("upstream advises against relying on it to protect production data");
            }
            out.push(f);
            for (algorithm, symbols) in lib.by_algorithm.into_values() {
                out.push(
                    Finding::new(AssetKind::Library(info.clone()), Some(algorithm), Usage::Unknown, at(), DETECTOR_SYMBOL)
                        .with_evidence(&format!("{}: {}", lib.name, listing(&symbols)))
                        .with_confidence(Confidence::Low)
                        .with_note(LINKED_NOTE)
                        .with_note(format!("imports: {}", listing(&symbols))),
                );
            }
        }
        out
    }
}

/// At most [`MAX_LISTED`] names, then how many more.
fn listing(names: &BTreeSet<String>) -> String {
    let shown: Vec<&str> = names.iter().take(MAX_LISTED).map(String::as_str).collect();
    match names.len().saturating_sub(MAX_LISTED) {
        0 => shown.join(", "),
        more => format!("{} and {more} more", shown.join(", ")),
    }
}

/// Read the library list and the imports of `file`, at most `max_imports`
/// entries together.
fn read_imports(file: &object::File<'_>, libs: &mut Libraries, rel_path: &str, session: &mut Session, max_imports: usize) {
    let mut left = max_imports;
    let mut malformed = 0usize;
    let mut capped = false;
    match file.import_libraries() {
        Ok(entries) => {
            for entry in entries {
                if left == 0 {
                    capped = true;
                    break;
                }
                left -= 1;
                match entry {
                    Ok(lib) => {
                        libs.link(lib.name());
                    }
                    Err(_) => malformed += 1,
                }
            }
        }
        // `object`'s own text may quote the file, so it is not repeated.
        Err(_) => session.not_analysed(rel_path, 1, "could not read the linked library list"),
    }
    match file.imports() {
        Ok(entries) => {
            for entry in entries {
                if left == 0 {
                    capped = true;
                    break;
                }
                left -= 1;
                match entry {
                    Ok(import) => libs.import(&import),
                    Err(_) => malformed += 1,
                }
            }
        }
        Err(_) => session.not_analysed(rel_path, 1, "could not read the imported symbols"),
    }
    if malformed > 0 {
        session.not_analysed(rel_path, malformed, format_args!("{malformed} malformed library or import entries skipped"));
    }
    if capped {
        session.not_analysed(rel_path, 1, format_args!("stopped after {max_imports} library and import entries"));
    }
    if libs.capped {
        session.not_analysed(rel_path, 1, format_args!("stopped after {MAX_LIBRARIES} cryptographic libraries"));
    }
}

/// The label of a PEM header whose `-----BEGIN ` ends just before `rest`:
/// capital letters, digits and single spaces, then `-----`.
fn pem_label(rest: &[u8]) -> Option<&str> {
    let end = rest.iter().take(65).position(|&b| b == b'-')?;
    let label = &rest[..end];
    let ok = !label.is_empty()
        && rest[end..].starts_with(b"-----")
        && label.iter().all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
        && !label.starts_with(b" ")
        && !label.ends_with(b" ");
    ok.then(|| std::str::from_utf8(label).ok()).flatten()
}

/// `-----BEGIN ` and the END lines of the blocks read here. (A regular
/// expression of plain text is searched for as fast as memory is read.)
static MARKS: LazyLock<[regex::bytes::Regex; 4]> = LazyLock::new(|| {
    ["-----BEGIN ", "-----END CERTIFICATE-----", "-----END PUBLIC KEY-----", "-----END RSA PUBLIC KEY-----"]
        .map(|mark| regex::bytes::Regex::new(mark).expect("plain text"))
});

/// The end of the next END line of each kind, searched forward once however
/// many headers have none: `bytes[..searched]` holds no other.
#[derive(Default)]
struct Ends([Option<usize>; 3], [usize; 3]);

impl Ends {
    /// The end of the first END line for `label` after `start`.
    fn after(&mut self, bytes: &[u8], start: usize, label: &str) -> Option<usize> {
        let kind = match label {
            "CERTIFICATE" => 0,
            "PUBLIC KEY" => 1,
            "RSA PUBLIC KEY" => 2,
            _ => return None,
        };
        let (found, searched) = (&mut self.0[kind], &mut self.1[kind]);
        if found.is_none_or(|end| end <= start) && *searched < bytes.len() {
            let from = start.max(*searched);
            *found = MARKS[kind + 1].find_at(bytes, from).map(|m| m.end());
            *searched = found.unwrap_or(bytes.len());
        }
        found.filter(|&end| end > start)
    }
}

/// PEM headers in the binary file `bytes` from the offset `from` on, through
/// the PEM rules; at most `max_headers`. `place` names where an offset is, and
/// `skip` says which headers another reader finds.
fn pem_findings(
    place: &dyn Fn(u64) -> Option<String>,
    skip: &dyn Fn(&Range<usize>) -> bool,
    from: usize,
    bytes: &[u8],
    rel_path: &str,
    session: &mut Session,
    max_headers: usize,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let (mut seen, mut from) = (0usize, from);
    let mut ends = Ends::default();
    while let Some(begin) = MARKS[0].find_at(bytes, from) {
        let start = begin.start();
        from = begin.end();
        let Some(label) = pem_label(&bytes[from..]) else { continue };
        let header = format!("-----BEGIN {label}-----");
        if skip(&(start..start + header.len())) {
            continue;
        }
        // The header line alone for a private key (its body is never read),
        // the whole block for a certificate or public key, nothing for others.
        let text = if label.ends_with("PRIVATE KEY") {
            Some(header.as_str())
        } else {
            let end = ends.after(bytes, start, label).filter(|end| end - start <= MAX_PEM_BLOCK);
            end.and_then(|end| std::str::from_utf8(&bytes[start..end]).ok())
        };
        let Some(text) = text else { continue };
        if seen == max_headers {
            session.not_analysed(rel_path, 1, format_args!("stopped after {max_headers} PEM headers"));
            return out;
        }
        seen += 1;
        let place = place(start as u64).map(|name| name + " ").unwrap_or_default();
        let read = material::read_pem_text(rel_path, text, session.now);
        // A header alone is a constant of a program that writes PEM; a block
        // with data that does not decode is a key or certificate not read.
        if read.unread_data > 0 {
            session.not_analysed(
                rel_path,
                read.unread_data,
                format_args!("a PEM block at offset 0x{start:x} is not readable: not analysed"),
            );
        }
        for mut f in read.findings {
            f.location.line = None;
            let evidence = format!("{place}at offset 0x{start:x}: {}", f.evidence);
            out.push(f.with_evidence(&evidence));
        }
    }
    out
}

/// PEM headers in a binary file of a format that is not read otherwise.
pub(crate) fn pem_in_binary(rel_path: &str, bytes: &[u8], session: &mut Session) -> Vec<Finding> {
    pem_in_parts(rel_path, bytes, 0, &|_| false, session)
}

/// [`pem_in_binary`] from the offset `from` on, without the headers at places
/// that `skip` names, which are read as something else.
pub(crate) fn pem_in_parts(
    rel_path: &str,
    bytes: &[u8],
    from: usize,
    skip: &dyn Fn(&Range<usize>) -> bool,
    session: &mut Session,
) -> Vec<Finding> {
    pem_findings(&|_| None, skip, from, bytes, rel_path, session, MAX_PEM_HEADERS)
}

/// An unsigned integer of `size` bytes at `at`.
fn uint(b: &[u8], at: u64, size: usize, big_endian: bool) -> Option<u64> {
    let at = usize::try_from(at).ok()?;
    let b = b.get(at..at.checked_add(size)?)?;
    let add = |n: u64, x: &u8| (n << 8) | u64::from(*x);
    Some(if big_endian { b.iter().fold(0, add) } else { b.iter().rev().fold(0, add) })
}

/// What an ELF file's header tables say, read apart from `object`: it finds
/// the symbols through the section headers, which the loader does not read, so
/// that a crafted table there can leave some out.
#[derive(Default)]
struct ElfTables {
    /// The section headers do not give the dynamic table that the program
    /// headers give and the loader uses: another place, fewer bytes of it, or
    /// other names for its libraries.
    dynamic_differs: bool,
    /// The dynamic symbols that the section headers list are not all of those
    /// that the loaded dynamic table has.
    symbols_missing: bool,
    /// Allocated sections stored compressed.
    compressed: usize,
    /// The end of the two header tables.
    end: u64,
}

fn elf_tables(b: &[u8]) -> Option<ElfTables> {
    let (wide, big) = (*b.get(4)? == 2, *b.get(5)? == 2);
    let word = if wide { 8 } else { 4 };
    let int = |at: u64, size: usize| uint(b, at, size, big);
    let at = |wide_at: u64, narrow_at: u64| if wide { wide_at } else { narrow_at };
    let (phoff, shoff) = (int(at(32, 28), word)?, int(at(40, 32), word)?);
    let (phentsize, phnum) = (int(at(54, 42), 2)?, int(at(56, 44), 2)?);
    let (shentsize, mut shnum) = (int(at(58, 46), 2)?, int(at(60, 48), 2)?);
    if shnum == 0 && shoff > 0 {
        // More than 65,279 sections: the count is in the first one's size.
        shnum = int(shoff.checked_add(at(32, 20))?, word).unwrap_or(0);
    }
    // The parts of the file that are loaded: address, offset and size.
    let mut loaded: Vec<(u64, u64, u64)> = Vec::new();
    let (mut loaded_dynamic, mut dynamic_size, mut section_dynamic) = (None, 0, None);
    // What the section headers say of the dynamic table: its size, and where
    // its names are and how many bytes of them.
    let (mut listed, mut listed_names) = (0, (0, 0));
    let mut t = ElfTables { end: phoff.saturating_add(phentsize * phnum), ..ElfTables::default() };
    for i in 0..phnum {
        let h = phoff.saturating_add(i * phentsize);
        let size = int(h.saturating_add(at(32, 16)), word).unwrap_or(0);
        let offset = int(h.saturating_add(at(8, 4)), word);
        match int(h, 4) {
            Some(1) => loaded.extend(int(h.saturating_add(at(16, 8)), word).zip(offset).map(|(address, offset)| (address, offset, size))),
            Some(2) if size > 0 => (loaded_dynamic, dynamic_size) = (offset, size),
            _ => {}
        }
    }
    let mut symbols: Option<(u64, u64, u64)> = None;
    if shoff > 0 && shentsize > 0 {
        t.end = t.end.max(shoff.saturating_add(shentsize.saturating_mul(shnum)));
        let field = |h: u64, wide_at, narrow_at, size| int(h.saturating_add(at(wide_at, narrow_at)), size).unwrap_or(0);
        // Offset and size of the section that the one at `h` links to.
        let linked = |h: u64| {
            let names = shoff.saturating_add(field(h, 40, 24, 4).saturating_mul(shentsize));
            (field(names, 24, 16, word), field(names, 32, 20, word))
        };
        // The table lies in the file, so its length bounds the loop.
        for i in 0..shnum.min(b.len() as u64 / shentsize) {
            let h = shoff.saturating_add(i * shentsize);
            let Some(kind) = int(h.saturating_add(4), 4) else { break };
            // As `object` does, the first section of a type is the one.
            if kind == 6 && section_dynamic.is_none() {
                section_dynamic = int(h.saturating_add(at(24, 16)), word);
                (listed, listed_names) = (field(h, 32, 20, word), linked(h));
            }
            if kind == 11 && symbols.is_none() {
                symbols = Some((field(h, 24, 16, word), field(h, 32, 20, word), linked(h).0));
            }
            // SHF_ALLOC and SHF_COMPRESSED.
            let flags = int(h.saturating_add(8), word).unwrap_or(0);
            t.compressed += usize::from(flags & 0x802 == 0x802);
        }
    }
    if let Some(dynamic) = loaded_dynamic {
        let in_file = |address: u64| {
            let part = loaded.iter().find(|(start, _, size)| address >= *start && address - start < *size);
            part.map(|(start, offset, _)| offset.saturating_add(address - start))
        };
        // MIPS keeps the symbol of a 64-bit relocation in the first half.
        let mips = int(18, 2) == Some(8);
        let tags = dynamic_tags(&int, word, dynamic..dynamic.saturating_add(dynamic_size));
        // The loader takes the names of the libraries from where these say.
        let names = tags.get(&5).and_then(|&address| in_file(address));
        let names_short = tags.get(&10).is_some_and(|&size| listed_names.1 < size);
        t.dynamic_differs =
            section_dynamic != Some(dynamic) || listed < dynamic_size || names.is_some_and(|at| at != listed_names.0) || names_short;
        if let Some((table, names, count)) = loaded_symbols(&int, word, mips, &tags, &in_file) {
            let (section, size, section_names) = symbols.unwrap_or_default();
            t.symbols_missing = section != table || section_names != names || size / at(24, 16) < count;
        }
    }
    Some(t)
}

/// The entries of the dynamic table at `dynamic` that are used here, by tag.
fn dynamic_tags(int: &dyn Fn(u64, usize) -> Option<u64>, word: usize, dynamic: Range<u64>) -> BTreeMap<u64, u64> {
    let mut tags: BTreeMap<u64, u64> = BTreeMap::new();
    let mut at = dynamic.start;
    while at < dynamic.end {
        let tag = int(at, word).filter(|&tag| tag != 0);
        let Some((tag, value)) = tag.zip(int(at + word as u64, word)) else { break };
        if tag <= 23 || tag == 0x6fff_fef5 {
            tags.insert(tag, value);
        }
        at += 2 * word as u64;
    }
    tags
}

/// Where the symbols of the dynamic table with these `tags` are and where
/// their names, and how many there are at least. Nothing gives the number: the
/// hash tables of the exported symbols and the relocations refer to them by
/// index.
fn loaded_symbols(
    int: &dyn Fn(u64, usize) -> Option<u64>,
    word: usize,
    mips: bool,
    tags: &BTreeMap<u64, u64>,
    in_file: &dyn Fn(u64) -> Option<u64>,
) -> Option<(u64, u64, u64)> {
    let wide = word == 8;
    let place = |tag: u64| tags.get(&tag).and_then(|&address| in_file(address));
    let (table, names) = (place(6)?, place(5)?);
    let mut count = 0;
    // DT_HASH: the number of its chains is that of the symbols.
    if let Some(hash) = place(4) {
        count = int(hash.saturating_add(4), 4).unwrap_or(0);
    }
    // DT_GNU_HASH: the last chain ends at the last symbol.
    if let Some(hash) = place(0x6fff_fef5) {
        let field = |i: u64| int(hash.saturating_add(4 * i), 4).unwrap_or(0);
        let (buckets, first, bloom) = (field(0), field(1), field(2));
        let start = hash.saturating_add(16).saturating_add(bloom * word as u64);
        // Reading stops at the end of the file, which bounds both loops.
        let last = (0..buckets).map_while(|i| int(start.saturating_add(4 * i), 4)).max().unwrap_or(0);
        if last >= first && last > 0 {
            let chains = start.saturating_add(4 * buckets);
            let end =
                (last - first..).map_while(|i| int(chains.saturating_add(4 * i), 4).map(|hash| (i, hash))).find(|(_, hash)| hash & 1 == 1);
            count = count.max(end.map_or(last, |(i, _)| first + i) + 1);
        }
    }
    // DT_RELA, DT_REL and DT_JMPREL, whose kind DT_PLTREL names.
    let jump_rela = tags.get(&20) == Some(&7);
    for (tag, size, rela) in [(7, 8, true), (17, 18, false), (23, 2, jump_rela)] {
        let (Some(start), Some(&size)) = (place(tag), tags.get(&size)) else { continue };
        let entry = word as u64 * if rela { 3 } else { 2 };
        let symbol = |i: u64| {
            let info = int(start.saturating_add(i * entry + word as u64), if mips && wide { 4 } else { word })?;
            Some(if !wide {
                info >> 8
            } else if mips {
                info
            } else {
                info >> 32
            })
        };
        count = count.max((0..size / entry).map_while(symbol).max().map_or(0, |last| last + 1));
    }
    Some((table, names, count))
}

/// The end of what a PE file's headers name outside its sections: the COFF
/// symbols with their string table, and the certificates of its signature.
fn pe_end(b: &[u8]) -> Option<u64> {
    let int = |at: u64, size: usize| uint(b, at, size, false);
    let coff = int(0x3c, 4)? + 4;
    let mut end = 0;
    let (symbols, count) = (int(coff + 8, 4)?, int(coff + 12, 4)?);
    if symbols > 0 {
        let strings = symbols + 18 * count;
        end = strings + int(strings, 4).unwrap_or(0);
    }
    let optional = coff + 20;
    let directories = optional + if int(optional, 2)? == 0x20b { 112 } else { 96 };
    if int(directories - 4, 4)? > 4 {
        end = end.max(int(directories + 32, 4)? + int(directories + 36, 4)?);
    }
    Some(end)
}

/// The data after the last part of the file that its headers name.
fn overlay(kind: ArtefactKind, file: &object::File<'_>, bytes: &[u8], tables_end: u64) -> Range<usize> {
    use object::ObjectSegment;
    let sections = file.sections().filter_map(|s| s.file_range());
    let ends = sections.chain(file.segments().map(|s| s.file_range())).map(|(at, size)| at.saturating_add(size));
    let end = ends.max().unwrap_or(0).max(tables_end).max(if kind == ArtefactKind::Pe { pe_end(bytes).unwrap_or(0) } else { 0 });
    usize::try_from(end).map_or(bytes.len(), |end| end.min(bytes.len()))..bytes.len()
}

/// Scan an ELF or PE file (`kind` says which), and a zip archive appended to
/// it. `None`: not handled (too large, or not a file `object` can parse; both
/// are warnings).
pub(crate) fn scan(kind: ArtefactKind, rel_path: &str, bytes: &[u8], stats: &mut ScanStats, session: &mut Session) -> Option<Scanned> {
    let (mut own, rest) = scan_with(kind, rel_path, bytes, session, MAX_IMPORTS, MAX_PEM_HEADERS)?;
    if archive::holds_zip(bytes) {
        let claimed = Claimed { end: rest.start, searched: true };
        if let Some(appended) = jar::scan_behind(rel_path, bytes, claimed, stats, session) {
            session.keep(&mut own.findings, appended.findings);
        }
    } else if bytes[rest.clone()].iter().any(|&b| b != 0) {
        let what = if kind == ArtefactKind::Elf { "ELF" } else { "PE" };
        session.not_analysed(
            rel_path,
            1,
            format_args!("{} bytes after the end of the {what} file were searched for PEM headers only", rest.len()),
        );
    }
    Some(own)
}

/// What the executable itself says, and the part of the file after its end.
fn scan_with(
    kind: ArtefactKind,
    rel_path: &str,
    bytes: &[u8],
    session: &mut Session,
    max_imports: usize,
    max_headers: usize,
) -> Option<(Scanned, Range<usize>)> {
    if let Err(e) = session.budget.check_artefact(bytes.len() as u64) {
        session.not_analysed(rel_path, 1, e);
        return None;
    }
    let what = if kind == ArtefactKind::Elf { "ELF" } else { "PE" };
    let file = match object::File::parse(bytes) {
        Ok(file) => file,
        Err(_) => {
            session.not_analysed(rel_path, 1, format_args!("not a readable {what} file; skipped"));
            return None;
        }
    };
    let mut libs = Libraries::new(kind);
    read_imports(&file, &mut libs, rel_path, session, max_imports);
    let mut findings = libs.into_findings(rel_path);
    // By start, so that an offset is looked up without walking them all.
    let mut sections: Vec<_> = file.sections().filter_map(|s| s.file_range().map(|range| (range, s.index()))).collect();
    sections.sort_unstable_by_key(|(range, _)| *range);
    let place = |offset: u64| {
        let nearest = sections[..sections.partition_point(|((at, _), _)| *at <= offset)].last();
        let nearest = nearest.filter(|((at, size), _)| offset - at < *size);
        let section = nearest.and_then(|(_, index)| file.section_by_index(*index).ok());
        Some(section.map_or_else(|| "(no section)".to_string(), |s| section_label(s.name_bytes().ok())))
    };
    findings.extend(pem_findings(&place, &|_| false, 0, bytes, rel_path, session, max_headers));
    let tables = if kind == ArtefactKind::Elf { elf_tables(bytes).unwrap_or_default() } else { ElfTables::default() };
    if tables.dynamic_differs {
        session.not_analysed(
            rel_path,
            1,
            "the section headers do not list the dynamic table that is loaded: linked libraries may be missing",
        );
    }
    if tables.symbols_missing {
        session.not_analysed(
            rel_path,
            1,
            "the section headers do not list all symbols of the dynamic table that is loaded: some were not read",
        );
    }
    if tables.compressed > 0 {
        session.not_analysed(rel_path, tables.compressed, format_args!("{} compressed sections were not read", tables.compressed));
    }
    let rest = overlay(kind, &file, bytes, tables.end);
    Some((Scanned { kind: kind.label(), findings }, rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::Limits;
    use aegisq_core::KeyMaterialKind;
    use time::OffsetDateTime;

    const ELF: &[u8] = include_bytes!("../../../../examples/artefacts/bin/openssl-keygen");
    const ELF_PLAIN: &[u8] = include_bytes!("../../../../examples/artefacts/bin/plain");
    const PE: &[u8] = include_bytes!("../../../../examples/artefacts/bin/cng-keygen.exe");
    const PE_PLAIN: &[u8] = include_bytes!("../../../../examples/artefacts/bin/plain.exe");
    /// TEST ONLY filler after the private-key headers of the fixtures.
    const BODIES: [&str; 3] = [
        "AEGISQTESTONLY0fakeBODY1line1notAkey2AEGISQTESTONLY0fakeBODY1line1",
        "AEGISQTESTONLY0fakeBODY1line2notAkey2AEGISQTESTONLY0fakeBODY1line2",
        "AEGISQTESTONLY0fakePEbody1line1notAkey2AEGISQTESTONLY0fakePEbody",
    ];

    fn session() -> Session {
        Session::new(OffsetDateTime::UNIX_EPOCH, false, Limits::default())
    }

    fn run(kind: ArtefactKind, bytes: &[u8]) -> (Option<Scanned>, Vec<String>) {
        let mut s = session();
        let found = scan(kind, "bin", bytes, &mut ScanStats::default(), &mut s);
        (found, s.warnings)
    }

    /// (detector, library or asset name, algorithm) per finding.
    fn summary(findings: &[Finding]) -> Vec<(String, String, String)> {
        findings.iter().map(|f| (f.detector.clone(), f.name(), f.algorithm.as_ref().map(|a| a.name.clone()).unwrap_or_default())).collect()
    }

    fn owned(rows: &[(&str, &str, &str)]) -> Vec<(String, String, String)> {
        rows.iter().map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string())).collect()
    }

    /// The same limit as for a long key label (material.rs): a long section
    /// name must not push the end of the header out of the evidence.
    #[test]
    fn the_longest_section_name_and_label_fit_in_the_evidence() {
        assert_eq!(section_label(Some(b".rodata")), ".rodata");
        assert_eq!(section_label(Some(&[b'a'; MAX_SECTION_NAME + 1])), "(long name)");
        assert_eq!(section_label(Some(b"\x1b[2J")), "(unnamed)");
        assert_eq!(section_label(None), "(unnamed)");
        let name = section_label(Some(&[b'a'; MAX_SECTION_NAME]));
        let label = format!("{} PRIVATE KEY", "A".repeat(64 - " PRIVATE KEY".len()));
        assert_eq!(pem_label(format!("{label}-----").as_bytes()), Some(label.as_str()), "the longest label read");
        let header = format!("-----BEGIN {label}-----");
        let evidence = format!("{name} at offset 0x{:x}: {header}", u64::MAX);
        assert_eq!(aegisq_core::finding::redact(&evidence), evidence);
    }

    /// The loader does not read the section headers: a symbol table that they
    /// cut short, or put elsewhere, is still used in full.
    #[test]
    fn symbols_that_only_the_loader_finds_are_counted() {
        let missing = |bytes: &[u8]| elf_tables(bytes).unwrap().symbols_missing;
        let field = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) as usize;
        let shoff = field(ELF, 40);
        let header = (0..).map(|i| shoff + 64 * i).find(|&h| ELF[h + 4] == 11).unwrap();
        for bytes in [ELF, ELF_PLAIN] {
            assert!(!missing(bytes));
        }
        // sh_size, sh_offset and sh_link; one symbol less is enough.
        let size = field(ELF, header + 32);
        for (at, value) in [(32, 24), (32, size - 24), (24, field(ELF, header + 24) + 24), (40, 0)] {
            let mut cut = ELF.to_vec();
            cut[header + at] = value as u8;
            cut[header + at + 1] = (value >> 8) as u8;
            assert!(missing(&cut), "{at} {value}");
            let (_, warnings) = run(ArtefactKind::Elf, &cut);
            assert!(warnings.iter().any(|w| w.contains("do not list all symbols")), "{warnings:?}");
        }
    }

    /// The section header of the dynamic table with a size of 0, one entry
    /// less, or a link to other names: the program runs, and `object` does not
    /// give its libraries, or gives them under other names.
    #[test]
    fn a_dynamic_table_that_the_section_headers_cut_is_counted() {
        let differs = |bytes: &[u8]| elf_tables(bytes).unwrap().dynamic_differs;
        let field = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) as usize;
        let header = |kind: u8| (0..).map(|i| field(ELF, 40) + 64 * i).find(|&h| ELF[h + 4] == kind).unwrap();
        assert!(!differs(ELF) && !differs(ELF_PLAIN));
        let (dynamic, symbols) = (header(6), header(11));
        let names = field(ELF, 40) + 64 * usize::from(ELF[symbols + 40]);
        let size = field(ELF, dynamic + 32);
        let short = field(ELF, names + 32) - 1;
        for (at, value) in [(dynamic + 32, 0), (dynamic + 32, size - 16), (dynamic + 40, 0), (names + 32, short)] {
            let mut cut = ELF.to_vec();
            cut[at] = value as u8;
            cut[at + 1] = (value >> 8) as u8;
            assert!(differs(&cut), "{at} {value}");
            let (_, warnings) = run(ArtefactKind::Elf, &cut);
            assert!(warnings.iter().any(|w| w.contains("do not list the dynamic table")), "{warnings:?}");
        }
    }

    #[test]
    fn library_names_map_to_families_and_versions() {
        use ArtefactKind::{Elf, Pe};
        let cases = [
            (Elf, "libcrypto.so.3", Some((Family::OpenSsl, Some("3")))),
            (Elf, "libcrypto.so.1.1", Some((Family::OpenSsl, Some("1.1")))),
            (Elf, "/usr/lib/libssl.so.1.0.0", Some((Family::OpenSslTls, Some("1.0.0")))),
            (Elf, "libcrypto.so", Some((Family::OpenSsl, None))),
            (Elf, "libgnutls.so.30", Some((Family::GnuTls, Some("30")))),
            (Elf, "libsodium.so.23", Some((Family::Sodium, Some("23")))),
            (Elf, "libhogweed.so.6", Some((Family::Nettle, Some("6")))),
            (Elf, "liboqs.so.5", Some((Family::Oqs, Some("5")))),
            (Elf, "libcrypto.so.1.0.2zg", Some((Family::OpenSsl, Some("1.0.2zg")))),
            // Renamed by the tools that put them into Python wheels.
            (Elf, "libcrypto-d3570994.so.1.1", Some((Family::OpenSsl, Some("1.1")))),
            (Elf, "libbotan-3-0a1b2c3d.so.3", Some((Family::Botan, Some("3")))),
            (Pe, "libcrypto-3-x64-0123456789abcdef0123456789abcdef.dll", Some((Family::OpenSsl, Some("3")))),
            (Pe, "libsodium-0123456789abcdef0123456789abcdef.dll", Some((Family::Sodium, None))),
            (Pe, "libcrypto-3-x64.dll", Some((Family::OpenSsl, Some("3")))),
            (Pe, "LIBSSL-1_1-X64.DLL", Some((Family::OpenSslTls, Some("1.1")))),
            (Pe, "LIBEAY32.dll", Some((Family::OpenSsl, None))),
            (Pe, "BCRYPT.dll", Some((Family::Cng, None))),
            (Pe, "ncrypt.dll", Some((Family::NCrypt, None))),
            (Pe, "CRYPT32.dll", Some((Family::Crypt32, None))),
            (Pe, "ADVAPI32.dll", Some((Family::CryptoApi, None))),
            // Not crypto libraries, or not this format's names.
            (Elf, "libc.so.6", None),
            (Elf, "libcrypt.so.1", None),
            (Elf, "libcrypto.sox", None),
            (Elf, "libcrypto.so.3x", None),
            (Elf, "libcrypto-utils.so.1", None),
            (Elf, "bcrypt.dll", None),
            (Pe, "KERNEL32.dll", None),
            (Pe, "libcrypto.so.3", None),
            (Pe, "libcrypto-x64.dll", None),
            (Pe, "bcrypt.dll.mui", None),
        ];
        for (kind, name, want) in cases {
            let got = known_library(kind, name);
            let got = got.as_ref().map(|(f, v)| (*f, v.as_deref()));
            assert_eq!(got, want, "{kind:?} {name}");
        }
    }

    #[test]
    fn symbols_map_to_algorithms_within_their_library() {
        let name = |r: Option<Option<Algorithm>>| r.map(|a| a.map(|a| a.name));
        let cases: &[(Family, &str, Option<Option<&str>>)] = &[
            (Family::OpenSsl, "EVP_PKEY_keygen", Some(None)),
            (Family::OpenSsl, "EVP_PKEY_encapsulate", Some(None)),
            (Family::OpenSsl, "EVP_PKEY_CTX_set_rsa_keygen_bits", Some(Some("RSA"))),
            (Family::OpenSsl, "EVP_PKEY_CTX_set_ec_paramgen_curve_nid", Some(Some("ECDSA"))),
            (Family::OpenSsl, "EVP_PKEY_get1_DSA", Some(Some("DSA"))),
            (Family::OpenSsl, "RSA_generate_key_ex", Some(Some("RSA"))),
            (Family::OpenSsl, "RSA_generate_key", Some(Some("RSA"))),
            (Family::OpenSsl, "EC_KEY_generate_key", Some(Some("ECDSA"))),
            (Family::OpenSsl, "ECDH_compute_key", Some(Some("ECDH"))),
            (Family::OpenSsl, "DH_generate_key", Some(Some("FFDH"))),
            (Family::OpenSsl, "MD5_Init", Some(Some("MD5"))),
            (Family::OpenSsl, "EVP_sha1", Some(Some("SHA-1"))),
            (Family::OpenSsl, "EVP_des_ede3_cbc", Some(Some("3DES"))),
            (Family::OpenSsl, "EVP_DigestSignInit", Some(None)),
            (Family::OpenSsl, "BN_new", None),
            (Family::OpenSsl, "RAND_bytes", None),
            (Family::OpenSsl, "EVP_EncryptInit_ex", None),
            (Family::OpenSsl, "EVP_sha256", None),
            (Family::OpenSsl, "BCryptGenerateKeyPair", None),
            (Family::OpenSslTls, "SSL_CTX_set1_groups_list", Some(None)),
            (Family::OpenSslTls, "SSL_read", None),
            (Family::GnuTls, "gnutls_x509_privkey_export_rsa_raw", Some(Some("RSA"))),
            (Family::GnuTls, "gnutls_privkey_generate", Some(None)),
            (Family::GnuTls, "gnutls_record_send", None),
            (Family::Sodium, "crypto_sign_detached", Some(Some("Ed25519"))),
            (Family::Sodium, "crypto_box_easy", Some(Some("X25519"))),
            (Family::Sodium, "randombytes_buf", None),
            (Family::Oqs, "OQS_KEM_new", Some(None)),
            (Family::Cng, "BCryptGenerateKeyPair", Some(None)),
            (Family::Cng, "BCryptGenRandom", None),
            (Family::NCrypt, "NCryptCreatePersistedKey", Some(None)),
            (Family::Crypt32, "CertOpenStore", Some(None)),
            (Family::Crypt32, "PFXImportCertStore", Some(None)),
            (Family::CryptoApi, "CryptAcquireContextW", Some(None)),
            (Family::CryptoApi, "CryptGenRandom", None),
            (Family::CryptoApi, "RegOpenKeyExW", None),
            (Family::CryptoPp, "_ZN8CryptoPP3RSA", None),
        ];
        for (family, symbol, want) in cases {
            let got = name(classify_symbol(*family, symbol));
            assert_eq!(got.as_ref().map(|a| a.as_deref()), *want, "{family:?} {symbol}");
        }
    }

    #[test]
    fn the_elf_fixture_reports_libcrypto_and_its_evp_and_rsa_imports() {
        let (found, warnings) = run(ArtefactKind::Elf, ELF);
        assert!(warnings.is_empty(), "{warnings:?}");
        let found = found.expect("handled");
        assert_eq!(found.kind, "elf");
        let f = &found.findings;
        assert_eq!(
            summary(f),
            owned(&[
                (DETECTOR_LIBRARY, "elf libcrypto.so.3", ""),
                (DETECTOR_SYMBOL, "elf libcrypto.so.3", "RSA"),
                ("pem.private-key", "private key (PKCS#8)", ""),
            ])
        );
        let AssetKind::Library(lib) = &f[0].asset else { panic!("library") };
        assert_eq!(lib.version.as_deref(), Some("3"));
        assert_eq!(lib.purl, None);
        assert_eq!(
            f[0].evidence,
            "libcrypto.so.3: EVP_PKEY_CTX_free, EVP_PKEY_CTX_new_id, EVP_PKEY_free, EVP_PKEY_keygen, EVP_PKEY_keygen_init"
        );
        assert!(f[0].notes.contains(&"symbol versions required: OPENSSL_3.0.0".to_string()), "{:?}", f[0].notes);
        assert!(f[0].notes.contains(&"linked through the DT_NEEDED".to_string()));
        assert_eq!(f[1].evidence, "libcrypto.so.3: EVP_PKEY_CTX_set_rsa_keygen_bits, RSA_free, RSA_generate_key_ex, RSA_new");
        for x in &f[..2] {
            assert_eq!(x.confidence, Confidence::Low);
            assert_eq!(x.usage, Usage::Unknown);
            assert_eq!(x.notes[0], LINKED_NOTE);
            assert_eq!(x.location, Location { path: "bin".into(), line: None });
        }
        // BN_* are imported but name no public-key operation.
        assert!(f.iter().all(|x| !x.evidence.contains("BN_")));
        let pem = &f[2];
        assert!(matches!(pem.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. }));
        assert!(pem.evidence.starts_with(".rodata at offset 0x"), "{}", pem.evidence);
        assert!(pem.evidence.ends_with(": -----BEGIN PRIVATE KEY-----"), "{}", pem.evidence);
        assert_eq!(pem.location.line, None);
    }

    #[test]
    fn the_pe_fixture_reports_the_cng_crypt32_and_cryptoapi_imports() {
        let (found, warnings) = run(ArtefactKind::Pe, PE);
        assert!(warnings.is_empty(), "{warnings:?}");
        let found = found.expect("handled");
        assert_eq!(found.kind, "pe");
        let f = &found.findings;
        assert_eq!(
            summary(f),
            owned(&[
                (DETECTOR_LIBRARY, "pe bcrypt.dll", ""),
                (DETECTOR_LIBRARY, "pe ncrypt.dll", ""),
                (DETECTOR_LIBRARY, "pe crypt32.dll", ""),
                (DETECTOR_LIBRARY, "pe advapi32.dll", ""),
                ("x509.certificate", "certificate legacy-partner.example", "RSA-1024"),
                ("pem.private-key", "private key (SEC1 EC)", "ECDSA"),
            ])
        );
        assert_eq!(
            f[0].evidence,
            "bcrypt.dll: BCryptCloseAlgorithmProvider, BCryptFinalizeKeyPair, BCryptGenerateKeyPair, BCryptOpenAlgorithmProvider, BCryptSignHash"
        );
        assert_eq!(f[1].evidence, "ncrypt.dll: NCryptCreatePersistedKey, NCryptFinalizeKey, NCryptOpenStorageProvider");
        assert_eq!(f[2].evidence, "crypt32.dll: CertOpenStore, CryptStringToBinaryA");
        // RegOpenKeyExW is not a CryptoAPI call.
        assert_eq!(f[3].evidence, "advapi32.dll: CryptAcquireContextW, CryptGenKey");
        assert!(f[0].notes.contains(&"linked through the import table".to_string()));
        assert!(f[4].evidence.starts_with(".rdata at offset 0x"), "{}", f[4].evidence);
        assert!(f[5].evidence.ends_with(": -----BEGIN EC PRIVATE KEY-----"), "{}", f[5].evidence);
    }

    /// Negative cases: crypto library and function names in strings, and a
    /// key phrase without PEM dashes, are not imports or headers.
    #[test]
    fn binaries_that_only_name_crypto_in_strings_report_nothing() {
        for (kind, bytes, label) in [(ArtefactKind::Elf, ELF_PLAIN, "elf"), (ArtefactKind::Pe, PE_PLAIN, "pe")] {
            let (found, warnings) = run(kind, bytes);
            let found = found.expect("handled");
            assert_eq!(found.kind, label);
            assert!(found.findings.is_empty(), "{label}: {:?}", found.findings);
            assert!(warnings.is_empty(), "{warnings:?}");
        }
    }

    #[test]
    fn private_key_bodies_never_reach_a_finding() {
        for (kind, bytes) in [(ArtefactKind::Elf, ELF), (ArtefactKind::Pe, PE)] {
            let (found, _) = run(kind, bytes);
            let rendered = serde_json::to_string(&found.unwrap().findings).unwrap();
            for body in BODIES {
                assert!(!rendered.contains(body) && !rendered.contains(&body[..24]), "{body} in {rendered}");
            }
        }
    }

    /// Negative control for the check above: the bodies are in the fixtures.
    #[test]
    fn the_fixtures_do_hold_the_bodies() {
        let text = String::from_utf8_lossy(ELF).into_owned() + &String::from_utf8_lossy(PE);
        for body in BODIES {
            assert!(text.contains(body), "{body}");
        }
    }

    #[test]
    fn truncated_files_give_warnings_not_panics() {
        for (kind, bytes) in [(ArtefactKind::Elf, ELF), (ArtefactKind::Pe, PE), (ArtefactKind::Pe, PE_PLAIN)] {
            let mut unreadable = 0;
            for len in (0..bytes.len()).step_by(7).chain([4, 16, 52, 63, 64, 0x40, 0x58, 0x148, 0x200]) {
                let (found, warnings) = run(kind, &bytes[..len.min(bytes.len())]);
                if found.is_none() {
                    unreadable += 1;
                    assert_eq!(warnings.len(), 1, "{kind:?} at {len}: {warnings:?}");
                    assert!(warnings[0].starts_with("bin: not a readable "), "{warnings:?}");
                }
                for w in &warnings {
                    assert!(!w.chars().any(char::is_control), "{w:?}");
                }
            }
            assert!(unreadable > 0, "{kind:?}: some truncations must be unreadable");
        }
    }

    #[test]
    fn corrupt_headers_and_tables_give_warnings_not_panics() {
        for (kind, bytes) in [(ArtefactKind::Elf, ELF), (ArtefactKind::Pe, PE)] {
            // Every byte of the headers and the first tables, set to 0xff and to 0.
            for at in 0..bytes.len().min(0x1000) {
                for value in [0xff, 0x00, 0x80] {
                    let mut b = bytes.to_vec();
                    b[at] = value;
                    let (found, warnings) = run(kind, &b);
                    if found.is_none() {
                        assert!(!warnings.is_empty(), "{kind:?} byte {at:#x}: unreadable without a warning");
                    }
                }
            }
        }
    }

    #[test]
    fn an_artefact_over_the_size_cap_is_not_read() {
        let mut s = Session::new(OffsetDateTime::UNIX_EPOCH, false, Limits { max_artefact_bytes: 1000, ..Limits::default() });
        assert!(scan(ArtefactKind::Elf, "big", ELF, &mut ScanStats::default(), &mut s).is_none());
        assert_eq!(s.warnings.len(), 1);
        assert!(s.warnings[0].contains("over the 1000-byte cap"), "{:?}", s.warnings);
    }

    /// The 2 MiB text cap does not apply to executables; the 64 MiB
    /// artefact cap does.
    #[test]
    fn executables_over_the_text_cap_are_read_up_to_the_artefact_cap() {
        let dir = tempfile::tempdir().unwrap();
        let mut big = ELF.to_vec();
        big.resize(3 * 1024 * 1024, 0);
        std::fs::write(dir.path().join("big"), &big).unwrap();
        let r = crate::scan(dir.path(), &crate::ScanOptions::default()).unwrap();
        assert_eq!(r.stats.skipped_too_large, 0);
        assert_eq!(r.stats.by_kind.get("elf"), Some(&1), "{:?}", r.stats.by_kind);
        assert_eq!(r.findings.len(), 3);

        let capped = Limits { max_artefact_bytes: 2 * 1024 * 1024 + 1, ..Limits::default() };
        let r = crate::scan(dir.path(), &crate::ScanOptions { limits: capped, ..Default::default() }).unwrap();
        assert_eq!(r.stats.skipped_too_large, 1);
        assert!(r.findings.is_empty());
    }

    #[test]
    fn import_and_pem_caps_stop_with_a_warning() {
        let mut s = session();
        let found = scan_with(ArtefactKind::Pe, "bin", PE, &mut s, 3, 1).unwrap();
        assert!(s.warnings.iter().any(|w| w == "bin: stopped after 3 library and import entries"), "{:?}", s.warnings);
        assert!(s.warnings.iter().any(|w| w == "bin: stopped after 1 PEM headers"), "{:?}", s.warnings);
        assert_eq!(found.0.findings.iter().filter(|f| f.detector.starts_with("pem.") || f.detector.starts_with("x509.")).count(), 1);
    }

    #[test]
    fn long_import_lists_are_capped() {
        let names: BTreeSet<String> = (0..40).map(|i| format!("EVP_PKEY_f{i:02}")).collect();
        let text = listing(&names);
        assert!(text.ends_with("EVP_PKEY_f31 and 8 more"), "{text}");
    }

    #[test]
    fn pem_labels_need_capitals_and_dashes() {
        assert_eq!(pem_label(b"PRIVATE KEY-----\n"), Some("PRIVATE KEY"));
        assert_eq!(pem_label(b"EC PRIVATE KEY-----"), Some("EC PRIVATE KEY"));
        assert_eq!(pem_label(b"private key-----"), None);
        assert_eq!(pem_label(b"PRIVATE KEY----"), None);
        assert_eq!(pem_label(b"-----"), None);
        assert_eq!(pem_label(b" PRIVATE KEY-----"), None);
        assert_eq!(pem_label(&[b'A'; 100]), None);
        assert_eq!(clean_name(b"libcrypto.so.3"), Some("libcrypto.so.3"));
        assert_eq!(clean_name(b"lib\x1b[31m.so"), None);
        assert_eq!(clean_name(b""), None);
        assert_eq!(clean_name(&[b'a'; 200]), None);
    }
}
