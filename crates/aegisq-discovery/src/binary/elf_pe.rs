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
//! THREAT_MODEL T32), a certificate or public key as its block; a block of
//! another kind is counted as not analysed if a full line of base64 comes right
//! after its header, but for constants of ordinary programs
//! ([`is_known_constant`]); one that has a line such as `Version: GnuPG v1`
//! first, as older PGP keys do, or short lines, is passed over. Its evidence
//! names the section, if it is in one, and the file offset. The whole file is
//! searched, once, because the section table is only a claim: the loader does
//! not read it, a packed or stripped file has none, and a crafted one can
//! list the same bytes a thousand times or not at all.
//!
//! A zip archive at the end of the file (a JAR behind a launcher, a
//! self-extracting archive) is walked as a JAR. Other data after the last
//! part the headers name, a section of no known kind that is not loaded, a
//! compressed section, and a dynamic table or dynamic symbols that only the
//! program headers lead to, or that the section headers cut or give other
//! names, are counted as not analysed. For that the dynamic table is read as a
//! loader does: at its address, up to its empty entry. A file where this is
//! not clear is counted too. A section is taken for what its type and its name
//! say: data that a section named `.comment`, or one of a type that is not
//! loaded, takes in up to the end of the file is not counted.
//!
//! Bounds (THREAT_MODEL T31): a file is read up to
//! [`super::Limits::max_artefact_bytes`] (64 MiB; the 2 MiB text cap does not
//! apply, because the file never goes through the text rules); at most
//! [`MAX_IMPORTS`] library and symbol entries, fewer where their names, or
//! those in the tables of symbol versions, are very long
//! ([`super::Budget::charge_name`]), [`MAX_LIBRARIES`] known
//! libraries and [`MAX_PEM_HEADERS`] PEM headers per file, and
//! [`MAX_PEM_BLOCK`] bytes per certificate block.
//! A file `object` cannot parse is a warning and stays a skipped binary;
//! malformed tables inside a parsed file are warnings, never panics.

use super::archive::{self, Claimed};
use super::{jar, ArtefactKind, Budget, Scanned, Session};
use crate::{material, ScanStats};
use aegisq_core::algorithm::{self as alg, Algorithm};
use aegisq_core::{AssetKind, Confidence, Finding, LibraryInfo, Location, Usage};
use object::read::{Import, ImportFlags};
use object::{Object, ObjectSection};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CStr;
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

/// The longest path of a library that is looked at.
const MAX_PATH: usize = 4096;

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
        // Of a path that is long or has other characters in it, the last part
        // says which library it is. It is short, so only the end is searched:
        // each of 200,000 symbols may name the same library of 1 MB.
        let end = &raw[raw.len().saturating_sub(MAX_NAME + 1)..];
        let name = clean_name(raw).or_else(|| clean_name(end.rsplit(|b| b"/\\".contains(b)).next()?))?;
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

/// `bytes` up to the first NUL byte, which is searched for as fast as memory is
/// read.
fn until_nul(bytes: &[u8]) -> &[u8] {
    CStr::from_bytes_until_nul(bytes).map_or(bytes, CStr::to_bytes)
}

/// The length of the longest run in `bytes` without a NUL byte.
fn longest_run(bytes: &[u8]) -> usize {
    bytes.split(|&b| b == 0).map(<[u8]>::len).max().unwrap_or(0)
}

/// Read the library list and the imports of `file`, whose bytes are `bytes`, at
/// most `max_imports` entries together. `object` searches for the end of every
/// name on its own, however many entries lead to one: each is charged.
fn read_imports<'a>(
    file: &object::File<'a>,
    bytes: &[u8],
    tables: &ElfTables,
    libs: &mut Libraries,
    rel_path: &str,
    session: &mut Session,
    max_imports: usize,
) {
    let (mut left, mut malformed) = (max_imports, 0usize);
    let (mut capped, mut over) = (false, false);
    // Whether an entry with a name of this length is read, and those after it.
    // `None`: it has no end, and was searched for one.
    let mut take = |name: Option<usize>, budget: &mut Budget| {
        capped = left == 0;
        if !capped {
            left -= 1;
            malformed += usize::from(name.is_none());
            over = !budget.charge_name(name.unwrap_or(tables.longest_name));
        }
        !capped && !over
    };
    let mut whole = true;
    match file.import_libraries() {
        Ok(entries) => {
            for entry in entries {
                whole = take(entry.as_ref().ok().map(|lib| lib.name().len()), &mut session.budget);
                if !whole {
                    break;
                }
                if let Ok(lib) = entry {
                    libs.link(lib.name());
                }
            }
        }
        // `object`'s own text may quote the file, so it is not repeated.
        Err(_) => session.not_analysed(rel_path, 1, "could not read the linked library list"),
    }
    // Before the first import is given, the tables of versions are read, and of
    // a PE file every library that has no import: those were charged above.
    if whole && !tables.versions.fit(bytes, &mut session.budget) {
        session.not_analysed(rel_path, 1, "the tables of symbol versions are too long: imported symbols were not read");
        whole = false;
    }
    match if whole { file.imports().map(Some) } else { Ok(None) } {
        Ok(None) => {}
        Ok(Some(entries)) => {
            for entry in entries {
                let name = entry.as_ref().ok().map(|import| import.name().into_name().map_or(0, <[u8]>::len));
                if !take(name, &mut session.budget) {
                    break;
                }
                if let Ok(import) = entry {
                    libs.import(&import);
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
    if over {
        session.not_analysed(rel_path, 1, "stopped: its library and import entries lead to more bytes of names than are read");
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

/// Whether a block of another kind, whose header ends just before `rest`, is a
/// constant of ordinary programs: parameters of a group, which hold no key
/// (mbed TLS has some), and the key that Go's library publishes for tests and
/// links into programs. Another key under that label is counted.
fn is_known_constant(label: &str, rest: &[u8]) -> bool {
    let go_test_key = |line: &[u8]| line.get(50..64) == Some(b"DFyXr1E4l3GM34");
    match label {
        "DH PARAMETERS" | "X9.42 DH PARAMETERS" | "DSA PARAMETERS" | "EC PARAMETERS" => true,
        "RSA TESTING KEY" => rest.strip_prefix(b"\n").is_some_and(go_test_key),
        _ => false,
    }
}

/// Whether a line of base64 comes after a PEM header.
fn has_pem_data(rest: &[u8]) -> bool {
    const LINE: usize = 40;
    let start = rest.iter().take(8).take_while(|b| b"\r\n".contains(b)).count();
    let line = rest.get(start..start + LINE).filter(|_| start > 0);
    line.is_some_and(|line| line.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/'))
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
        // the whole block for a certificate or public key. A block of another
        // kind is counted.
        let text = if label.ends_with("PRIVATE KEY") {
            Some(header.as_str())
        } else {
            let end = ends.after(bytes, start, label).filter(|end| end - start <= MAX_PEM_BLOCK);
            end.and_then(|end| std::str::from_utf8(&bytes[start..end]).ok())
        };
        // A header without a block is a constant of a program that reads PEM.
        let rest = &bytes[start + header.len()..];
        if text.is_none() && (!has_pem_data(rest) || is_known_constant(label, rest)) {
            continue;
        }
        if seen == max_headers {
            session.not_analysed(rel_path, 1, format_args!("stopped after {max_headers} PEM headers"));
            return out;
        }
        seen += 1;
        let Some(text) = text else {
            let why = format_args!("a PEM block at offset 0x{start:x} is of another kind, too long or without an end: not analysed");
            session.not_analysed(rel_path, 1, why);
            continue;
        };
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
/// the libraries and symbols through the section headers, which the loader
/// does not read, so that a crafted table there can leave some out.
#[derive(Default)]
struct ElfTables {
    /// The section headers do not give the dynamic table that the loader
    /// uses: another place, fewer bytes of it, other names for its libraries,
    /// or other tables of symbol versions. Or it cannot be told what the
    /// loader has where the program headers say.
    dynamic_differs: bool,
    /// The dynamic symbols that the section headers list are not all of those
    /// that the loaded dynamic table has.
    symbols_missing: bool,
    /// Where the names of the libraries are that the loaded table asks for.
    needed: Vec<usize>,
    /// Allocated sections stored compressed.
    compressed: usize,
    /// Of a program or library: sections of no known kind that are in none of
    /// its loaded parts, such as the archive that PyInstaller adds.
    unknown: usize,
    /// The end of the two header tables.
    end: u64,
    /// The longest name in the string tables that `object` reads names from; of
    /// a PE file, in all of it.
    longest_name: usize,
    versions: VersionTables,
}

/// The tables of symbol versions that `object` reads, by the section headers:
/// where each starts and ends in the file.
#[derive(Default)]
struct VersionTables {
    big_endian: bool,
    /// Those that the file defines, and those that it needs of its libraries.
    defined: Option<Range<u64>>,
    needed: Option<Range<u64>>,
    /// The names of both. `None`: the symbols have no versions, and neither
    /// table is read.
    names: Option<Range<u64>>,
}

impl VersionTables {
    /// Charge every name in the tables, as often as an entry leads to it: all
    /// may lead to one, and 65,535 needed versions can be one entry too.
    /// `false`: that was more than was left.
    fn fit(&self, bytes: &[u8], budget: &mut Budget) -> bool {
        let Some(names) = &self.names else { return true };
        let int = |at: u64, size: usize| uint(bytes, at, size, self.big_endian);
        let end = usize::try_from(names.end).map_or(bytes.len(), |end| end.min(bytes.len()));
        let mut charge = |name: u64| {
            let start = usize::try_from(names.start.saturating_add(name)).unwrap_or(usize::MAX);
            let name = bytes.get(start..end).unwrap_or_default();
            // No more is searched than is left.
            let most = usize::try_from(budget.names_left()).unwrap_or(usize::MAX);
            budget.charge_name(until_nul(&name[..name.len().min(most)]).len())
        };
        // An entry gives the number of its names, where the first is and where
        // the next entry is. Of a defined version only the first name is read.
        for (table, count_at, first_at, next_at, most) in [(&self.defined, 6, 12, 16, 1), (&self.needed, 2, 8, 12, u64::MAX)] {
            let Some(table) = table else { continue };
            let mut at = table.start;
            while at < table.end {
                let field = |offset: u64, size| int(at.saturating_add(offset), size);
                let (Some(count), Some(first), Some(next)) = (field(count_at, 2), field(first_at, 4), field(next_at, 4)) else { break };
                // The entry itself, which may have no name.
                if !charge(u64::MAX) {
                    return false;
                }
                let needed = most > 1;
                let mut version = at.saturating_add(first);
                for _ in 0..count.min(most) {
                    let (name_at, step_at) = if needed { (8, 12) } else { (0, 4) };
                    let (Some(name), Some(step)) = (int(version.saturating_add(name_at), 4), int(version.saturating_add(step_at), 4))
                    else {
                        break;
                    };
                    // The name of its library is read once more for each.
                    if !charge(name) || needed && !charge(field(4, 4).unwrap_or(0)) {
                        return false;
                    }
                    version = version.saturating_add(step);
                }
                if next == 0 {
                    break;
                }
                at = at.saturating_add(next);
            }
        }
        true
    }
}

/// A part of the file that is loaded (`PT_LOAD`).
struct Load {
    address: u64,
    offset: u64,
    /// Bytes in the file, and in memory, where zeros follow them.
    size: u64,
    memory: u64,
}

/// What the loader has at an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// The bytes of the file from here on.
    At(u64),
    /// Zeros that are in no file: in the separate debug information of a
    /// program every part is loaded as such.
    Zeros,
    /// Nothing, or what depends on the size of a page or on the loader.
    Unclear,
}

/// The loaded parts of a file, as the kernel and the loader of the C library
/// map them: whole pages, so that more of the file is in memory than the
/// program headers name.
struct Loads {
    parts: Vec<Load>,
    /// Two parts take the same page and put other bytes there: the later one
    /// hides what the section headers may still show.
    overlap: bool,
}

/// The smallest page there is. With larger ones more is loaded around a part,
/// which is [`Place::Unclear`] here.
const PAGE: u64 = 4096;

impl Load {
    /// The addresses of the pages that hold a part.
    fn pages(&self) -> Range<u64> {
        let end = self.address.saturating_add(self.size).saturating_add(PAGE - 1);
        self.address & !(PAGE - 1)..end & !(PAGE - 1)
    }
}

impl Loads {
    fn new(parts: Vec<Load>) -> Loads {
        // By address: of the parts before one, only the end that reaches
        // furthest matters, and the difference between address and offset.
        let mut order: Vec<&Load> = parts.iter().filter(|p| p.size > 0).collect();
        order.sort_by_key(|p| p.address);
        let (mut overlap, mut end, mut shift) = (false, 0, None);
        for part in order {
            let (pages, own) = (part.pages(), part.address.wrapping_sub(part.offset));
            overlap |= shift.is_some_and(|shift| shift != own) && pages.start < end;
            if pages.end > end {
                (end, shift) = (pages.end, Some(own));
            }
        }
        Loads { parts, overlap }
    }

    /// The part whose bytes are at `address`: the last one, as it is mapped
    /// over those before it.
    fn part(&self, address: u64) -> Option<&Load> {
        self.parts.iter().rfind(|p| address >= p.address && address - p.address < p.size)
    }

    fn place(&self, address: u64) -> Place {
        if let Some(part) = self.part(address) {
            return part.offset.checked_add(address - part.address).map_or(Place::Unclear, Place::At);
        }
        // Around a part are other bytes of the file, or zeros.
        let around = self.parts.iter().any(|p| p.size > 0 && p.pages().contains(&address));
        let zeros = self.parts.iter().any(|p| address >= p.address && address - p.address < p.memory);
        if zeros && !around {
            Place::Zeros
        } else {
            Place::Unclear
        }
    }

    /// The places in the file whose bytes may be at an `address` that is
    /// [`Place::Unclear`]: a page is mapped whole, and what the part does not
    /// name of it may stay or be cleared. `None`: there are none, or many.
    fn around(&self, address: u64) -> Option<BTreeSet<u64>> {
        let near = self.parts.iter().filter(|p| p.size > 0 && p.pages().contains(&address));
        let places: BTreeSet<u64> = near.map(|p| p.offset.wrapping_add(address.wrapping_sub(p.address))).take(9).collect();
        (1..9).contains(&places.len()).then_some(places)
    }

    /// Whether the `size` bytes from `address` on are one piece of the file.
    fn is_one_piece(&self, address: u64, size: u64) -> bool {
        let (Some(first), Some(end)) = (self.part(address), address.checked_add(size)) else { return false };
        let shift = first.address.wrapping_sub(first.offset);
        let mut at = address;
        // Few parts lie side by side.
        for _ in 0..8 {
            let Some(part) = self.part(at).filter(|p| p.address.wrapping_sub(p.offset) == shift) else { return false };
            at = part.address.saturating_add(part.size);
            if at >= end {
                return true;
            }
        }
        false
    }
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
    let mut parts = Vec::new();
    // The address of the dynamic table. The loader goes by that alone: it does
    // not ask for the offset, and for the program itself not for the size.
    let mut dynamic = None;
    let mut dynamic_size = 0;
    let mut t = ElfTables { end: phoff.saturating_add(phentsize * phnum), ..ElfTables::default() };
    for i in 0..phnum {
        let h = phoff.saturating_add(i * phentsize);
        let Some(kind) = int(h, 4) else { break };
        let field = |wide_at, narrow_at| int(h.saturating_add(at(wide_at, narrow_at)), word).unwrap_or(0);
        let part = Load { offset: field(8, 4), address: field(16, 8), size: field(32, 16), memory: field(40, 20) };
        match kind {
            1 => parts.push(part),
            2 => (dynamic, dynamic_size) = (Some(part.address), part.size),
            _ => {}
        }
    }
    let loads = Loads::new(parts);
    let sections = elf_sections(b, &int, wide, shoff, shentsize, shnum);
    if shoff > 0 && shentsize > 0 {
        t.end = t.end.max(shoff.saturating_add(shentsize.saturating_mul(shnum)));
    }
    t.compressed = sections.compressed;
    t.longest_name = sections.longest_name;
    t.versions = sections.version_tables;
    t.versions.big_endian = big;
    // ET_EXEC and ET_DYN: in an object file nothing is loaded.
    if matches!(int(16, 2), Some(2 | 3)) {
        t.unknown = sections.unknown;
    }
    let table = match dynamic.map(|address| loads.place(address)) {
        Some(Place::At(table)) => table,
        Some(Place::Unclear) => {
            // The debug information of a small program that is in a file of
            // its own has the address of the table and not the table. Without
            // the place of the names no loader can use what is there.
            let places = dynamic.and_then(|address| loads.around(address));
            let usable = |&at: &u64| dynamic_tags(&int, word, at).0.contains_key(&DT_STRTAB);
            t.dynamic_differs = places.is_none_or(|places| places.iter().any(usable));
            return Some(t);
        }
        // No table, or an empty one.
        Some(Place::Zeros) | None => return Some(t),
    };
    // MIPS keeps the symbol of a 64-bit relocation in the first half.
    let mips = int(18, 2) == Some(8);
    let (tags, needed, length) = dynamic_tags(&int, word, table);
    let part_end = dynamic.and_then(|address| loads.part(address)).map(|p| p.offset.saturating_add(p.size));
    // Where what the tag says is, if the table has it.
    let place = |tag: u64| tags.get(&tag).map(|&address| loads.place(address));
    let is_at = |tag: u64, section: Option<u64>| place(tag).is_none_or(|p| section.is_some_and(|at| p == Place::At(at)));
    // Tools that rewrite programs leave a second copy of the names, and the
    // section headers may lead to that one.
    let same_names = |section: (u64, u64)| {
        let bytes = |at: u64| b.get(usize::try_from(at).ok()?..usize::try_from(at.checked_add(section.1)?).ok()?);
        tags.get(&DT_STRTAB).is_none_or(|&address| match loads.place(address) {
            Place::At(at) => {
                loads.is_one_piece(address, section.1)
                    && (at == section.0 || section.1 > 0 && bytes(at).is_some_and(|names| Some(names) == bytes(section.0)))
            }
            _ => false,
        })
    };
    let names_short = tags.get(&10).is_some_and(|&size| sections.names.1 < size);
    t.dynamic_differs = sections.dynamic != Some(table)
        || sections.dynamic_size < length.max(dynamic_size)
        // It runs on into what may be in memory or not.
        || part_end.is_none_or(|end| table.saturating_add(length) > end)
        || !same_names(sections.names)
        || !is_at(DT_VERNEED, sections.version_needs)
        || !is_at(DT_VERSYM, sections.versions)
        || names_short
        || loads.overlap;
    if let Some(Place::At(names)) = place(DT_STRTAB) {
        t.needed = needed.iter().filter_map(|&name| usize::try_from(names.checked_add(name)?).ok()).collect();
    }
    if let Some(&address) = tags.get(&DT_SYMTAB) {
        t.symbols_missing = match loaded_symbols(&int, word, mips, &tags, &loads) {
            Some((table, count)) => {
                let (section, size, section_names) = sections.symbols.unwrap_or_default();
                section != table
                    || !same_names(section_names)
                    || size / at(24, 16) < count
                    || !loads.is_one_piece(address, count.saturating_mul(at(24, 16)))
            }
            None => true,
        };
    }
    Some(t)
}

/// What the section headers say of the tables that a loader uses.
#[derive(Default)]
struct ElfSections {
    /// The dynamic table: its place and size, and those of its names.
    dynamic: Option<u64>,
    dynamic_size: u64,
    names: (u64, u64),
    /// The dynamic symbols: place, size, and place and size of their names.
    symbols: Option<(u64, u64, (u64, u64))>,
    /// The versions of the symbols, and those that libraries are to have.
    versions: Option<u64>,
    version_needs: Option<u64>,
    compressed: usize,
    unknown: usize,
    /// See [`ElfTables`].
    longest_name: usize,
    version_tables: VersionTables,
}

/// How the names of sections start that compilers, linkers and tools for
/// debugging write beside the loaded parts. What they hold is of no interest
/// here; that a section is what its name says is not checked.
const KNOWN_SECTIONS: [&[u8]; 27] = [
    b".ARM.",
    b".BTF",
    b".GCC.",
    b".MIPS.",
    b".SUNW",
    b".annobin",
    b".comment",
    b".ctf",
    b".debug",
    b".dep-v0",
    b".deplibs",
    b".gdb_index",
    b".gnu",
    b".ident",
    b".line",
    b".llvm",
    b".mdebug",
    b".note",
    b".pdr",
    b".rel",
    b".riscv.",
    b".rustc",
    b".shstrtab",
    b".stab",
    b".strtab",
    b".symtab",
    b".zdebug",
];

fn elf_sections(b: &[u8], int: &dyn Fn(u64, usize) -> Option<u64>, wide: bool, shoff: u64, shentsize: u64, shnum: u64) -> ElfSections {
    let mut s = ElfSections::default();
    if shoff == 0 || shentsize == 0 {
        return s;
    }
    let word = if wide { 8 } else { 4 };
    let field =
        |h: u64, wide_at: u64, narrow_at: u64, size| int(h.saturating_add(if wide { wide_at } else { narrow_at }), size).unwrap_or(0);
    // Offset and size of the section that the one at `h` links to.
    let linked = |h: u64| {
        let names = shoff.saturating_add(field(h, 40, 24, 4).saturating_mul(shentsize));
        (field(names, 24, 16, word), field(names, 32, 20, word))
    };
    // The names of the sections; with very many, the first header has it.
    let names = match int(if wide { 62 } else { 50 }, 2) {
        Some(0xffff) => field(shoff, 40, 24, 4),
        at => at.unwrap_or(0),
    };
    let names = field(shoff.saturating_add(names.saturating_mul(shentsize)), 24, 16, word);
    let is_known = |h: u64| {
        let name = int(h, 4).and_then(|at| usize::try_from(names.checked_add(at)?).ok()).and_then(|at| b.get(at..)).unwrap_or_default();
        KNOWN_SECTIONS.iter().any(|known| name.starts_with(known))
    };
    let longest = |(at, size): (u64, u64)| {
        let end = usize::try_from(at.saturating_add(size)).map_or(b.len(), |end| end.min(b.len()));
        usize::try_from(at).ok().and_then(|at| b.get(at..end)).map_or(0, longest_run)
    };
    // The table lies in the file, so its length bounds the loop.
    for i in 0..shnum.min(b.len() as u64 / shentsize) {
        let h = shoff.saturating_add(i * shentsize);
        let Some(kind) = int(h.saturating_add(4), 4) else { break };
        let offset = field(h, 24, 16, word);
        // As `object` does, the first section of a type is the one.
        match kind {
            6 if s.dynamic.is_none() => {
                (s.dynamic, s.dynamic_size, s.names) = (Some(offset), field(h, 32, 20, word), linked(h));
                s.longest_name = s.longest_name.max(longest(s.names));
            }
            11 if s.symbols.is_none() => {
                let names = linked(h);
                s.symbols = Some((offset, field(h, 32, 20, word), names));
                s.longest_name = s.longest_name.max(longest(names));
            }
            0x6fff_ffff if s.versions.is_none() => {
                s.versions = Some(offset);
                // Their names are those of the symbols they are for.
                let symbols = shoff.saturating_add(field(h, 40, 24, 4).saturating_mul(shentsize));
                let names = linked(symbols);
                s.longest_name = s.longest_name.max(longest(names));
                s.version_tables.names = Some(names.0..names.0.saturating_add(names.1));
            }
            0x6fff_fffe if s.version_needs.is_none() => {
                s.version_needs = Some(offset);
                s.version_tables.needed = Some(offset..offset.saturating_add(field(h, 32, 20, word)));
            }
            0x6fff_fffd if s.version_tables.defined.is_none() => {
                s.version_tables.defined = Some(offset..offset.saturating_add(field(h, 32, 20, word)));
            }
            _ => {}
        }
        // SHF_ALLOC and SHF_COMPRESSED.
        let flags = int(h.saturating_add(8), word).unwrap_or(0);
        s.compressed += usize::from(flags & 0x802 == 0x802);
        // Symbols, names, relocations, groups and what takes no space in the
        // file have types of their own.
        let has_type = matches!(kind, 0 | 2..=4 | 8 | 9 | 17 | 18);
        s.unknown += usize::from(flags & 2 == 0 && !has_type && field(h, 32, 20, word) > 0 && !is_known(h));
    }
    s
}

// Entries of a dynamic table that more than one place here asks for.
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_VERSYM: u64 = 0x6fff_fff0;
const DT_VERNEED: u64 = 0x6fff_fffe;
const DT_GNU_HASH: u64 = 0x6fff_fef5;
/// MIPS: the number of dynamic symbols.
const DT_MIPS_SYMTABNO: u64 = 0x7000_0011;

/// The entries of the dynamic table at `at` that are used here, by tag, the
/// names of the libraries it needs, and how many bytes come before its end.
/// Only an empty entry (`DT_NULL`) ends it for the loader. The last entry of a
/// tag is the one that counts.
fn dynamic_tags(int: &dyn Fn(u64, usize) -> Option<u64>, word: usize, start: u64) -> (BTreeMap<u64, u64>, Vec<u64>, u64) {
    let (mut tags, mut needed): (BTreeMap<u64, u64>, Vec<u64>) = (BTreeMap::new(), Vec::new());
    let mut at = start;
    // The end of the file ends the loop.
    while let Some((tag, value)) = int(at, word).filter(|&tag| tag != 0).zip(int(at.saturating_add(word as u64), word)) {
        match tag {
            DT_NEEDED if needed.len() < MAX_IMPORTS => needed.push(value),
            2..=23 | DT_GNU_HASH | DT_VERSYM | DT_VERNEED | DT_MIPS_SYMTABNO => _ = tags.insert(tag, value),
            _ => {}
        }
        at = at.saturating_add(2 * word as u64);
    }
    (tags, needed, at - start)
}

/// Where the symbols of the dynamic table with these `tags` are, and how many
/// there are at least. Nothing gives the number: the
/// hash tables of the exported symbols and the relocations refer to them by
/// index. `None`: one of these, or their names, has no clear place in the file.
fn loaded_symbols(
    int: &dyn Fn(u64, usize) -> Option<u64>,
    word: usize,
    mips: bool,
    tags: &BTreeMap<u64, u64>,
    loads: &Loads,
) -> Option<(u64, u64)> {
    let wide = word == 8;
    let place = |tag: u64| match loads.place(*tags.get(&tag)?) {
        Place::At(at) => Some(at),
        Place::Zeros | Place::Unclear => None,
    };
    let table = place(DT_SYMTAB)?;
    place(DT_STRTAB)?;
    let mut count = if mips { tags.get(&DT_MIPS_SYMTABNO).copied().unwrap_or(0) } else { 0 };
    // DT_HASH: the number of its chains is that of the symbols.
    if tags.contains_key(&4) {
        count = count.max(int(place(4)?.saturating_add(4), 4).unwrap_or(0));
    }
    // DT_GNU_HASH: the last chain ends at the last symbol.
    if tags.contains_key(&DT_GNU_HASH) {
        let hash = place(DT_GNU_HASH)?;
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
        let Some(&size) = tags.get(&size).filter(|&&size| size > 0 && tags.contains_key(&tag)) else { continue };
        let start = place(tag)?;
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
    Some((table, count))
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

/// The data after the last part of the file that its headers name. A part
/// that ends behind the end of the file is no part of it: it would hide what
/// comes after the others.
fn overlay<'a>(kind: ArtefactKind, file: &object::File<'a>, bytes: &[u8], tables_end: u64) -> Range<usize> {
    use object::ObjectSegment;
    let sections = file.sections().filter_map(|s| s.file_range());
    let ends = sections.chain(file.segments().map(|s| s.file_range())).map(|(at, size)| at.saturating_add(size));
    let of_pe = if kind == ArtefactKind::Pe { pe_end(bytes) } else { None };
    let end = ends.chain([tables_end]).chain(of_pe).filter(|&end| end <= bytes.len() as u64).max().unwrap_or(0);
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
    let tables = if kind == ArtefactKind::Elf {
        elf_tables(bytes).unwrap_or_default()
    } else {
        ElfTables { longest_name: longest_run(bytes), ..ElfTables::default() }
    };
    let mut libs = Libraries::new(kind);
    read_imports(&file, bytes, &tables, &mut libs, rel_path, session, max_imports);
    if tables.dynamic_differs {
        // What the loader is asked for is linked, whatever `object` was shown.
        for &name in tables.needed.iter().take(max_imports) {
            let name = bytes.get(name..).unwrap_or_default();
            libs.link(until_nul(&name[..name.len().min(MAX_PATH)]));
        }
    }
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
    if tables.unknown > 0 {
        let n = tables.unknown;
        session.not_analysed(
            rel_path,
            n,
            format_args!("{n} sections that are not loaded, of no known kind, were searched for PEM headers only"),
        );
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

    fn u64_of(b: &[u8], at: usize) -> usize {
        u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) as usize
    }

    fn put(b: &mut [u8], at: usize, value: usize) {
        b[at..at + 8].copy_from_slice(&(value as u64).to_le_bytes());
    }

    /// The program headers of `ELF` that are of `kind`, and its section header
    /// of a type.
    fn segments(kind: u8) -> Vec<usize> {
        (0..usize::from(ELF[56])).map(|i| u64_of(ELF, 32) + 56 * i).filter(|&h| ELF[h] == kind && ELF[h + 1] == 0).collect()
    }

    fn section(kind: u8) -> usize {
        (0..).map(|i| u64_of(ELF, 40) + 64 * i).find(|&h| ELF[h + 4] == kind).unwrap()
    }

    /// U3A-1: the kernel and glibc go by the address of the dynamic table
    /// alone. Both headers named another place, or no size, and the program ran
    /// with libraries that were in no output.
    #[test]
    fn the_dynamic_table_is_the_one_at_its_address() {
        let (program, dynamic) = (segments(2)[0], section(6));
        let zeros = ELF.windows(64).position(|w| w.iter().all(|&b| b == 0)).unwrap();
        let mut decoy = ELF.to_vec();
        for (at, value) in [(program + 8, zeros), (program + 32, 16), (dynamic + 24, zeros), (dynamic + 32, 16)] {
            put(&mut decoy, at, value);
        }
        let mut empty = decoy.clone();
        put(&mut empty, program + 8, u64_of(ELF, program + 8));
        put(&mut empty, program + 32, 0);
        // The later of two tables is the one, whatever the first says.
        let mut second = ELF.to_vec();
        let spare = segments(4)[0];
        second.copy_within(program..program + 56, spare);
        let (first, last) = (program.min(spare), program.max(spare));
        put(&mut second, first + 16, u64_of(ELF, segments(1)[0] + 16) + zeros);
        assert!(!elf_tables(&second).unwrap().dynamic_differs);
        put(&mut second, first + 16, u64_of(ELF, program + 16));
        put(&mut second, last + 16, u64_of(ELF, segments(1)[0] + 16) + 64);
        assert!(elf_tables(&second).unwrap().dynamic_differs);
        for bytes in [decoy, empty] {
            let (found, warnings) = run(ArtefactKind::Elf, &bytes);
            assert!(warnings.iter().any(|w| w.contains("do not list the dynamic table")), "{warnings:?}");
            // The library is named all the same.
            let found = summary(&found.unwrap().findings);
            assert!(found.iter().any(|(detector, ..)| detector == "binary.linked-library"), "{found:?}");
        }
    }

    /// U3B-2: a table that has no place in the file, by its address, was taken
    /// for one that is not there.
    #[test]
    fn a_table_without_a_place_in_the_file_is_counted() {
        let table = u64_of(ELF, section(6) + 24);
        let tag = |tag: usize| (0..).map(|i| table + 16 * i).find(|&at| u64_of(ELF, at) == tag).unwrap();
        let state = |b: &[u8]| {
            let t = elf_tables(b).unwrap();
            (t.dynamic_differs, t.symbols_missing)
        };
        assert_eq!(state(ELF), (false, false));
        for (at, want) in [
            (tag(DT_STRTAB as usize), (true, true)),
            (tag(DT_SYMTAB as usize), (false, true)),
            (tag(DT_GNU_HASH as usize), (false, true)),
            (tag(DT_VERNEED as usize), (true, false)),
            (tag(DT_VERSYM as usize), (true, false)),
            // DT_RELA and DT_JMPREL.
            (tag(7), (false, true)),
            (tag(23), (false, true)),
        ] {
            let mut bytes = ELF.to_vec();
            put(&mut bytes, at + 8, 0x7000_0000);
            assert_eq!(state(&bytes), want, "{:#x}", u64_of(ELF, at));
        }
        // The table itself: far away, and in what is loaded around a part.
        let mut far = ELF.to_vec();
        put(&mut far, segments(2)[0] + 16, 0x7000_0000);
        assert!(state(&far).0);
        let first = segments(1)[0];
        let behind = (u64_of(ELF, first + 32) + 8).next_multiple_of(16);
        let mut around = ELF.to_vec();
        put(&mut around, segments(2)[0] + 16, u64_of(ELF, first + 16) + behind);
        assert!(!state(&around).0, "zeros are no table: the debug information of a small program looks like this");
        let size = u64_of(ELF, section(6) + 32);
        around.copy_within(table..table + size, u64_of(ELF, first + 8) + behind);
        assert!(state(&around).0);
        // BOLT leaves a copy of the names, and the section headers lead to it.
        let names =
            (0..).map(|i| u64_of(ELF, 40) + 64 * i).find(|&h| u64_of(ELF, h + 24) == u64_of(ELF, tag(DT_STRTAB as usize) + 8)).unwrap();
        let (at, size) = (u64_of(ELF, names + 24), u64_of(ELF, names + 32));
        let mut copied = [ELF, &ELF[at..at + size]].concat();
        put(&mut copied, names + 24, ELF.len());
        assert_eq!(state(&copied), (false, false));
        copied[ELF.len() + size - 2] ^= 1;
        assert_eq!(state(&copied), (true, true), "other names");
        // The part ends in the middle of the names or the symbols: what is
        // loaded behind is not what follows in the file.
        for (tag, want) in [(tag(DT_STRTAB as usize), (true, true)), (tag(DT_SYMTAB as usize), (false, true))] {
            let mut cut = ELF.to_vec();
            let part = segments(1).into_iter().rfind(|&h| u64_of(ELF, h + 16) <= u64_of(ELF, tag + 8)).unwrap();
            put(&mut cut, part + 32, u64_of(ELF, tag + 8) + 30 - u64_of(ELF, part + 16));
            let got = state(&cut);
            assert!(got.1 && (got.0 || !want.0), "{got:?}");
        }
        // As in the separate debug information of a program: no part has bytes
        // in the file.
        let mut debug = ELF.to_vec();
        for h in segments(1) {
            put(&mut debug, h + 32, 0);
        }
        assert_eq!(state(&debug), (false, false));
        // A table that two parts put other bytes at.
        let mut twice = ELF.to_vec();
        let loads = segments(1);
        put(&mut twice, loads[0] + 40, 0x10_0000);
        put(&mut twice, loads[0] + 32, ELF.len());
        assert!(state(&twice).0);
        // The table goes on: another library behind an entry that is not empty.
        let null = (0..).map(|i| table + 16 * i).find(|&at| u64_of(ELF, at) == 0).unwrap();
        let mut cut = ELF.to_vec();
        put(&mut cut, null, 0x6fff_fef0);
        put(&mut cut, section(6) + 32, null - table);
        assert!(state(&cut).0);
    }

    /// U3B-6: a section that ends behind the end of the file, or that nothing
    /// loads, and data behind them.
    #[test]
    fn a_section_header_does_not_hide_what_is_behind_the_file() {
        let data = b"import hashlib\nh = hashlib.md5(b'x')\n".as_slice();
        let bytes = [ELF_PLAIN, data].concat();
        let sections = |b: &[u8]| (0..usize::from(b[60])).map(|i| u64_of(b, 40) + 64 * i).collect::<Vec<_>>();
        let counted = |b: &[u8]| {
            let mut s = session();
            scan(ArtefactKind::Elf, "bin", b, &mut ScanStats::default(), &mut s).unwrap();
            s.not_analysed
        };
        assert_eq!((counted(ELF_PLAIN), counted(&bytes)), (0, 1));
        let last = sections(ELF_PLAIN).into_iter().filter(|&h| ELF_PLAIN[h + 4] == 1).max_by_key(|&h| u64_of(ELF_PLAIN, h + 24)).unwrap();
        for size in [1_000_000, usize::MAX] {
            let mut bytes = bytes.clone();
            put(&mut bytes, last + 32, size);
            assert!(counted(&bytes) > 0, "{size}");
        }
        // A section of its own, as PyInstaller makes: the last one, whose name
        // is now the end of another.
        let mut own = bytes.clone();
        let names = sections(ELF_PLAIN)[usize::from(ELF_PLAIN[62])];
        own[last..last + 4].copy_from_slice(&(u64_of(ELF_PLAIN, names + 32) as u32 - 4).to_le_bytes());
        put(&mut own, last + 8, 0);
        put(&mut own, last + 24, ELF_PLAIN.len());
        put(&mut own, last + 32, data.len());
        assert_eq!(counted(&own), 1);
    }

    /// A certificate with a signature of SLH-DSA has more than 64 KiB, and
    /// parameters are of a kind that is not read here: both were passed over.
    #[test]
    fn a_pem_block_that_is_not_read_is_counted() {
        let block = |label: &str, lines: usize| {
            format!("-----BEGIN {label}-----\n{}-----END {label}-----\n", format!("{}\n", "A".repeat(64)).repeat(lines)).into_bytes()
        };
        // The key of Go's library for tests, by its modulus: ordinary programs
        // hold it. Another one with that label is no constant.
        let modulus = format!("{}DFyXr1E4l3GM34\n", "A".repeat(50));
        let go = [b"-----BEGIN RSA TESTING KEY-----\n", modulus.as_bytes(), b"-----END RSA TESTING KEY-----"].concat();
        for (text, data) in [
            (block("CERTIFICATE", 1100), true),
            (block("X509 CRL", 4), true),
            (block("RSA TESTING KEY", 4), true),
            (go, false),
            (block("DH PARAMETERS", 4), false),
            (b"-----BEGIN PUBLIC KEY-----\n".to_vec(), false),
        ] {
            let mut s = session();
            assert!(pem_in_binary("a", &[&b"\0"[..], &text, b"\0"].concat(), &mut s).is_empty());
            assert_eq!(s.not_analysed, usize::from(data), "{:?}", s.warnings);
        }
    }

    /// A library whose path has other characters in it, or is long.
    #[test]
    fn a_library_is_known_by_the_last_part_of_its_path() {
        for dir in ["/opt/my app/", "/opt/\u{e9}/", &"/abcdefg".repeat(100), "$ORIGIN/../lib/"] {
            let mut libs = Libraries::new(ArtefactKind::Elf);
            libs.link(format!("{}/libcrypto.so.3", dir.trim_end_matches('/')).as_bytes());
            assert_eq!(libs.into_findings("a").len(), 1, "{dir}");
        }
    }

    /// An ELF file of these sections: type, data, link and size of an entry.
    fn elf_of(sections: &[(u8, &[u8], u8, usize)]) -> Vec<u8> {
        let mut out = b"\x7fELF\x02\x01\x01".to_vec();
        out.resize(64, 0);
        let mut headers = vec![0u8; 64];
        for (kind, data, link, entry) in sections {
            let mut h = [0u8; 64];
            let kind: u32 = match kind {
                0xfd..=0xff => 0x6fff_ff00 + u32::from(*kind),
                _ => u32::from(*kind),
            };
            h[4..8].copy_from_slice(&kind.to_le_bytes());
            h[40] = *link;
            put(&mut h, 24, out.len());
            put(&mut h, 32, data.len());
            put(&mut h, 56, *entry);
            headers.extend(h);
            out.extend(*data);
            out.resize(out.len().next_multiple_of(8), 0);
        }
        let table = out.len();
        (out[16], out[18], out[20], out[52], out[54], out[58], out[60], out[62]) = (3, 62, 1, 64, 56, 64, sections.len() as u8 + 1, 1);
        put(&mut out, 40, table);
        out.extend(headers);
        out
    }

    /// `n` symbols that all have the first name.
    fn symbols(n: usize) -> Vec<u8> {
        let mut symbol = [0u8; 24];
        (symbol[0], symbol[4]) = (1, 0x12);
        [&[0; 24][..], &symbol.repeat(n)].concat()
    }

    /// 200,000 symbols of one name of 60 MB would take hours.
    #[test]
    fn the_bytes_of_names_that_are_read_are_bounded() {
        let names = |longest: usize| [&b"\0"[..], &vec![b'a'; longest], b"\0"].concat();
        let file = |longest: usize, n: usize| elf_of(&[(3, &names(longest), 0, 0), (11, &symbols(n), 1, 24)]);
        // A long name (a C++ template), and as many symbols as are read.
        assert_eq!(imports_not_read(ArtefactKind::Elf, &file(64 << 10, 1000)), 0);
        assert_eq!(imports_not_read(ArtefactKind::Elf, &file(200, MAX_IMPORTS)), 0);
        assert_eq!(imports_not_read(ArtefactKind::Elf, &file(1 << 20, 2000)), 1);
        // The same with libraries, and with names that have no end.
        let needed = [1u64.to_le_bytes(), 1u64.to_le_bytes()].concat().repeat(2000);
        let libraries = |names: &[u8]| elf_of(&[(3, names, 0, 0), (6, &needed, 1, 16)]);
        assert_eq!(imports_not_read(ArtefactKind::Elf, &libraries(&names(1000))), 0);
        assert_eq!(imports_not_read(ArtefactKind::Elf, &libraries(&names(1 << 20))), 1);
        assert_eq!(imports_not_read(ArtefactKind::Elf, &libraries(&vec![b'a'; 1 << 20])), 1);
        // What is measured is the names that are read, not the file.
        let names = [&b"\0EVP_sha256\0"[..], &[b'a'; 5000], b"\0"].concat();
        let file = elf_of(&[(3, &names, 0, 0), (11, &symbols(3), 1, 24), (1, &[b'x'; 9000], 0, 0)]);
        assert_eq!(elf_tables(&file).unwrap().longest_name, 5000);
        // The names of the versions are those that their symbols link to.
        let file =
            elf_of(&[(3, b"\0a\0", 0, 0), (11, &symbols(1), 1, 24), (3, &names, 0, 0), (2, &symbols(1), 3, 24), (0xff, &[0; 4], 4, 2)]);
        assert_eq!(elf_tables(&file).unwrap().longest_name, 5000);
    }

    /// How many warnings say that names were left.
    fn imports_not_read(kind: ArtefactKind, bytes: &[u8]) -> usize {
        let mut s = session();
        s.budget.start_artefact_of(bytes.len() as u64);
        scan(kind, "bin", bytes, &mut ScanStats::default(), &mut s).unwrap();
        s.warnings.iter().filter(|w| w.contains("more bytes of names") || w.contains("symbol versions are too long")).count()
    }

    /// `n` defined versions of one name, or needed ones: 16 libraries that share
    /// one entry, which leads to itself `n / 16` times.
    fn versions_of(name: &[u8], n: usize, defined: bool) -> Vec<u8> {
        let names = [b"\0", name, b"\0"].concat();
        let mut table = Vec::new();
        let (entries, size) = if defined { (n, 20) } else { (16, 16) };
        for i in 0..entries {
            let first = (size * (entries - i)) as u32;
            let next = if i + 1 < entries { size as u32 } else { 0 };
            if defined {
                table.extend([1, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 0]);
            } else {
                table.extend([1, 0]);
                table.extend(((n / 16) as u16).to_le_bytes());
                table.extend(1u32.to_le_bytes());
            }
            table.extend([first.to_le_bytes(), next.to_le_bytes()].concat());
        }
        table.extend(if defined { vec![1, 0, 0, 0, 0, 0, 0, 0] } else { vec![0, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0] });
        let kind = if defined { 0xfd } else { 0xfe };
        elf_of(&[(3, &names, 0, 0), (11, &symbols(1), 1, 24), (0xff, &[0, 0, 2, 0], 2, 2), (kind, &table, 1, 0)])
    }

    /// U3A-1: 1 MB took 18 seconds and 2 MB minutes, with nothing said: only the
    /// number of needed versions had a limit, and defined ones had none.
    #[test]
    fn the_names_of_versions_are_charged_before_they_are_read() {
        for defined in [false, true] {
            // As many as a large library has.
            assert_eq!(imports_not_read(ArtefactKind::Elf, &versions_of(&[b'V'; 40], 20_000, defined)), 0, "{defined}");
            assert_eq!(imports_not_read(ArtefactKind::Elf, &versions_of(&[b'V'; 300_000], 20_000, defined)), 1, "{defined}");
            let make = |n: usize| versions_of(&vec![b'V'; n * 30], n, defined);
            crate::growth::assert_linear("versions", 16_000, make, |file| _ = run(ArtefactKind::Elf, file));
        }
        // No table is read of a file whose symbols have no versions.
        let mut file = versions_of(&[b'V'; 300_000], 20_000, true);
        let versions = (0..).map(|i| u64_of(&file, 40) + 64 * i).find(|&h| file[h + 4..h + 8] == [0xff, 0xff, 0xff, 0x6f]).unwrap();
        file[versions + 4] = 0;
        assert_eq!(imports_not_read(ArtefactKind::Elf, &file), 0);
    }

    /// The version of each symbol gives the name of a library, whose last part
    /// was searched for from its end.
    #[test]
    fn a_long_name_of_a_library_is_not_searched_for_each_symbol() {
        let make = |n: usize| {
            let names = [&b"\0RSA_new\0V\0"[..], &vec![b'a'; n * 50], b"\0"].concat();
            let need = [1u16.to_le_bytes(), 1u16.to_le_bytes(), 11u16.to_le_bytes(), [0; 2], 16u16.to_le_bytes(), [0; 2], [0; 2], [0; 2]];
            let need = [need.concat(), vec![0, 0, 0, 0, 0, 0, 2, 0, 9, 0, 0, 0, 0, 0, 0, 0]].concat();
            let versions = [&[0u8, 0][..], &[2, 0].repeat(n)].concat();
            elf_of(&[(3, &names, 0, 0), (11, &symbols(n), 1, 24), (0xff, &versions, 2, 2), (0xfe, &need, 1, 0)])
        };
        assert_eq!(imports_not_read(ArtefactKind::Elf, &make(3)), 0);
        crate::growth::assert_linear("library names", 4_000, make, |file| _ = run(ArtefactKind::Elf, file));
    }

    /// `PE` with another table of imports, in a section of its own that takes
    /// the place of the first.
    fn pe_of(table: impl Fn(u32) -> Vec<u8>) -> Vec<u8> {
        let int = |at: usize| u32::from_le_bytes(PE[at..at + 4].try_into().unwrap()) as usize;
        let coff = int(0x3c) + 4;
        let optional = coff + 20;
        let first = optional + usize::from(PE[coff + 16]) + 256 * usize::from(PE[coff + 17]);
        let address = 0x0100_0000u32;
        let table = table(address);
        let mut out = PE.to_vec();
        let mut set = |at: usize, value: usize| out[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
        for (at, value) in [(8, table.len()), (12, address as usize), (16, table.len()), (20, PE.len())] {
            set(first + at, value);
        }
        let directories = optional + if PE[optional + 1] == 2 && PE[optional] == 0x0b { 112 } else { 96 };
        set(directories + 8, address as usize);
        // No delay-load imports.
        set(directories + 13 * 8, 0);
        out.extend(table);
        out
    }

    /// `object` walks past every library whose list of functions is empty before
    /// it gives the next import, and reads the name of each: 12 MB took minutes.
    #[test]
    fn libraries_without_functions_are_charged_too() {
        let make = |n: usize, longest: usize| {
            pe_of(move |address| {
                let list = address + 20 * (n as u32 + 1);
                let entry = [list, 0, 0, list + 8, list].map(u32::to_le_bytes).concat();
                [&entry.repeat(n)[..], &[0; 28], &vec![b'a'; longest], b".dll\0"].concat()
            })
        };
        assert_eq!(imports_not_read(ArtefactKind::Pe, &make(1000, 100)), 0);
        assert_eq!(imports_not_read(ArtefactKind::Pe, &make(1000, 1 << 20)), 1);
        crate::growth::assert_linear("libraries", 8_000, |n| make(n, n * 50), |file| _ = run(ArtefactKind::Pe, file));
    }

    /// Found by fuzzing: the sums overflowed.
    #[test]
    fn a_table_at_the_end_of_the_address_space_is_empty() {
        for back in [1, 2, 12, 16] {
            let table = Some(u64::MAX - back..u64::MAX);
            let tables = VersionTables { big_endian: false, defined: table.clone(), needed: table.clone(), names: table };
            assert!(tables.fit(ELF, &mut Budget::new(Limits::default())));
            assert_eq!(dynamic_tags(&|at, size| uint(ELF, at, size, false), 8, u64::MAX - back).2, 0);
        }
    }

    /// A file of 64 KB took 8 seconds, one of 64 MB hours.
    #[test]
    fn a_long_table_of_needed_versions_is_counted_and_not_walked() {
        // `n` libraries whose chains of `each` versions are one.
        let needs = |n: usize, each: u16| {
            let mut out = Vec::new();
            for i in 0..n {
                out.extend([1, 0]);
                out.extend(each.to_le_bytes());
                out.extend(1u32.to_le_bytes());
                out.extend((((n - i) * 16) as u32).to_le_bytes());
                out.extend((if i + 1 < n { 16u32 } else { 0 }).to_le_bytes());
            }
            out.extend([0, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
            out
        };
        let file = |needs: &[u8]| {
            let mut file = elf_of(&[(3, b"\0libx.so\0", 0, 0), (11, &symbols(1), 1, 24), (0xff, &[0, 0, 2, 0], 2, 2), (0xfe, needs, 1, 0)]);
            // An object file, which has no loaded parts.
            file[16] = 1;
            file
        };
        let (_, warnings) = run(ArtefactKind::Elf, &file(&needs(3, 7)));
        assert!(warnings.is_empty(), "{warnings:?}");
        let start = std::time::Instant::now();
        let (_, warnings) = run(ArtefactKind::Elf, &file(&needs(60_000, u16::MAX)));
        assert!(warnings.iter().any(|w| w.contains("symbol versions are too long")), "{warnings:?}");
        assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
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
