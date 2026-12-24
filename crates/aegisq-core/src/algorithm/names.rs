//! Reading algorithm names.
//!
//! A name is split into words of a fixed vocabulary, and the words are
//! classified. Every part of a name has to be understood before the name may
//! get a safe status: `SHA256withECNR` is not a SHA-256, and a name whose
//! public-key part is not in the vocabulary is `unknown`, never the digest
//! or cipher that happens to stand next to it.

use super::*;
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// One word of a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Word {
    /// A word of the vocabulary, in its canonical spelling.
    Known(&'static str),
    Number(u32),
    /// Text the vocabulary does not explain.
    Other,
}
use Word::{Known, Number, Other};

impl Word {
    fn is(self, word: &str) -> bool {
        matches!(self, Known(k) if k == word)
    }
}

/// Spellings with their canonical word. A spelling is matched inside a run of
/// letters and digits, but never splits a run of digits (`sha384` is not
/// `sha3` and `84`).
const VOCABULARY: &[(&str, &str)] = &[
    // Post-quantum
    ("mlkem", "mlkem"),
    ("kyber", "kyber"),
    ("mldsa", "mldsa"),
    ("hashmldsa", "hashmldsa"),
    ("dilithium", "dilithium"),
    ("slhdsa", "slhdsa"),
    ("hashslhdsa", "hashslhdsa"),
    ("sphincs", "sphincs"),
    ("sphincsplus", "sphincs"),
    ("fndsa", "fndsa"),
    ("falcon", "falcon"),
    ("falconpadded", "falcon"),
    ("sntrup", "sntrup"),
    ("ntru", "ntru"),
    ("ntruprime", "ntru"),
    ("ntruhps", "ntru"),
    ("ntruhrss", "ntru"),
    ("sntruprime", "ntru"),
    ("frodo", "frodokem"),
    ("frodokem", "frodokem"),
    ("efrodokem", "frodokem"),
    ("bike", "bike"),
    ("bikel", "bike"),
    ("hqc", "hqc"),
    ("mceliece", "mceliece"),
    ("classicmceliece", "mceliece"),
    ("xwing", "xwing"),
    ("lms", "lms"),
    ("hss", "lms"),
    ("xmss", "xmss"),
    ("xmssmt", "xmss"),
    ("sike", "sike"),
    ("sidh", "sike"),
    ("sikep", "sike"),
    ("sidhp", "sike"),
    ("rainbow", "rainbow"),
    // Public key: factoring and finite-field discrete logarithm
    ("rsa", "rsa"),
    ("rsassa", "rsa"),
    ("rsaes", "rsa"),
    ("krsa", "rsa"),
    ("arsa", "rsa"),
    ("rsae", "rsa"),
    ("rs256", "rsa"),
    ("rs384", "rsa"),
    ("rs512", "rsa"),
    ("ps256", "rsa"),
    ("ps384", "rsa"),
    ("ps512", "rsa"),
    ("dsa", "dsa"),
    ("dss", "dsa"),
    ("adss", "dsa"),
    ("ddsa", "dsa"),
    ("detdsa", "dsa"),
    ("dh", "dh"),
    ("dhu", "dh"),
    ("dhe", "dh"),
    ("edh", "dh"),
    ("adh", "dh"),
    ("kdh", "dh"),
    ("kdhe", "dh"),
    ("kedh", "dh"),
    ("ffdh", "dh"),
    ("ffdhe", "ffdhe"),
    ("modp", "modp"),
    ("diffiehellman", "dh"),
    ("dhkeyagreement", "dh"),
    ("dhies", "dh"),
    ("elgamal", "elgamal"),
    ("mqv", "mqv"),
    ("kcdsa", "kcdsa"),
    ("srp", "srp"),
    ("ksrp", "srp"),
    ("asrp", "srp"),
    ("schnorr", "schnorr"),
    ("bip340", "schnorr"),
    // Public key: elliptic curves
    ("ecdsa", "ecdsa"),
    ("aecdsa", "ecdsa"),
    ("ecddsa", "ecdsa"),
    ("detecdsa", "ecdsa"),
    ("es256", "ecdsa"),
    ("es384", "ecdsa"),
    ("es512", "ecdsa"),
    ("ecgdsa", "ecgdsa"),
    ("eckcdsa", "eckcdsa"),
    ("ecnr", "ecnr"),
    ("ecdh", "ecdh"),
    ("ecdhe", "ecdh"),
    ("eecdh", "ecdh"),
    ("aecdh", "ecdh"),
    ("kecdh", "ecdh"),
    ("kecdhe", "ecdh"),
    ("keecdh", "ecdh"),
    ("ecdhu", "ecdh"),
    ("ecdhc", "ecdh"),
    ("eccdh", "ecdh"),
    ("eccdhu", "ecdh"),
    ("ecdiffiehellman", "ecdh"),
    ("dhkem", "ecdh"),
    ("eccpwd", "eccpwd"),
    ("eckaeg", "eckaeg"),
    ("ecies", "ecies"),
    ("ies", "ecies"),
    ("ecmqv", "ecmqv"),
    ("eccsi", "eccsi"),
    ("ec", "ec"),
    ("ecc", "ec"),
    ("ecpublickey", "ec"),
    ("ecsecprimerandom", "ec"),
    ("ristretto255", "ec"),
    ("decaf448", "ec"),
    ("bn254", "ec"),
    ("wapip192v1", "ec"),
    ("bign", "ec"),
    ("sm2", "sm2"),
    ("sm2dsa", "sm2"),
    ("sm2sig", "sm2"),
    ("sm2pke", "sm2"),
    ("curvesm2", "curvesm2"),
    ("gostr3410", "gostsig"),
    ("gostr341001", "gostsig"),
    ("gostr341012", "gostsig"),
    ("gostr341112", "gostsig"),
    ("gost3410", "gostsig"),
    ("ecgost3410", "gostsig"),
    ("gost2001", "gostsig"),
    ("gost2012", "gostsig"),
    ("gostr34102012", "gostsig"),
    ("gc256a", "gostsig"),
    ("gc256b", "gostsig"),
    ("gc256c", "gostsig"),
    ("gc256d", "gostsig"),
    ("gc512a", "gostsig"),
    ("gc512b", "gostsig"),
    ("gc512c", "gostsig"),
    ("eddsa", "eddsa"),
    ("ed25519", "ed25519"),
    ("ed25519ph", "ed25519"),
    ("ed25519ctx", "ed25519"),
    ("edwards25519", "ed25519"),
    ("ed448", "ed448"),
    ("ed448ph", "ed448"),
    ("edwards448", "ed448"),
    ("xdh", "xdh"),
    ("x25519", "x25519"),
    ("curve25519", "x25519"),
    ("x448", "x448"),
    ("curve448", "x448"),
    ("bls", "bls"),
    ("bls12381", "bls"),
    ("bls12381g1", "bls"),
    ("bls12381g2", "bls"),
    // Symmetric ciphers
    ("aes", "aes"),
    ("rijndael", "rijndael"),
    ("chacha", "chacha20"),
    ("chacha20", "chacha20"),
    ("xchacha20", "chacha20"),
    ("3des", "3des"),
    ("des3", "3des"),
    ("tdes", "3des"),
    ("tdea", "3des"),
    ("desede", "3des"),
    ("desede3", "3des"),
    ("tripledes", "3des"),
    ("cbc3", "cbc3"),
    ("ede", "ede"),
    ("ede3", "ede"),
    ("des", "des"),
    ("des40", "des"),
    ("desx", "desx"),
    ("rc2", "rc2"),
    ("rc4", "rc4"),
    ("arc4", "rc4"),
    ("arcfour", "rc4"),
    ("blowfish", "blowfish"),
    ("bf", "blowfish"),
    ("cast5", "cast5"),
    ("cast128", "cast5"),
    ("idea", "idea"),
    ("skipjack", "skipjack"),
    ("seed", "seed"),
    ("camellia", "camellia"),
    ("aria", "aria"),
    ("sm4", "sm4"),
    ("28147", "gost28147"),
    ("gost28147", "gost28147"),
    ("gost", ""),
    ("gost89", "gost28147"),
    ("gost8912", "gost28147"),
    ("magma", "magma"),
    ("kuznyechik", "kuznyechik"),
    ("salsa20", "salsa20"),
    ("twofish", "twofish"),
    ("serpent", "serpent"),
    ("aegis", "aegis"),
    ("ascon", "ascon"),
    ("null", "null"),
    ("enull", "null"),
    // Modes
    ("gcm", "gcm"),
    ("gcmkw", "gcm"),
    ("ccm", "ccm"),
    ("cbc", "cbc"),
    ("ecb", "ecb"),
    ("ctr", "ctr"),
    ("cfb", "cfb"),
    ("ofb", "ofb"),
    ("ocb", "ocb"),
    ("siv", "siv"),
    ("xts", "xts"),
    ("kw", "kw"),
    // MACs
    ("hmac", "hmac"),
    ("umac", "umac"),
    ("cmac", "cmac"),
    ("gmac", "gmac"),
    ("kmac", "kmac"),
    ("siphash", "siphash"),
    ("poly1305", "poly1305"),
    // Hashes
    ("sha", "sha"),
    ("shake", "shake"),
    ("cshake", "cshake"),
    ("keccak", "keccak"),
    ("md2", "md2"),
    ("md4", "md4"),
    ("md5", "md5"),
    ("ripemd", "ripemd"),
    ("rmd", "ripemd"),
    ("blake2", "blake2"),
    ("blake2b", "blake2b"),
    ("blake2s", "blake2s"),
    ("blake2bp", "blake2b"),
    ("blake2sp", "blake2s"),
    ("blake3", "blake3"),
    ("whirlpool", "whirlpool"),
    ("tiger", "tiger"),
    ("sm3", "sm3"),
    ("gostr3411", "gosthash"),
    ("gost3411", "gosthash"),
    ("gost94", "gosthash"),
    ("gost12", "gosthash"),
    ("streebog", "gosthash"),
    // Key derivation
    ("pbkdf2", "pbkdf2"),
    ("pbkdf1", "pbe"),
    ("pbe", "pbe"),
    ("pbes1", "pbe"),
    ("pbes2", "pbe"),
    ("hkdf", "hkdf"),
    ("scrypt", "scrypt"),
    ("argon2", "argon2"),
    ("argon2i", "argon2i"),
    ("argon2d", "argon2d"),
    ("argon2id", "argon2id"),
    ("kdf", "kdf"),
    ("kdf1", "kdf"),
    ("kdf2", "kdf"),
    ("ckdf", "kdf"),
    ("concatkdf", "kdf"),
    // Protocol words with a meaning of their own
    ("tls", "tls"),
    ("tls13", "tls13"),
    ("ssl", "tls"),
    ("ssl3", "tls"),
    ("ssh", "ssh"),
    ("gss", "gss"),
    ("noise", "noise"),
    ("25519", "25519"),
    ("group", "group"),
    ("exchange", "exchange"),
    ("gex", "exchange"),
    ("with", "with"),
    ("psk", "psk"),
    ("kpsk", "psk"),
    ("apsk", "psk"),
    ("krb5", "krb5"),
    ("ck", "ck"),
    ("scsv", "scsv"),
    ("draft00", "draft"),
    ("draft", "draft"),
    // `x25519-kyber-512r3-sha256-d00@amazon.com`: Kyber's third round.
    ("d00", "draft"),
    ("r3", "r3"),
    // Words that say nothing about the algorithm
    ("none", ""),
    ("aead", ""),
    ("kem", ""),
    ("pq", ""),
    ("sign", ""),
    ("signature", ""),
    ("s160", ""),
    ("s224", ""),
    ("s256", ""),
    ("ksecattrkeytype", ""),
    ("cryptoserviceprovider", ""),
    ("anon", ""),
    ("export", ""),
    ("export1024", ""),
    ("exp", ""),
    ("exp1024", ""),
    ("and", ""),
    ("mgf", ""),
    ("mgf1", ""),
    ("mgf1p", ""),
    ("mgf1padding", ""),
    ("oaep", ""),
    ("oaeppadding", ""),
    ("pss", ""),
    ("pkcs", ""),
    ("pkcs1", ""),
    ("pkcs1padding", ""),
    ("pkcs5", ""),
    ("pkcs5padding", ""),
    ("pkcs7", ""),
    ("pkcs7padding", ""),
    ("padding", ""),
    ("pad", ""),
    ("nopadding", ""),
    ("iso10126padding", ""),
    ("iso10126", ""),
    ("ansi", ""),
    ("x923", ""),
    ("x962", ""),
    ("x963", ""),
    ("plain", ""),
    ("cvc", ""),
    ("etm", ""),
    ("cts", ""),
    ("eax", ""),
    ("cnt", ""),
    ("imit", ""),
    ("omac", ""),
    ("mgm", ""),
    ("wrap", ""),
    ("keywrap", ""),
    ("kwp", ""),
    ("cert", ""),
    ("sk", ""),
    ("webauthn", ""),
    ("prf", ""),
    ("prng", ""),
    ("es", ""),
    ("ss", ""),
    ("hybrid", ""),
    ("composite", ""),
    ("prehash", ""),
    ("ph", ""),
    ("pure", ""),
    ("simple", ""),
    ("robust", ""),
    ("128s", ""),
    ("128f", ""),
    ("192s", ""),
    ("192f", ""),
    ("256s", ""),
    ("256f", ""),
    ("128l", ""),
    ("bit", ""),
    ("bits", ""),
    ("key", ""),
    // ring and aws-lc-rs: `SHA1_FOR_LEGACY_USE_ONLY`.
    ("for", ""),
    ("legacy", ""),
    ("use", ""),
    ("only", ""),
    ("size", ""),
    ("ckm", ""),
    ("ckk", ""),
    ("ckd", ""),
    ("id", ""),
    ("oid", ""),
    ("nid", ""),
    ("evp", ""),
    ("alg", ""),
    ("algo", ""),
    ("algorithm", ""),
    ("algorithms", ""),
    ("algorithmname", ""),
    ("hash", ""),
    ("hashalgorithm", ""),
    ("hashalgorithmname", ""),
    ("hashes", ""),
    ("hashlib", ""),
    ("digest", ""),
    ("messagedigest", ""),
    ("checksum", ""),
    ("mac", ""),
    ("cipher", ""),
    ("ciphers", ""),
    ("crypto", ""),
    ("encryption", ""),
    ("encrypt", ""),
    ("decrypt", ""),
    ("mode", ""),
    ("block", ""),
    ("stream", ""),
    ("symmetric", ""),
    ("managed", ""),
    ("cng", ""),
    ("bcrypt", ""),
    ("openssl", ""),
    ("openssh", ""),
    ("golang", ""),
    ("org", ""),
    ("com", ""),
    ("www", ""),
    ("w3", ""),
    ("http", ""),
    ("https", ""),
    ("urn", ""),
    ("xmldsig", ""),
    ("xmldsig11", ""),
    ("xmlenc", ""),
    ("xmlenc11", ""),
    ("more", ""),
    ("nist", ""),
    ("secg", ""),
    ("other", ""),
    ("fips", ""),
    ("rfc", ""),
    ("jca", ""),
    ("sun", ""),
    ("bc", ""),
    ("new", ""),
    ("raw", ""),
    ("x", ""),
    ("v", ""),
    ("v0", ""),
    ("v1", ""),
    ("v2", ""),
    ("v3", ""),
    ("kb", ""),
    ("tls12", ""),
];

/// Spellings looked for inside a run of letters that the vocabulary does not
/// explain as a whole (`mysha256sum`). Short words are not in this list: they
/// are found in ordinary words.
const ANYWHERE: &[&str] = &[
    "mlkem",
    "kyber",
    "mldsa",
    "dilithium",
    "slhdsa",
    "sphincs",
    "ecdsa",
    "ecdhe",
    "ecdh",
    "elgamal",
    "diffiehellman",
    "ed25519",
    "ed448",
    "x25519",
    "curve25519",
    "x448",
    "curve448",
    "secp256k1",
    "secp256r1",
    "secp384r1",
    "secp521r1",
    "prime256v1",
    "nistp256",
    "nistp384",
    "nistp521",
    "aes",
    "chacha20",
    "blowfish",
    "3des",
    "desede",
    "tripledes",
    "rc4",
    "arcfour",
    "hmac",
    "pbkdf2",
    "hkdf",
    "scrypt",
    "argon2",
    "md4",
    "md5",
    "blake2",
    "blake3",
    "with",
];

/// Curves by any of their spellings: display name, CycloneDX name, classical
/// bits (SP 800-57 Part 1 Rev. 5 Table 2; RFC 5480 section 4) and OID.
pub(super) struct Curve {
    pub display: &'static str,
    pub cdx: &'static str,
    pub bits: u16,
    pub oid: &'static str,
    spellings: &'static [&'static str],
}

const fn curve(display: &'static str, cdx: &'static str, bits: u16, oid: &'static str, spellings: &'static [&'static str]) -> Curve {
    Curve { display, cdx, bits, oid, spellings }
}

/// OIDs: RFC 5480 section 2.1.1.1 (NIST), RFC 5639 section 4.1 (Brainpool),
/// the object table of OpenSSL (the others). An empty OID was not looked up.
const CURVES: &[Curve] = &[
    curve("P256", "nist/P-256", 128, "1.2.840.10045.3.1.7", &["p256", "curvep256", "secp256r1", "prime256v1", "nistp256", "ecp256"]),
    curve("P384", "nist/P-384", 192, "1.3.132.0.34", &["p384", "curvep384", "secp384r1", "nistp384", "ecp384"]),
    curve("P521", "nist/P-521", 256, "1.3.132.0.35", &["p521", "curvep521", "secp521r1", "nistp521", "ecp521"]),
    curve("P224", "nist/P-224", 112, "1.3.132.0.33", &["p224", "secp224r1", "nistp224", "ecp224"]),
    curve("P192", "nist/P-192", 80, "1.2.840.10045.3.1.1", &["p192", "secp192r1", "prime192v1", "nistp192", "ecp192"]),
    curve("P239v1", "x962/prime239v1", 112, "1.2.840.10045.3.1.4", &["prime239v1"]),
    curve("secp256k1", "secg/secp256k1", 128, "1.3.132.0.10", &["secp256k1", "k256", "p256k", "p256k1"]),
    curve("secp224k1", "secg/secp224k1", 112, "1.3.132.0.32", &["secp224k1"]),
    curve("secp192k1", "secg/secp192k1", 80, "1.3.132.0.31", &["secp192k1"]),
    curve("secp160r1", "secg/secp160r1", 80, "1.3.132.0.8", &["secp160r1"]),
    curve("secp160r2", "secg/secp160r2", 80, "1.3.132.0.30", &["secp160r2"]),
    curve("secp160k1", "secg/secp160k1", 80, "1.3.132.0.9", &["secp160k1"]),
    curve("brainpoolP160r1", "brainpool/brainpoolP160r1", 80, "1.3.36.3.3.2.8.1.1.1", &["brainpoolp160r1"]),
    curve("brainpoolP160t1", "brainpool/brainpoolP160t1", 80, "1.3.36.3.3.2.8.1.1.2", &["brainpoolp160t1"]),
    curve("brainpoolP192r1", "brainpool/brainpoolP192r1", 80, "1.3.36.3.3.2.8.1.1.3", &["brainpoolp192r1"]),
    curve("brainpoolP192t1", "brainpool/brainpoolP192t1", 80, "1.3.36.3.3.2.8.1.1.4", &["brainpoolp192t1"]),
    curve("brainpoolP224r1", "brainpool/brainpoolP224r1", 112, "1.3.36.3.3.2.8.1.1.5", &["brainpoolp224r1"]),
    curve("brainpoolP224t1", "brainpool/brainpoolP224t1", 112, "1.3.36.3.3.2.8.1.1.6", &["brainpoolp224t1"]),
    curve(
        "brainpoolP256r1",
        "brainpool/brainpoolP256r1",
        128,
        "1.3.36.3.3.2.8.1.1.7",
        &["brainpoolp256r1", "brainpoolp256r1tls13", "ecp256bp", "bp256"],
    ),
    curve("brainpoolP256t1", "brainpool/brainpoolP256t1", 128, "1.3.36.3.3.2.8.1.1.8", &["brainpoolp256t1"]),
    curve("brainpoolP320r1", "brainpool/brainpoolP320r1", 128, "1.3.36.3.3.2.8.1.1.9", &["brainpoolp320r1"]),
    curve("brainpoolP320t1", "brainpool/brainpoolP320t1", 128, "1.3.36.3.3.2.8.1.1.10", &["brainpoolp320t1"]),
    curve(
        "brainpoolP384r1",
        "brainpool/brainpoolP384r1",
        192,
        "1.3.36.3.3.2.8.1.1.11",
        &["brainpoolp384r1", "brainpoolp384r1tls13", "ecp384bp", "bp384"],
    ),
    curve("brainpoolP384t1", "brainpool/brainpoolP384t1", 192, "1.3.36.3.3.2.8.1.1.12", &["brainpoolp384t1"]),
    curve(
        "brainpoolP512r1",
        "brainpool/brainpoolP512r1",
        256,
        "1.3.36.3.3.2.8.1.1.13",
        &["brainpoolp512r1", "brainpoolp512r1tls13", "ecp512bp", "bp512"],
    ),
    curve("brainpoolP512t1", "brainpool/brainpoolP512t1", 256, "1.3.36.3.3.2.8.1.1.14", &["brainpoolp512t1"]),
    curve("sm2p256v1", "other/sm2p256v1", 128, "", &["sm2p256v1", "curvesm2"]),
    curve("FRP256v1", "other/FRP256v1", 128, "", &["frp256v1"]),
    curve("sect163k1", "secg/sect163k1", 80, "1.3.132.0.1", &["sect163k1", "k163", "nistk163"]),
    curve("sect163r1", "secg/sect163r1", 80, "1.3.132.0.2", &["sect163r1"]),
    curve("sect163r2", "secg/sect163r2", 80, "1.3.132.0.15", &["sect163r2", "b163", "nistb163"]),
    curve("sect233k1", "secg/sect233k1", 112, "1.3.132.0.26", &["sect233k1", "k233", "nistk233"]),
    curve("sect233r1", "secg/sect233r1", 112, "1.3.132.0.27", &["sect233r1", "b233", "nistb233"]),
    curve("sect239k1", "secg/sect239k1", 112, "1.3.132.0.3", &["sect239k1"]),
    curve("sect283k1", "secg/sect283k1", 128, "1.3.132.0.16", &["sect283k1", "k283", "nistk283"]),
    curve("sect283r1", "secg/sect283r1", 128, "1.3.132.0.17", &["sect283r1", "b283", "nistb283"]),
    curve("sect409k1", "secg/sect409k1", 192, "1.3.132.0.36", &["sect409k1", "k409", "nistk409"]),
    curve("sect409r1", "secg/sect409r1", 192, "1.3.132.0.37", &["sect409r1", "b409", "nistb409"]),
    curve("sect571k1", "secg/sect571k1", 256, "1.3.132.0.38", &["sect571k1", "k571", "nistk571"]),
    curve("sect571r1", "secg/sect571r1", 256, "1.3.132.0.39", &["sect571r1", "b571", "nistb571"]),
];

/// The curve named in `raw`, or whose OID `raw` is.
pub(super) fn canonical_curve(raw: &str) -> Option<&'static Curve> {
    if let Some(c) = CURVES.iter().find(|c| !c.oid.is_empty() && c.oid == raw) {
        return Some(c);
    }
    curve_in(&words(&normalise(raw)))
}

fn curve_in(words: &[Word]) -> Option<&'static Curve> {
    words.iter().find_map(|w| match w {
        Known(k) => CURVES.iter().find(|c| c.spellings.contains(k)),
        _ => None,
    })
}

// ---------------------------------------------------------------------------
// Splitting a name into words
// ---------------------------------------------------------------------------

/// Lowercase, `-` for `_`, and without the `@domain` of a private SSH name.
fn normalise(raw: &str) -> String {
    let s = raw.trim().trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase().replace('_', "-");
    let s = match s.split_once('@') {
        Some((name, _)) if !name.is_empty() => name.to_string(),
        _ => s,
    };
    // `gss-group14-sha256-toWM5Slw5Ew8Mqkay+al2g==` (RFC 4462 section 2.1):
    // the last part is a hash in base64, not a name.
    match s.strip_prefix("gss-") {
        Some(rest) => format!("gss-{}", rest.split('-').take(2).collect::<Vec<_>>().join("-")),
        None => s,
    }
}

/// Parts that a separator splits although they are one word: `ML-KEM`,
/// `P-256`, `Diffie-Hellman`.
fn joined(a: &str, b: &str) -> bool {
    match a {
        "ml" | "hashml" => b.starts_with("kem") || b.starts_with("dsa"),
        "slh" | "hashslh" | "fn" => b.starts_with("dsa"),
        "p" | "k" | "b" => b.starts_with(|c: char| c.is_ascii_digit()),
        "x" => b == "wing",
        "el" => b == "gamal",
        "triple" => b.starts_with("des"),
        "diffie" => b.starts_with("hellman"),
        "no" => b.starts_with("padding"),
        "ecka" => b.starts_with("eg"),
        _ => false,
    }
}

fn chunks(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in s.split(|c: char| !c.is_ascii_alphanumeric()).filter(|p| !p.is_empty()) {
        match out.last_mut() {
            Some(last) if joined(last, part) => last.push_str(part),
            _ => out.push(part.to_string()),
        }
    }
    out
}

fn words(s: &str) -> Vec<Word> {
    let mut out = Vec::new();
    // Text of a script this vocabulary does not cover explains nothing.
    if !s.is_ascii() {
        out.push(Other);
    }
    for chunk in chunks(s) {
        out.extend(split_chunk(&chunk));
    }
    out
}

/// Split one run of letters and digits. When the vocabulary explains all of
/// it, the split with the fewest words is used; otherwise only the spellings
/// in [`ANYWHERE`], `sha` before a number, `rsa` at either end and `dsa` after
/// `with` count.
fn split_chunk(chunk: &str) -> Vec<Word> {
    let whole = split_with(chunk, |_, _| true);
    if !whole.contains(&Other) {
        return whole;
    }
    split_with(chunk, |at, spelling| {
        let end = at + spelling.len();
        match spelling {
            "sha" => chunk.as_bytes().get(end).is_some_and(u8::is_ascii_digit),
            "rsa" => at == 0 || end == chunk.len(),
            "dsa" => chunk[..at].ends_with("with"),
            _ => ANYWHERE.contains(&spelling),
        }
    })
}

/// The vocabulary and the curves by their first byte: a name can be as long as
/// a line of a scanned file.
static SPELLINGS: LazyLock<Vec<Vec<(&'static str, &'static str)>>> = LazyLock::new(|| {
    let mut by_first = vec![Vec::new(); 256];
    let curves = CURVES.iter().flat_map(|c| c.spellings).map(|s| (*s, *s));
    for (spelling, canonical) in VOCABULARY.iter().copied().chain(curves) {
        by_first[usize::from(spelling.as_bytes()[0])].push((spelling, canonical));
    }
    by_first
});

/// The cheapest split of `chunk` into numbers and the spellings `allowed`
/// accepts at their place, by unexplained characters and then by words.
fn split_with(chunk: &str, allowed: impl Fn(usize, &'static str) -> bool) -> Vec<Word> {
    let bytes = chunk.as_bytes();
    let n = bytes.len();
    let digit = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_digit);
    // No word starts or ends inside a run of digits.
    let edge = |i: usize| i == 0 || i == n || !(digit(i - 1) && digit(i));
    // best[i]: unexplained characters and words from `i` on, and the word
    // that starts there with its end.
    type Step = (usize, usize, Option<(Word, usize)>);
    let mut best: Vec<Step> = vec![(0, 0, None); n + 1];
    for i in (0..n).rev() {
        let mut choice = (best[i + 1].0 + 1, best[i + 1].1, None);
        if edge(i) {
            let mut take = |word: Word, end: usize| {
                let (unexplained, words) = (best[end].0, best[end].1 + 1);
                if (unexplained, words) < (choice.0, choice.1) {
                    choice = (unexplained, words, Some((word, end)));
                }
            };
            for &(spelling, canonical) in &SPELLINGS[usize::from(bytes[i])] {
                let end = i + spelling.len();
                if bytes[i..].starts_with(spelling.as_bytes()) && edge(end) && allowed(i, spelling) {
                    take(Known(canonical), end);
                }
            }
            // After the vocabulary, which has the names `25519` and `28147`.
            if digit(i) {
                let end = (i..n).find(|&j| !digit(j)).unwrap_or(n);
                take(Number(chunk[i..end].parse().unwrap_or(u32::MAX)), end);
            }
        }
        best[i] = choice;
    }
    let (mut out, mut i) = (Vec::new(), 0);
    while i < n {
        match best[i].2 {
            Some((word, end)) => {
                out.push(word);
                i = end;
            }
            None => {
                if out.last() != Some(&Other) {
                    out.push(Other);
                }
                i += 1;
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Classifying the words
// ---------------------------------------------------------------------------

/// The words of a name, with the questions the classification asks.
struct Name<'a> {
    words: &'a [Word],
}

impl Name<'_> {
    fn has(&self, word: &str) -> bool {
        self.position(word).is_some()
    }
    fn any(&self, words: &[&str]) -> bool {
        words.iter().any(|w| self.has(w))
    }
    fn position(&self, word: &str) -> Option<usize> {
        self.words.iter().position(|w| w.is(word))
    }
    /// The number directly after `word`.
    fn number_after(&self, word: &str) -> Option<u32> {
        self.words.iter().enumerate().filter(|(_, w)| w.is(word)).find_map(|(i, _)| self.number_at(i + 1))
    }
    fn number_at(&self, i: usize) -> Option<u32> {
        match self.words.get(i) {
            Some(Number(n)) => Some(*n),
            _ => None,
        }
    }
    fn numbers(&self) -> impl Iterator<Item = u32> + '_ {
        self.words.iter().filter_map(|w| match w {
            Number(n) => Some(*n),
            _ => None,
        })
    }
    fn unexplained(&self) -> bool {
        self.words.contains(&Other) || (self.has("r3") && !self.has("kyber"))
    }
}

/// Moduli that are read as a key size wherever they stand in a name. Other
/// numbers are digest sizes, such as the 512 of `RSA-OAEP-512` (DA-5).
const MODULI: &[u32] = &[1024, 1536, 2048, 3072, 4096, 6144, 7680, 8192, 15360, 16384];

/// The modulus size after `word` or anywhere else in the name.
fn modulus(name: &Name, word: &str) -> Option<u32> {
    name.number_after(word).filter(|b| *b >= 512).or_else(|| name.numbers().find(|n| MODULI.contains(n)))
}

/// The group of a numbered Diffie-Hellman group (IANA "Transform Type 4", the
/// numbers SSH uses too): RFC 2409, RFC 3526, RFC 5114, RFC 5903, RFC 8031.
fn numbered_group(n: u32) -> Algorithm {
    match n {
        1 | 2 | 22 => {
            // SSH calls the 1024-bit Oakley group 2 `group1` (RFC 4253 section 8.1).
            dh(Some(1024))
        }
        5 => dh(Some(1536)),
        14 | 23 | 24 => dh(Some(2048)),
        15 => dh(Some(3072)),
        16 => dh(Some(4096)),
        17 => dh(Some(6144)),
        18 => dh(Some(8192)),
        19 => ecdh(Some("P-256")),
        20 => ecdh(Some("P-384")),
        21 => ecdh(Some("P-521")),
        25 => ecdh(Some("P-192")),
        26 => ecdh(Some("P-224")),
        31 => x25519(),
        32 => x448(),
        _ => dh(None),
    }
}

/// Every classical public-key algorithm the words name: key establishment
/// first, then signatures.
fn public_key(name: &Name) -> Vec<Algorithm> {
    let mut out: Vec<Algorithm> = Vec::new();
    let mut push = |a: Algorithm| {
        if !out.iter().any(|b| b.name == a.name) {
            out.push(a);
        }
    };
    let curve = curve_in(name.words);
    let curve_name = curve.map(|c| c.display);
    let group = name.number_after("group").filter(|_| name.any(&["dh", "gss"]));

    if let Some(n) = group {
        push(numbered_group(n));
    }
    for word in ["ffdhe", "modp"] {
        if name.has(word) {
            push(dh(name.number_after(word)));
        }
    }
    if name.has("x25519") || name.has("noise") && name.has("25519") {
        push(x25519());
    }
    if name.has("x448") || name.has("noise") && name.numbers().any(|n| n == 448) {
        push(x448());
    }
    if name.has("ecdh") && !name.any(&["x25519", "x448"]) {
        push(ecdh(curve_name));
    }
    if name.has("dh") && group.is_none() && !name.any(&["ffdhe", "modp"]) {
        push(dh(modulus(name, "dh")));
    }
    if name.has("gss") && name.has("exchange") {
        push(dh(None));
    }
    for (word, display, family, primitive) in OTHER_PUBLIC_KEY {
        if name.has(word) {
            push(Algorithm::new(*display, *family, *primitive, QuantumStatus::QuantumVulnerable));
        }
    }
    if name.has("sm2") {
        push(sm2());
    }
    if name.has("xdh") && !name.any(&["x25519", "x448"]) {
        push(xdh());
    }
    if name.has("ed25519") {
        push(ed25519());
    }
    if name.has("ed448") {
        push(ed448());
    }
    if name.has("eddsa") && !name.any(&["ed25519", "ed448"]) {
        push(eddsa());
    }
    if name.has("ecdsa") {
        push(ecdsa(curve_name));
    }
    if name.has("rsa") {
        push(rsa(modulus(name, "rsa")));
    }
    if name.has("dsa") {
        push(dsa());
    }
    if out.is_empty() {
        // A bare curve is most often an ECDHE group in a TLS or SSH setting.
        if let Some(c) = curve {
            return vec![ecdh(Some(c.display))];
        }
        if name.has("ec") {
            return vec![ec_public_key("")];
        }
    }
    out
}

/// Public-key algorithms without a constructor of their own. All of them rest
/// on a discrete logarithm. The family is the one with the same problem and
/// use, or `Other` where the name does not say which group is used.
const OTHER_PUBLIC_KEY: &[(&str, &str, Family, Primitive)] = &[
    ("eccpwd", "ECCPWD", Family::Ecdh, Primitive::KeyAgree),
    ("eckaeg", "ECKA-EG", Family::Ecdh, Primitive::KeyAgree),
    ("ecies", "ECIES", Family::Ecdh, Primitive::Pke),
    ("ecmqv", "ECMQV", Family::Ecdh, Primitive::KeyAgree),
    ("mqv", "MQV", Family::Dh, Primitive::KeyAgree),
    ("elgamal", "ElGamal", Family::Dh, Primitive::Pke),
    ("srp", "SRP", Family::Dh, Primitive::KeyAgree),
    ("ecgdsa", "ECGDSA", Family::Ecdsa, Primitive::Signature),
    ("eckcdsa", "ECKCDSA", Family::Ecdsa, Primitive::Signature),
    ("ecnr", "ECNR", Family::Ecdsa, Primitive::Signature),
    ("eccsi", "ECCSI", Family::Ecdsa, Primitive::Signature),
    ("gostsig", "GOST R 34.10", Family::Ecdsa, Primitive::Signature),
    ("kcdsa", "KCDSA", Family::Dsa, Primitive::Signature),
    ("schnorr", "Schnorr", Family::Other, Primitive::Signature),
    ("bls", "BLS", Family::Other, Primitive::Signature),
];

/// Every digest the words name, `SHA` alone being SHA-1 as in the JCA. A size
/// that no standard defines gives `unknown`.
fn digests(name: &Name) -> Vec<Algorithm> {
    let mut out: Vec<Algorithm> = Vec::new();
    let unsized_sha = |family: &str, f: Family| unknown(&format!("{family} (unrecognised size)"), f, Primitive::Hash);
    for (i, w) in name.words.iter().enumerate() {
        let Known(word) = w else { continue };
        let next = name.number_at(i + 1);
        let after = name.number_at(i + 2);
        let sha2_size = |size: Option<u32>, truncated: Option<u32>| match (size, truncated) {
            (Some(512), Some(224)) | (Some(512224), _) => sha512_t(224),
            (Some(512), Some(256)) | (Some(512256), _) => sha512_t(256),
            // Cut to another length (`SHA-256/64` of RFC 9054), too short to
            // resist collisions. An HMAC can be cut without that loss.
            (Some(size), Some(cut)) if cut < size && !name.has("hmac") => unsized_sha("SHA-2", Family::Sha2),
            (Some(b @ (224 | 256 | 384 | 512)), _) => sha2(b as u16),
            _ => unsized_sha("SHA-2", Family::Sha2),
        };
        let a = match *word {
            "sha" => match next {
                None | Some(1 | 160) => sha1(),
                Some(2) => sha2_size(after, name.number_at(i + 3)),
                // `sha3` without a size is read as the common SHA3-256.
                Some(3) => match after {
                    None => sha3(256),
                    Some(b @ (224 | 256 | 384 | 512)) => sha3(b as u16),
                    Some(_) => unsized_sha("SHA-3", Family::Sha3),
                },
                Some(b @ (3224 | 3256 | 3384 | 3512)) => sha3((b - 3000) as u16),
                size => sha2_size(size, after),
            },
            "shake" => match next {
                Some(b @ (128 | 256)) => shake(b as u16),
                _ => unsized_sha("SHAKE", Family::Sha3),
            },
            "md2" => md2(),
            "md4" => md4(),
            "md5" => md5(),
            "ripemd" => ripemd(next.filter(|b| matches!(b, 128 | 160 | 256 | 320)).map(|b| b as u16)),
            "blake2" | "blake2b" | "blake2s" => blake2(next.and_then(|b| u16::try_from(b).ok())),
            "blake3" => blake3(),
            "cshake" | "keccak" => unknown("Keccak", Family::Sha3, Primitive::Hash),
            "whirlpool" => unknown("Whirlpool", Family::Other, Primitive::Hash),
            "tiger" => unknown("Tiger", Family::Other, Primitive::Hash),
            "sm3" => unknown("SM3", Family::Other, Primitive::Hash),
            "gosthash" => unknown("GOST R 34.11", Family::Other, Primitive::Hash),
            _ => continue,
        };
        if !out.iter().any(|b| b.name == a.name) {
            out.push(a);
        }
    }
    out
}

fn aes_mode(name: &Name) -> Option<&'static str> {
    let siv = name.position("gcm").is_some_and(|i| name.words.get(i + 1) == Some(&Known("siv")));
    if siv {
        return Some("gcm-siv");
    }
    ["gcm", "ccm", "cbc", "ecb", "ctr", "cfb", "ofb", "ocb", "siv", "xts", "kw"].into_iter().find(|m| name.has(m))
}

/// The symmetric cipher the words name.
fn cipher(name: &Name) -> Option<Algorithm> {
    let key_bits = |word: &str| name.number_after(word).filter(|b| matches!(b, 128 | 192 | 256)).map(|b| b as u16);
    let has = |w: &str| name.has(w);
    Some(if has("chacha20") {
        chacha20_poly1305()
    } else if has("aes") {
        aes(key_bits("aes"), aes_mode(name))
    } else if has("rijndael") {
        // Rijndael's number can be the block size, which AES does not have.
        aes(None, aes_mode(name))
    } else if has("3des") || has("des") && name.any(&["cbc3", "ede"]) {
        triple_des()
    } else if has("desx") {
        old_cipher("DESX", 64)
    } else if has("des") {
        des()
    } else if has("rc4") {
        rc4()
    } else if has("rc2") {
        old_cipher("RC2", 64)
    } else if has("blowfish") {
        blowfish()
    } else if has("cast5") {
        old_cipher("CAST5", 64)
    } else if has("idea") {
        old_cipher("IDEA", 64)
    } else if has("gost28147") {
        old_cipher("GOST 28147-89", 64)
    } else if has("magma") {
        old_cipher("Magma", 64)
    } else if has("skipjack") {
        old_cipher("Skipjack", 64)
    } else if has("seed") {
        other_cipher("SEED", Some(128))
    } else if has("sm4") {
        other_cipher("SM4", Some(128))
    } else if has("camellia") {
        other_cipher("Camellia", key_bits("camellia"))
    } else if has("aria") {
        other_cipher("ARIA", key_bits("aria"))
    } else {
        let (_, display) = [
            ("kuznyechik", "Kuznyechik"),
            ("salsa20", "Salsa20"),
            ("twofish", "Twofish"),
            ("serpent", "Serpent"),
            ("aegis", "AEGIS"),
            ("ascon", "Ascon"),
        ]
        .into_iter()
        .find(|(w, _)| has(w))?;
        other_cipher(display, None)
    })
}

/// Unknown rather than one of its parts, and with what is broken in it.
fn not_understood(parts: Vec<Algorithm>) -> Vec<Algorithm> {
    let broken = |a: &Algorithm| a.status == QuantumStatus::ClassicallyBroken;
    let (mut out, rest): (Vec<_>, Vec<_>) = parts.into_iter().partition(broken);
    out.push(unrecognised_name());
    out.extend(rest.into_iter().filter(|a| a.status == QuantumStatus::ReducedMargin));
    out
}

/// Names whose text does not say what they mean: JOSE (RFC 7518, RFC 8037,
/// RFC 9864), Kerberos and a few values of settings.
fn exact(s: &str) -> Option<Vec<Algorithm>> {
    let kw = |bits, mode| vec![aes(Some(bits), Some(mode))];
    Some(match s {
        "rs1" => vec![rsa(None), sha1()],
        "rs256" | "rs384" | "rs512" | "ps256" | "ps384" | "ps512" => vec![rsa(None)],
        "es256" | "esp256" => vec![ecdsa(Some("P-256"))],
        "es384" | "esp384" => vec![ecdsa(Some("P-384"))],
        "es512" | "esp512" => vec![ecdsa(Some("P-521"))],
        "es256k" => vec![ecdsa(Some("secp256k1"))],
        "esb256" => vec![ecdsa(Some("brainpoolP256r1"))],
        "esb320" => vec![ecdsa(Some("brainpoolP320r1"))],
        "esb384" => vec![ecdsa(Some("brainpoolP384r1"))],
        "esb512" => vec![ecdsa(Some("brainpoolP512r1"))],
        // An encryption type of Kerberos (RFC 3961), not a TLS suite.
        "des-cbc-md5" => vec![des(), md5()],
        "hs256" => vec![hmac(&sha2(256))],
        "hs384" => vec![hmac(&sha2(384))],
        "hs512" => vec![hmac(&sha2(512))],
        "a128kw" => kw(128, "kw"),
        "a192kw" => kw(192, "kw"),
        "a256kw" => kw(256, "kw"),
        "a128gcm" | "a128gcmkw" => kw(128, "gcm"),
        "a192gcm" | "a192gcmkw" => kw(192, "gcm"),
        "a256gcm" | "a256gcmkw" => kw(256, "gcm"),
        "a128cbc-hs256" => kw(128, "cbc"),
        "a192cbc-hs384" => kw(192, "cbc"),
        "a256cbc-hs512" => kw(256, "cbc"),
        "pbes2-hs256+a128kw" => vec![kdf("PBKDF2", Some(&sha2(256))), aes(Some(128), Some("kw"))],
        "pbes2-hs384+a192kw" => vec![kdf("PBKDF2", Some(&sha2(384))), aes(Some(192), Some("kw"))],
        "pbes2-hs512+a256kw" => vec![kdf("PBKDF2", Some(&sha2(512))), aes(Some(256), Some("kw"))],
        "ecdh-es+a128kw" | "ecdh-es+a192kw" | "ecdh-es+a256kw" => vec![ecdh(None)],
        // Names [`Algorithm::name`] uses that say more than their words.
        "signature (key-dependent)" => vec![key_dependent_signature()],
        "unrecognised algorithm name" => vec![unrecognised_name()],
        "unrecognised key exchange" => vec![unrecognised_key_exchange()],
        "null cipher" => vec![no_encryption()],
        "gost r 34.10" => return Some(public_key(&Name { words: &[Known("gostsig")] })),
        _ => return None,
    })
}

/// Identify every algorithm named in `raw`.
///
/// Handles plain names (`RSA-2048`, `secp256k1`, `ML-KEM-768`), JCA strings
/// (`SHA256withECDSA`, `AES/ECB/PKCS5Padding`), OpenSSL / IANA TLS cipher
/// suites (`ECDHE-RSA-AES128-GCM-SHA256`, `TLS_AES_256_GCM_SHA384`), TLS
/// group names (`X25519MLKEM768`), SSH algorithm names
/// (`curve25519-sha256`, `sntrup761x25519-sha512@openssh.com`) and JOSE
/// identifiers (`RS256`, `ES256K`, `EdDSA`).
///
/// A name that says something about cryptography but is not understood as a
/// whole gives an algorithm of status `unknown`; a name that says nothing
/// about it gives an empty list.
pub fn identify_all(raw: &str) -> Vec<Algorithm> {
    // A list of names is more than one name. `:` and `,` always separate;
    // `/` and spaces do so in a list of TLS groups, but not in
    // `AES/GCM/NoPadding`.
    let groups = raw.contains('?') || raw.contains(" / ") || {
        let s = normalise(raw);
        let words = words(&s);
        Name { words: &words }.any(POST_QUANTUM)
    };
    let list = |c: char| matches!(c, ':' | ',' | ';') || groups && (c == '/' || c.is_whitespace());
    if raw.contains(list) {
        let names = if groups { tls_group_list(raw).names } else { raw.split(list).map(|s| s.trim().to_string()).collect() };
        let parts: Vec<Vec<Algorithm>> = names.iter().filter(|n| !n.is_empty()).map(|n| identify_one(n)).collect();
        // `rsa:3072` and `ML-KEM 768` are one name: a part of them says
        // nothing. A removed group (`-X25519`) leaves a shorter list.
        if !parts.is_empty() && parts.iter().all(|p| !p.is_empty()) && (parts.len() > 1 || raw.contains(":-")) {
            let mut out: Vec<Algorithm> = Vec::new();
            for a in parts.into_iter().flatten() {
                if !out.contains(&a) {
                    out.push(a);
                }
            }
            return out;
        }
    }
    identify_one(raw)
}

fn identify_one(raw: &str) -> Vec<Algorithm> {
    let s = normalise(raw);
    if let Some(found) = exact(&s) {
        return found;
    }
    let words = words(&s);
    let name = Name { words: &words };
    if let Some(found) = post_quantum(&s, &name) {
        return found;
    }
    if let Some(found) = suite(raw, &s, &name) {
        return found;
    }

    // --- Classical public key, with what is broken or weak beside it ---
    let mut out = public_key(&name);
    let weak = |a: &Algorithm| matches!(a.status, QuantumStatus::ClassicallyBroken | QuantumStatus::ReducedMargin);
    let mut hashes = digests(&name);
    if !out.is_empty() {
        if name.any(&["kdf", "hkdf"]) {
            // A digest in a key derivation needs no collision resistance.
            hashes = hashes.iter().map(|h| kdf(if name.has("hkdf") { "HKDF" } else { "KDF" }, Some(h))).collect();
        } else if name.has("ssh") && name.has("rsa") && hashes.is_empty() {
            // `ssh-rsa` and its certificates sign with SHA-1 (RFC 8332).
            hashes.push(sha1());
        }
        out.extend(hashes.into_iter().filter(|h| h.status == QuantumStatus::ClassicallyBroken));
        out.extend(cipher(&name).filter(weak));
        return out;
    }

    // --- Symmetric ciphers, MACs, key derivation and digests ---
    let hash = hashes.first();
    if name.has("pbe") {
        out.push(kdf("PBE", hash));
        out.extend(cipher(&name));
    } else if let Some(c) = cipher(&name) {
        out.push(c);
        if name.has("hmac") {
            out.extend(hashes.iter().map(hmac).filter(weak));
        } else {
            out.extend(hashes.into_iter().filter(|h| h.status == QuantumStatus::ClassicallyBroken));
        }
    } else if let Some((_, display)) = KDFS.iter().find(|(w, _)| name.has(w)) {
        out.push(kdf(display, hash));
    } else if name.has("hmac") {
        if hashes.is_empty() {
            out.push(unknown("HMAC", Family::Hmac, Primitive::Mac));
        }
        out.extend(hashes.iter().map(hmac));
    } else if name.has("umac") {
        out.push(umac(name.number_after("umac")));
    } else if let Some((_, display)) =
        [("cmac", "CMAC"), ("gmac", "GMAC"), ("kmac", "KMAC"), ("siphash", "SipHash"), ("poly1305", "Poly1305")]
            .iter()
            .find(|(w, _)| name.has(w))
    {
        out.push(unknown(display, Family::Other, Primitive::Mac));
    } else {
        out.extend(hashes);
    }
    // `gss-` names a key exchange and `Noise_` a handshake: the public-key
    // part is there and was not understood.
    if !out.is_empty() && (name.unexplained() || name.any(&["gss", "noise", "krb5"])) {
        return not_understood(out);
    }
    out
}

const KDFS: &[(&str, &str)] = &[
    ("pbkdf2", "PBKDF2"),
    ("hkdf", "HKDF"),
    ("scrypt", "SCRYPT"),
    ("argon2id", "ARGON2ID"),
    ("argon2i", "ARGON2I"),
    ("argon2d", "ARGON2D"),
    ("argon2", "ARGON2"),
    ("kdf", "KDF"),
];

// ---------------------------------------------------------------------------
// Post-quantum and hybrid names
// ---------------------------------------------------------------------------

const POST_QUANTUM: &[&str] = &[
    "mlkem",
    "kyber",
    "mldsa",
    "hashmldsa",
    "dilithium",
    "slhdsa",
    "hashslhdsa",
    "sphincs",
    "fndsa",
    "falcon",
    "sntrup",
    "ntru",
    "frodokem",
    "bike",
    "hqc",
    "mceliece",
    "xwing",
    "lms",
    "xmss",
    "sike",
    "rainbow",
];

/// Post-quantum schemes AegisQ names but does not rate: not standardised by
/// NIST, or (LMS and XMSS, SP 800-208) safe only when the signer never reuses
/// a one-time key, which a name does not show.
const UNRATED_POST_QUANTUM: &[(&str, &str, Primitive)] = &[
    ("sntrup", "Streamlined NTRU Prime", Primitive::Kem),
    ("ntru", "NTRU", Primitive::Kem),
    ("frodokem", "FrodoKEM", Primitive::Kem),
    ("bike", "BIKE", Primitive::Kem),
    ("hqc", "HQC", Primitive::Kem),
    ("mceliece", "Classic McEliece", Primitive::Kem),
    ("xwing", "X-Wing", Primitive::Kem),
    ("lms", "LMS", Primitive::Signature),
    ("xmss", "XMSS", Primitive::Signature),
];

fn post_quantum(s: &str, name: &Name) -> Option<Vec<Algorithm>> {
    if !name.any(POST_QUANTUM) {
        return None;
    }
    // Parameter set: the first number after the scheme's name, if the scheme
    // has such a set. `mlkem768x25519-sha512` is not ML-KEM-512, and a name
    // without a set gets none.
    let set = |word: &str, sets: &[u32]| {
        let at = name.position(word)?;
        name.number_at(at + 1).filter(|n| sets.contains(n)).map(|n| n as u16)
    };
    // The classical half, read without the post-quantum name and its set.
    let classical = {
        let mut rest: Vec<Word> = Vec::new();
        let mut skip_number = false;
        for w in name.words {
            let pq = matches!(w, Known(k) if POST_QUANTUM.contains(k));
            if !pq && !(skip_number && matches!(w, Number(_))) {
                rest.push(*w);
            }
            skip_number = pq;
        }
        let mut keys = public_key(&Name { words: &rest });
        // `mldsa44_pss2048` leaves RSA out.
        if keys.is_empty() && s.contains("pss") {
            keys.extend(rest.iter().find_map(|w| match w {
                Number(n) if MODULI.contains(n) => Some(rsa(Some(*n))),
                _ => None,
            }));
        }
        keys
    };
    // What is not understood may be the classical half, or another scheme.
    let checked = |a: Algorithm| {
        let understood = !name.unexplained() && !name.has("25519");
        if understood || !a.status.is_pq_safe() {
            a
        } else {
            unrecognised_variant(a)
        }
    };

    for (word, draft) in [("mlkem", false), ("kyber", true)] {
        if name.has(word) {
            let set = set(word, &[512, 768, 1024]);
            return Some(vec![match (classical.is_empty(), draft) {
                (true, false) => checked(ml_kem(set.unwrap_or(0))),
                (true, true) => checked(kyber(set)),
                // Its other half is understood, so `25519` is explained. A name
                // that only contains a hybrid's name (`notx25519mlkem768`) is
                // not that hybrid (U6-F11).
                (false, _) if name.unexplained() => unrecognised_variant(hybrid_of(set, draft, name, &classical)),
                (false, _) => hybrid_of(set, draft, name, &classical),
            }]);
        }
    }
    // tinyssh and OpenSSH 8.0 used sntrup4591761 before sntrup761 (RFC 9941).
    if name.has("sntrup") && name.has("x25519") {
        match name.number_after("sntrup") {
            Some(761) => return Some(vec![checked(hybrid_kem("sntrup761x25519-sha512", 1))]),
            Some(4591761) => return Some(vec![checked(hybrid_kem("sntrup4591761x25519-sha512", 1))]),
            _ => {}
        }
    }

    // The pre-hash versions: `HashML-DSA-65`, `id-hash-ml-dsa-65-with-sha512`,
    // `CKM_HASH_SLH_DSA_SHA256`.
    let prehash = name.any(&["hashmldsa", "hashslhdsa"]) || s.contains("hash-ml-dsa") || s.contains("hash-slh-dsa");
    let sets = [44, 65, 87];
    let signature = if name.any(&["mldsa", "hashmldsa"]) {
        let set = set("mldsa", &sets).or_else(|| set("hashmldsa", &sets)).unwrap_or(0);
        Some(if prehash { hash_ml_dsa(set) } else { ml_dsa(set) })
    } else if name.has("dilithium") {
        Some(dilithium(set("dilithium", &[2, 3, 5])))
    } else if name.any(&["slhdsa", "hashslhdsa"]) {
        let a = slh_dsa(slh_param(s).as_deref());
        Some(if prehash { Algorithm { name: format!("Hash{}", a.name), ..a } } else { a })
    } else if name.has("sphincs") {
        Some(sphincs(slh_param(s).as_deref()))
    } else if name.has("fndsa") {
        Some(fn_dsa(set("fndsa", &[512, 1024]).unwrap_or(0)))
    } else if name.has("falcon") {
        // Falcon is also the name of other products.
        if name.unexplained() && set("falcon", &[512, 1024]).is_none() {
            return Some(vec![unrecognised_name()]);
        }
        Some(falcon(set("falcon", &[512, 1024])))
    } else {
        None
    };
    if let Some(a) = signature {
        return Some(vec![match classical.first() {
            Some(c) => checked(composite_signature(a, c)),
            None => checked(a),
        }]);
    }

    let mut out = classical;
    if name.has("sike") {
        out.push(broken_post_quantum("SIKE", Primitive::Kem));
    }
    if name.has("rainbow") {
        out.push(broken_post_quantum("Rainbow", Primitive::Signature));
    }
    out.extend(UNRATED_POST_QUANTUM.iter().filter(|(w, ..)| name.has(w)).map(|(_, n, p)| unknown(n, Family::Other, *p)));
    Some(out)
}

/// The name of a hybrid of ML-KEM (or its draft, Kyber) with a classical key
/// exchange: the registered TLS name where there is one.
fn hybrid_of(set: Option<u16>, draft: bool, name: &Name, classical: &[Algorithm]) -> Algorithm {
    let curve = curve_in(name.words).map(|c| c.display);
    let x25519 = name.has("x25519");
    if draft {
        let half = if x25519 { "X25519" } else { "EC" };
        let set = set.map(|s| s.to_string()).unwrap_or_default();
        let label = match (x25519, curve, set.as_str()) {
            (true, _, "768") => "X25519Kyber768Draft00".to_string(),
            (_, Some("P256"), "768") => "SecP256r1Kyber768Draft00".to_string(),
            _ => format!("Hybrid-{half}-Kyber{set}"),
        };
        return draft_hybrid_kem(&label);
    }
    let half = if x25519 {
        "X25519"
    } else if classical.iter().any(|a| a.family == Family::Rsa) {
        "RSA"
    } else {
        "EC"
    };
    let label = match (x25519, curve, set) {
        (true, _, Some(768)) => "X25519MLKEM768".to_string(),
        (_, Some("P256"), Some(768)) => "SecP256r1MLKEM768".to_string(),
        (_, Some("P384"), Some(1024)) => "SecP384r1MLKEM1024".to_string(),
        (_, Some("sm2p256v1"), Some(768)) => "curveSM2MLKEM768".to_string(),
        _ => format!("Hybrid-{half}-MLKEM{}", set.map(|s| s.to_string()).unwrap_or_default()),
    };
    hybrid_kem(&label, ml_kem(set.unwrap_or(0)).nist_quantum_level)
}

/// The SLH-DSA or SPHINCS+ parameter set in a name. The size counts only with
/// its `s` or `f`: the 256 of `sphincs+-sha256` is the digest.
fn slh_param(s: &str) -> Option<String> {
    let flat: String = s.chars().filter(char::is_ascii_alphanumeric).collect();
    for (spelling, hash) in [("sha2", "SHA2"), ("sha256", "SHA2"), ("shake256", "SHAKE"), ("shake", "SHAKE")] {
        for size in ["128", "192", "256"] {
            for variant in ["s", "f"] {
                if flat.contains(&format!("{spelling}{size}{variant}")) {
                    return Some(format!("{hash}-{size}{variant}"));
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// TLS cipher suites
// ---------------------------------------------------------------------------

/// Words that can open a suite name as its key exchange or authentication.
const SUITE_KEY_EXCHANGE: &[&str] = &["ecdh", "dh", "rsa", "dsa", "ecdsa", "psk", "srp", "krb5", "eccpwd", "gostsig"];

/// Read `raw` as a TLS cipher suite: its key exchange, authentication, cipher
/// and, when it is weak, its MAC. `None` when it is not written as one.
///
/// TLS 1.3 suites (`TLS_AES_128_GCM_SHA256`) carry only the AEAD and hash;
/// the key exchange is negotiated separately. An OpenSSL name of TLS 1.2 or
/// below that starts with the cipher (`AES256-GCM-SHA384`) means RSA for both
/// key exchange and authentication: openssl-ciphers(1) "CIPHER SUITE NAMES".
fn suite(raw: &str, s: &str, name: &Name) -> Option<Vec<Algorithm>> {
    let encrypts = cipher(name);
    let null = name.has("null");
    let prefixed = name.position("tls") == Some(0) || name.position("tls13") == Some(0);
    if name.has("scsv") && prefixed {
        // A signalling value such as TLS_FALLBACK_SCSV is no algorithm.
        return Some(vec![]);
    }
    let first = name.words.iter().find(|w| **w != Known("")).copied();
    let opens = matches!(first, Some(Known(w)) if SUITE_KEY_EXCHANGE.contains(&w));
    let ending = s.rsplit('-').next().unwrap_or_default();
    let mac_ending = matches!(ending, "sha" | "sha256" | "sha384" | "md5" | "ccm" | "ccm8") || ending.starts_with("gost");
    let integrity_only = prefixed && encrypts.is_none() && matches!(name.words.get(1), Some(Known("sha")));

    // The form without a key exchange, `AES256-SHA`. The AES names are also
    // those of an IPsec proposal (`aes256-sha256`), written in lower case.
    let cipher_first = s.split('-').find(|part| !part.starts_with("exp")).unwrap_or_default();
    let block = ["aes128", "aes256", "camellia128", "camellia256", "aria128", "aria256"].contains(&cipher_first);
    let old = matches!(cipher_first, "des" | "rc4" | "rc2" | "idea" | "seed" | "null");
    let digest_ending = matches!(ending, "sha" | "sha256" | "sha384" | "md5");
    let ccm = matches!(s, "aes128-ccm" | "aes128-ccm8" | "aes256-ccm" | "aes256-ccm8");
    let upper = !raw.contains(|c: char| c.is_ascii_lowercase());
    let bare = !prefixed
        && !opens
        && s.contains('-')
        && (digest_ending && (block || old) || cipher_first == "sm4" && ending == "sm3" || ccm && upper)
        && !name.any(&["hmac", "cmac", "cts"]);

    let something = encrypts.is_some() || null;
    if !(prefixed && (something || integrity_only || name.has("with")) || (opens && s.contains('-') || bare) && something) {
        return None;
    }
    // `CKM_RSA_AES_KEY_WRAP` is no suite.
    if opens && !mac_ending && !name.any(&["poly1305", "with", "gcm", "cbc"]) {
        return None;
    }

    let mut out = Vec::new();
    let keys = public_key(name);
    let (no_key_exchange, no_cipher) = (keys.is_empty(), encrypts.is_none());
    let tls13 = {
        let mode = name.any(&["gcm", "ccm", "chacha20", "aegis"]);
        prefixed && keys.is_empty() && !name.any(&["with", "psk", "krb5"]) && (mode && ending != "sha" && ending != "md5" || integrity_only)
    };
    if keys.is_empty() && !tls13 {
        if name.has("ck") || bare && upper {
            // SSLv2 (`SSL_CK_...`) had no other key exchange either.
            out.push(rsa(None));
        } else if !name.has("psk") {
            out.push(unrecognised_key_exchange());
        }
    }
    out.extend(keys);
    if null || integrity_only {
        out.push(no_encryption());
    }
    out.extend(encrypts);
    // The digest at the end of a CBC or stream suite is the MAC's: HMAC with
    // it (RFC 5246 section 6.2.3.1 and appendix C). Only a weak one is listed.
    match ending {
        "sha" | "sha1" => out.push(hmac(&sha1())),
        "md5" => out.push(hmac(&md5())),
        _ => {}
    }
    if name.unexplained() && (no_key_exchange || no_cipher) {
        out.push(unrecognised_name());
    }
    Some(out)
}

/// Read `raw` as an entry of a TLS cipher list. What starts with a cipher
/// there is a suite with RSA key exchange, in whatever case it is written.
pub fn identify_suite(raw: &str) -> Vec<Algorithm> {
    identify_one(&raw.to_ascii_uppercase())
}

// ---------------------------------------------------------------------------
// TLS group lists
// ---------------------------------------------------------------------------

/// What an OpenSSL group list offers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupList {
    /// The groups in order, without prefixes, `DEFAULT` expanded and removed
    /// groups left out.
    pub names: Vec<String>,
    /// Entries that do not follow the documented syntax.
    pub not_read: Vec<String>,
}

/// The built-in list of OpenSSL 3.5, which `DEFAULT` stands for
/// (`TLS_DEFAULT_GROUP_LIST` in ssl/t1_lib.c). The word does not exist in
/// older versions.
const OPENSSL_DEFAULT_GROUPS: &[&str] =
    &["X25519MLKEM768", "X25519", "secp256r1", "X448", "secp384r1", "secp521r1", "ffdhe2048", "ffdhe3072"];

/// Read an OpenSSL list of TLS groups (SSL_CTX_set1_groups_list(3), 3.5).
///
/// `:` separates groups and `/` tuples of groups; `*` asks for a key share,
/// `?` ignores a group the library does not know, `-` removes a group listed
/// so far, and `DEFAULT` stands for the built-in list. A `,` and spaces also
/// separate here, as in other servers' settings.
pub fn tls_group_list(raw: &str) -> GroupList {
    // The same group in any spelling: `P-256` is `prime256v1`.
    let key = |name: &str| match identify_one(name).as_slice() {
        [a] if a.status != QuantumStatus::Unknown && (a.curve.is_some() || a.parameter_set.is_some()) => a.name.clone(),
        _ => name.to_ascii_lowercase().replace(['-', '_'], ""),
    };
    let mut groups: Vec<Option<String>> = Vec::new();
    let mut listed: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut not_read = Vec::new();
    for entry in raw.split(|c: char| matches!(c, ':' | '/' | ',') || c.is_whitespace()).filter(|e| !e.is_empty()) {
        let name = entry.trim_start_matches(['*', '?', '-']);
        let prefix = &entry[..entry.len() - name.len()];
        let default = name.eq_ignore_ascii_case("DEFAULT");
        if default && (prefix.is_empty() || prefix == "*") {
            for group in OPENSSL_DEFAULT_GROUPS {
                let at = listed.entry(key(group)).or_default();
                if at.is_empty() {
                    at.push(groups.len());
                    groups.push(Some(group.to_string()));
                }
            }
        } else if name.is_empty() || default {
            not_read.push(entry.to_string());
        } else if prefix.contains('-') {
            for at in listed.remove(&key(name)).unwrap_or_default() {
                groups[at] = None;
            }
        } else {
            listed.entry(key(name)).or_default().push(groups.len());
            groups.push(Some(name.to_string()));
        }
    }
    GroupList { names: groups.into_iter().flatten().collect(), not_read }
}
