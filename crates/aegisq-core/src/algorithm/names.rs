//! Reading algorithm names.
//!
//! A name is split into words of a fixed vocabulary, and the words are
//! classified. Every part of a name has to be understood before the name may
//! get a safe status: `SHA256withECNR` is not a SHA-256, and a name whose
//! public-key part is not in the vocabulary is `unknown`, never the digest
//! or cipher that happens to stand next to it.

use super::*;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

/// One word of a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Word {
    /// A word of the vocabulary, in its canonical spelling.
    Known(&'static str),
    /// A word of the vocabulary that names no algorithm, as it is spelled. It
    /// can still say that there is one: `kem`, `sign`, `export`.
    Filler(&'static str),
    Number(u32),
    /// Text the vocabulary does not explain.
    Other,
}
use Word::{Filler, Known, Number, Other};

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
    ("chacha", "chacha"),
    ("chacha20", "chacha20"),
    ("xchacha20", "xchacha20"),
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
    ("gost", "gost"),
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
    // Words that name no algorithm ([`Filler`])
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
    ("mgf", "mgf"),
    ("mgf1", "mgf"),
    ("mgf1p", "mgf"),
    ("mgf1padding", "mgf"),
    ("oaep", "rsapad"),
    ("oaeppadding", "rsapad"),
    ("pss", "rsapad"),
    ("pkcs", ""),
    ("pkcs1", "rsapad"),
    ("pkcs1padding", "rsapad"),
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
    // Another algorithm than SIV, whose name is at its end.
    ("essiv", ""),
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
/// bits (SP 800-57 Part 1 Rev. 5 Table 2; RFC 5480 section 4; half the size of
/// the subgroup below 160 bits, which the table does not list) and OID.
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
    curve("P192v2", "x962/prime192v2", 80, "1.2.840.10045.3.1.2", &["p192v2", "prime192v2"]),
    curve("P192v3", "x962/prime192v3", 80, "1.2.840.10045.3.1.3", &["p192v3", "prime192v3"]),
    curve("P239v1", "x962/prime239v1", 112, "1.2.840.10045.3.1.4", &["p239v1", "prime239v1"]),
    curve("P239v2", "x962/prime239v2", 112, "1.2.840.10045.3.1.5", &["p239v2", "prime239v2"]),
    curve("P239v3", "x962/prime239v3", 112, "1.2.840.10045.3.1.6", &["p239v3", "prime239v3"]),
    curve("secp256k1", "secg/secp256k1", 128, "1.3.132.0.10", &["secp256k1", "k256", "p256k", "p256k1"]),
    curve("secp224k1", "secg/secp224k1", 112, "1.3.132.0.32", &["secp224k1"]),
    curve("secp192k1", "secg/secp192k1", 80, "1.3.132.0.31", &["secp192k1"]),
    curve("secp112r1", "secg/secp112r1", 56, "1.3.132.0.6", &["secp112r1"]),
    curve("secp112r2", "secg/secp112r2", 55, "1.3.132.0.7", &["secp112r2"]),
    curve("secp128r1", "secg/secp128r1", 64, "1.3.132.0.28", &["secp128r1"]),
    curve("secp128r2", "secg/secp128r2", 63, "1.3.132.0.29", &["secp128r2"]),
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
    curve("sect113r1", "secg/sect113r1", 56, "1.3.132.0.4", &["sect113r1"]),
    curve("sect113r2", "secg/sect113r2", 56, "1.3.132.0.5", &["sect113r2"]),
    curve("sect131r1", "secg/sect131r1", 65, "1.3.132.0.22", &["sect131r1"]),
    curve("sect131r2", "secg/sect131r2", 65, "1.3.132.0.23", &["sect131r2"]),
    curve("sect163k1", "secg/sect163k1", 80, "1.3.132.0.1", &["sect163k1", "k163", "nistk163"]),
    curve("sect163r1", "secg/sect163r1", 80, "1.3.132.0.2", &["sect163r1"]),
    curve("sect163r2", "secg/sect163r2", 80, "1.3.132.0.15", &["sect163r2", "b163", "nistb163"]),
    curve("sect193r1", "secg/sect193r1", 80, "1.3.132.0.24", &["sect193r1"]),
    curve("sect193r2", "secg/sect193r2", 80, "1.3.132.0.25", &["sect193r2"]),
    curve("sect233k1", "secg/sect233k1", 112, "1.3.132.0.26", &["sect233k1", "k233", "nistk233"]),
    curve("sect233r1", "secg/sect233r1", 112, "1.3.132.0.27", &["sect233r1", "b233", "nistb233"]),
    curve("sect239k1", "secg/sect239k1", 112, "1.3.132.0.3", &["sect239k1"]),
    curve("sect283k1", "secg/sect283k1", 128, "1.3.132.0.16", &["sect283k1", "k283", "nistk283"]),
    curve("sect283r1", "secg/sect283r1", 128, "1.3.132.0.17", &["sect283r1", "b283", "nistb283"]),
    curve("sect409k1", "secg/sect409k1", 192, "1.3.132.0.36", &["sect409k1", "k409", "nistk409"]),
    curve("sect409r1", "secg/sect409r1", 192, "1.3.132.0.37", &["sect409r1", "b409", "nistb409"]),
    curve("sect571k1", "secg/sect571k1", 256, "1.3.132.0.38", &["sect571k1", "k571", "nistk571"]),
    curve("sect571r1", "secg/sect571r1", 256, "1.3.132.0.39", &["sect571r1", "b571", "nistb571"]),
    // X9.62 over binary fields, by the size of the subgroup, and WTLS.
    curve("c2pnb163v1", "x962/c2pnb163v1", 80, "1.2.840.10045.3.0.1", &["c2pnb163v1"]),
    curve("c2pnb163v2", "x962/c2pnb163v2", 80, "1.2.840.10045.3.0.2", &["c2pnb163v2"]),
    curve("c2pnb163v3", "x962/c2pnb163v3", 80, "1.2.840.10045.3.0.3", &["c2pnb163v3"]),
    curve("c2pnb176v1", "x962/c2pnb176v1", 80, "1.2.840.10045.3.0.4", &["c2pnb176v1", "c2pnb176w1"]),
    curve("c2tnb191v1", "x962/c2tnb191v1", 80, "1.2.840.10045.3.0.5", &["c2tnb191v1"]),
    curve("c2tnb191v2", "x962/c2tnb191v2", 80, "1.2.840.10045.3.0.6", &["c2tnb191v2"]),
    curve("c2tnb191v3", "x962/c2tnb191v3", 80, "1.2.840.10045.3.0.7", &["c2tnb191v3"]),
    curve("c2pnb208w1", "x962/c2pnb208w1", 80, "1.2.840.10045.3.0.10", &["c2pnb208w1"]),
    curve("c2tnb239v1", "x962/c2tnb239v1", 112, "1.2.840.10045.3.0.11", &["c2tnb239v1"]),
    curve("c2tnb239v2", "x962/c2tnb239v2", 112, "1.2.840.10045.3.0.12", &["c2tnb239v2"]),
    curve("c2tnb239v3", "x962/c2tnb239v3", 112, "1.2.840.10045.3.0.13", &["c2tnb239v3"]),
    curve("c2pnb272w1", "x962/c2pnb272w1", 128, "1.2.840.10045.3.0.16", &["c2pnb272w1"]),
    curve("c2pnb304w1", "x962/c2pnb304w1", 128, "1.2.840.10045.3.0.17", &["c2pnb304w1"]),
    curve("c2tnb359v1", "x962/c2tnb359v1", 128, "1.2.840.10045.3.0.18", &["c2tnb359v1"]),
    curve("c2pnb368w1", "x962/c2pnb368w1", 128, "1.2.840.10045.3.0.19", &["c2pnb368w1"]),
    curve("c2tnb431r1", "x962/c2tnb431r1", 192, "1.2.840.10045.3.0.20", &["c2tnb431r1"]),
    curve("wtls1", "wtls/wap-wsg-idm-ecid-wtls1", 56, "2.23.43.1.4.1", &["wtls1"]),
    curve("wtls3", "wtls/wap-wsg-idm-ecid-wtls3", 80, "2.23.43.1.4.3", &["wtls3"]),
    curve("wtls4", "wtls/wap-wsg-idm-ecid-wtls4", 56, "2.23.43.1.4.4", &["wtls4"]),
    curve("wtls5", "wtls/wap-wsg-idm-ecid-wtls5", 80, "2.23.43.1.4.5", &["wtls5"]),
    curve("wtls6", "wtls/wap-wsg-idm-ecid-wtls6", 56, "2.23.43.1.4.6", &["wtls6"]),
    curve("wtls7", "wtls/wap-wsg-idm-ecid-wtls7", 80, "2.23.43.1.4.7", &["wtls7"]),
    curve("wtls8", "wtls/wap-wsg-idm-ecid-wtls8", 56, "2.23.43.1.4.8", &["wtls8"]),
    curve("wtls9", "wtls/wap-wsg-idm-ecid-wtls9", 80, "2.23.43.1.4.9", &["wtls9"]),
    curve("wtls10", "wtls/wap-wsg-idm-ecid-wtls10", 112, "2.23.43.1.4.10", &["wtls10"]),
    curve("wtls11", "wtls/wap-wsg-idm-ecid-wtls11", 112, "2.23.43.1.4.11", &["wtls11"]),
    curve("wtls12", "wtls/wap-wsg-idm-ecid-wtls12", 112, "2.23.43.1.4.12", &["wtls12"]),
    // RFC 2409 sections 6.3 and 6.4: fields of 155 and 185 bits.
    curve("EC2N155", "other/Oakley-EC2N-3", 75, "", &["ec2n155"]),
    curve("EC2N185", "other/Oakley-EC2N-4", 80, "", &["ec2n185"]),
];

/// The curve named in `raw`, or whose OID `raw` is.
pub(super) fn canonical_curve(raw: &str) -> Option<&'static Curve> {
    if let Some(c) = CURVES.iter().find(|c| !c.oid.is_empty() && c.oid == raw) {
        return Some(c);
    }
    curve_in(&words(&normalise(raw)))
}

/// The display name of the curve that `text` names when it names nothing else:
/// `P-256`, `secp256r1`, `NIST P-256` or the OID, and not `P-256 and P-384`.
pub fn curve_alone(text: &str) -> Option<&'static str> {
    let text = text.trim();
    if let Some(c) = CURVES.iter().find(|c| !c.oid.is_empty() && c.oid == text) {
        return Some(c.display);
    }
    // What `normalise` cuts off would not be seen.
    let words = Some(text).filter(|t| !t.contains('@')).map(|t| words(&normalise(t)))?;
    let mut named = words.iter().filter(|w| **w != Filler("nist"));
    let (one, more) = (named.next()?, named.next());
    curves_in(&[*one]).next().filter(|_| more.is_none()).map(|c| c.display)
}

fn curves_in(words: &[Word]) -> impl Iterator<Item = &'static Curve> + '_ {
    words.iter().filter_map(|w| match w {
        Known(k) => CURVES.iter().find(|c| c.spellings.contains(k)),
        _ => None,
    })
}

fn curve_in(words: &[Word]) -> Option<&'static Curve> {
    curves_in(words).next()
}

/// The OID and the display name of every curve that has an OID.
pub fn curve_oids() -> impl Iterator<Item = (&'static str, &'static str)> {
    CURVES.iter().filter(|c| !c.oid.is_empty()).map(|c| (c.oid, c.display))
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
    // `SHA1withML-DSA-65`.
    match a.rsplit_once("with").map_or(a, |(_, scheme)| scheme) {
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

/// `s` with the long arcs of an OID as numbers that are no size of anything:
/// the 840 of `rsaEncryption (1.2.840.113549.1.1.1)` is no key. The arcs stay
/// numbers, so that a name with them is read as before.
fn without_arcs(s: &str) -> Cow<'_, str> {
    let bytes = s.as_bytes();
    let digits = |i: &usize| bytes[*i].is_ascii_digit();
    let mut out = String::new();
    let mut done = 0;
    let mut at = 0;
    while at < bytes.len() {
        // Numbers with the same mark between them: `1.2.840`, `1-2-840`.
        let mut parts: Vec<std::ops::Range<usize>> = Vec::new();
        let mut mark = None;
        while let Some(start) = (at..bytes.len()).find(digits) {
            let gap = parts.last().map(|p| &bytes[p.end..start]);
            if gap.is_some_and(|g| g.len() != 1 || !matches!(g[0], b'.' | b'-' | b' ') || mark.is_some_and(|m| m != g[0])) {
                break;
            }
            mark = gap.map(|g| g[0]);
            at = (start..bytes.len()).find(|i| !digits(i)).unwrap_or(bytes.len());
            parts.push(start..at);
        }
        if parts.is_empty() {
            break;
        }
        let number = |i: usize| parts.get(i).and_then(|p| s[p.clone()].parse::<u32>().ok());
        let is_oid = |i: usize| {
            // The 2 of `SHA2.256.512` is a part of the word.
            let in_word = parts[i].start > 0 && bytes[parts[i].start - 1].is_ascii_alphabetic();
            let (few, start) = match (number(i), number(i + 1)) {
                (Some(0 | 1), Some(0..=39)) | (Some(2), Some(_)) if mark == Some(b'.') => (3, true),
                (Some(1), Some(2 | 3)) | (Some(2), Some(5 | 16)) => (5, true),
                _ => (0, false),
            };
            start && !in_word && parts.len() - i >= few
        };
        if let Some(first) = (0..parts.len()).find(|i| is_oid(*i)) {
            for p in parts[first..].iter().filter(|p| p.len() > 2) {
                out.push_str(&s[done..p.start]);
                out.push_str("4294967295");
                done = p.end;
            }
        }
    }
    if done == 0 {
        return s.into();
    }
    out.push_str(&s[done..]);
    out.into()
}

fn words(s: &str) -> Vec<Word> {
    let mut out = Vec::new();
    // Text of a script this vocabulary does not cover explains nothing.
    if !s.is_ascii() {
        out.push(Other);
    }
    for chunk in chunks(&without_arcs(s)) {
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
                    take(if canonical.is_empty() { Filler(spelling) } else { Known(canonical) }, end);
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
    fn filler(&self, words: &[&str]) -> bool {
        self.words.iter().any(|w| matches!(w, Filler(f) if words.contains(f)))
    }
    fn position(&self, word: &str) -> Option<usize> {
        self.words.iter().position(|w| w.is(word))
    }
    /// The number directly after `word`.
    fn number_after(&self, word: &str) -> Option<u32> {
        self.words.iter().enumerate().filter(|(_, w)| w.is(word)).find_map(|(i, _)| self.number_at(i + 1))
    }
    /// The numbers directly after each `word`, `None` where there is none.
    fn numbers_after<'b>(&'b self, word: &'b str) -> impl Iterator<Item = Option<u32>> + 'b {
        self.words.iter().enumerate().filter(move |(_, w)| w.is(word)).map(|(i, _)| self.number_at(i + 1))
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
    /// The word that the date in `http://www.w3.org/2001/04/xmlenc#sha256` is
    /// before; 0 if there is none.
    fn date_until(&self) -> usize {
        self.words.iter().rposition(|w| matches!(w, Filler("xmldsig" | "xmldsig11" | "xmlenc" | "xmlenc11"))).unwrap_or(0)
    }
    fn unexplained(&self) -> bool {
        self.words.contains(&Other) || (self.has("r3") && !self.has("kyber"))
    }
}

/// Moduli that are read as a key size wherever they stand in a name. Of the
/// other numbers, 512 is a digest's there, as in `RSA-OAEP-512` (DA-5), and
/// one in [`YEARS`] a date's.
const MODULI: &[u32] = &[1024, 1536, 2048, 3072, 4096, 6144, 7680, 8192, 15360, 16384];

/// `rsa-signing-key-2023`; public keys are known since 1976.
const YEARS: std::ops::RangeInclusive<u32> = 1976..=2039;

/// Words that a number of their own follows, of a document, a version or an
/// identifier: `RSA (RFC 8017)`.
const NUMBERED: &[&str] = &[
    "rfc",
    "fips",
    "nist",
    "ansi",
    "pkcs",
    "x",
    "v",
    "v0",
    "v1",
    "v2",
    "v3",
    "id",
    "oid",
    "nid",
    "openssl",
    "openssh",
    "bcrypt",
    "http",
    "https",
    "org",
    "com",
    "w3",
    "secg",
    "xmldsig",
    "xmldsig11",
    "xmlenc",
    "xmlenc11",
];

/// More bits than a key has: `RSA-65537` is its exponent, and `RSA-20240115` a
/// date.
const MAX_SIZE: u32 = 65536;

/// Words with a key size of their own: a number after one of them is not the
/// size of another key in the name.
const SIZED: &[&str] = &["rsa", "dh", "ffdhe", "modp", "dsa", "group"];

/// The modulus size after `word`, before `bit`, or anywhere else in the name:
/// the smallest, when it has several.
fn modulus(name: &Name, word: &str) -> Option<u32> {
    let before = |i: usize| i.checked_sub(1).and_then(|i| name.words.get(i));
    // Behind `word` with nothing between that has a number of its own:
    // `rsaEncryption-768`, `RSA-PSS-768`, `RSASSA-PKCS1-v1_5-768` (X4-2). It
    // stops at the last long number, so that a long name is read once.
    let behind = |i: usize| {
        let between = |w: &&Word| matches!(w, Filler(_) | Known("rsapad") | Number(0..=99));
        name.words[..i].iter().rev().find(|w| !between(w)).is_some_and(|w| w.is(word))
    };
    let size = |(i, w): (usize, &Word)| {
        let Number(n) = *w else { return None };
        let after = |words: &[&str]| matches!(before(i), Some(Known(k)) if words.contains(k));
        let bits = matches!(name.words.get(i + 1), Some(Filler("bit" | "bits"))) && !after(&["sha"]);
        let numbered = |words: &[&str]| matches!(before(i), Some(Filler(f)) if words.contains(f));
        // `rsa-2023-01-15`.
        let date = YEARS.contains(&n) && matches!(name.number_at(i + 1), Some(1..=12));
        let is = if bits || after(&[word]) && !date {
            (512..=MAX_SIZE).contains(&n)
        } else {
            let anywhere = MODULI.contains(&n) && !numbered(&["rfc"]);
            !after(SIZED) && (anywhere || (513..=16384).contains(&n) && !YEARS.contains(&n) && !numbered(NUMBERED) && behind(i))
        };
        is.then_some(n)
    };
    name.words.iter().enumerate().filter_map(size).min()
}

/// The group of a numbered Diffie-Hellman group (IANA "Transform Type 4", the
/// numbers SSH uses too): RFC 2409, RFC 3526, RFC 5114, RFC 5903, RFC 6954
/// (Brainpool), RFC 8031, RFC 9385 (GOST).
fn numbered_group(n: u32) -> Algorithm {
    match n {
        1 | 2 | 22 => {
            // SSH calls the 1024-bit Oakley group 2 `group1` (RFC 4253 section 8.1).
            dh(Some(1024))
        }
        3 => ecdh(Some("EC2N155")),
        4 => ecdh(Some("EC2N185")),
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
        27 => ecdh(Some("brainpoolP224r1")),
        28 => ecdh(Some("brainpoolP256r1")),
        29 => ecdh(Some("brainpoolP384r1")),
        30 => ecdh(Some("brainpoolP512r1")),
        31 => x25519(),
        32 => x448(),
        33 | 34 => ecdh(None),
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

    if group.is_some() {
        name.numbers_after("group").flatten().for_each(|n| push(numbered_group(n)));
    }
    for word in ["ffdhe", "modp"] {
        // The smallest, for a name with several.
        if name.has(word) {
            push(dh(name.numbers_after(word).flatten().min()));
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
        // Only directly after the name: the 1024 of `EXP1024-DHE-DSS-...` is
        // the size of another key.
        push(dsa(name.number_after("dsa").filter(|n| (512..=MAX_SIZE).contains(n))));
    }
    // A weak curve in the name must not hide behind another key.
    let bare = out.is_empty();
    for c in curves_in(name.words) {
        // A bare curve is most often an ECDHE group in a TLS or SSH setting.
        let a = ecdh(Some(c.display));
        let again = out.iter().any(|b| b.curve == a.curve);
        if (bare || is_broken(&a)) && !again {
            out.push(a);
        }
    }
    // PSS, OAEP and the padding of PKCS #1 (RFC 8017) belong to RSA, also in
    // a name that leaves RSA out: `SHA256withPSS`, `OAEPWithSHA-256...`.
    let pkcs1 = |(i, w): (usize, &Word)| *w == Filler("pkcs") && name.number_at(i + 1) == Some(1);
    if out.is_empty() && (name.has("rsapad") || name.words.iter().enumerate().any(pkcs1)) {
        out.push(rsa(modulus(name, "rsa")));
    }
    if out.is_empty() && name.has("ec") {
        out.push(ec_public_key(""));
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
    // Cut to another length (`SHA-256/64` of RFC 9054), too short to resist
    // collisions. An HMAC can be cut without that loss, but not to less than
    // 32 bits (SP 800-107 Rev. 1 section 5.3.3).
    let hmac = name.has("hmac");
    let is_cut = |size: u32, cut: u32| cut < size && !(hmac && cut >= 32);
    for (i, w) in name.words.iter().enumerate() {
        let Known(word) = w else { continue };
        let next = name.number_at(i + 1);
        let after = name.number_at(i + 2);
        let sha2_size = |size: Option<u32>, truncated: Option<u32>| match (size, truncated) {
            (Some(512), Some(224)) | (Some(512224), _) => sha512_t(224),
            (Some(512), Some(256)) | (Some(512256), _) => sha512_t(256),
            (Some(size), Some(cut)) if is_cut(size, cut) => unsized_sha("SHA-2", Family::Sha2),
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
                    Some(b @ (224 | 256 | 384 | 512)) if !name.number_at(i + 3).is_some_and(|cut| is_cut(b, cut)) => sha3(b as u16),
                    Some(_) => unsized_sha("SHA-3", Family::Sha3),
                },
                Some(b @ (3224 | 3256 | 3384 | 3512)) if !after.is_some_and(|cut| is_cut(b - 3000, cut)) => sha3((b - 3000) as u16),
                size => sha2_size(size, after),
            },
            "shake" => match next {
                // The strength of a SHAKE is that of its output, up to twice
                // the number in its name (FIPS 202 appendix A.1).
                Some(b @ (128 | 256)) if after.is_none_or(|output| output >= 2 * b) => shake(b as u16),
                _ => unsized_sha("SHAKE", Family::Sha3),
            },
            "md2" => md2(),
            "md4" => md4(),
            "md5" => md5(),
            "ripemd" => ripemd(next.filter(|b| matches!(b, 128 | 160 | 256 | 320)).map(|b| b as u16)),
            "blake2" | "blake2b" | "blake2s" => blake2(next.and_then(|b| u16::try_from(b).ok())),
            "blake3" => blake3(next.and_then(|b| u16::try_from(b).ok())),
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

/// ECB first: it is the one that is broken.
const MODES: [&str; 11] = ["ecb", "gcm", "ccm", "cbc", "ctr", "cfb", "ofb", "ocb", "siv", "xts", "kw"];

fn block_mode(name: &Name) -> Option<&'static str> {
    let siv = name.position("gcm").is_some_and(|i| name.words.get(i + 1) == Some(&Known("siv")));
    if siv {
        return Some("gcm-siv");
    }
    MODES.into_iter().find(|m| name.has(m))
}

/// ChaCha with 20 rounds, and with Poly1305 when the name says so. The version
/// with a longer nonce goes by the same name.
fn chacha(name: &Name) -> Option<Algorithm> {
    let rounds = match name.number_after("chacha") {
        _ if name.any(&["chacha20", "xchacha20"]) => 20,
        _ if !name.has("chacha") => return None,
        // `ChaCha7539` of BouncyCastle is the ChaCha20 of RFC 7539, and 128
        // and 256 are sizes of the key.
        None | Some(20 | 128 | 256 | 7539) => 20,
        Some(rounds) => rounds,
    };
    Some(match (rounds, name.has("poly1305")) {
        (20, true) => chacha20_poly1305(),
        (20, false) => chacha20(),
        (_, poly1305) => reduced_chacha(rounds, poly1305),
    })
}

/// Every symmetric cipher the words name.
fn ciphers(name: &Name) -> Vec<Algorithm> {
    // The smallest, for a name with several.
    let key_bits = |word: &str| name.numbers_after(word).flatten().filter(|b| matches!(b, 128 | 192 | 256)).min().map(|b| b as u16);
    let has = |w: &str| name.has(w);
    let mode = block_mode(name);
    let triple = has("3des") || has("des") && name.any(&["cbc3", "ede"]);
    let mut out: Vec<Algorithm> = [
        chacha(name),
        has("aes").then(|| aes(key_bits("aes"), mode)),
        // Rijndael's number can be the block size, which AES does not have.
        (has("rijndael") && !has("aes")).then(|| aes(None, mode)),
        triple.then(triple_des),
        has("desx").then(|| old_cipher("DESX", 64)),
        (has("des") && !name.any(&["cbc3", "ede"])).then(des),
        has("rc4").then(rc4),
        has("rc2").then(|| old_cipher("RC2", 64)),
        has("blowfish").then(blowfish),
        has("cast5").then(|| old_cipher("CAST5", 64)),
        has("idea").then(|| old_cipher("IDEA", 64)),
        has("gost28147").then(|| old_cipher("GOST 28147-89", 64)),
        has("magma").then(|| old_cipher("Magma", 64)),
        has("skipjack").then(|| old_cipher("Skipjack", 64)),
        has("sm4").then(|| other_cipher("SM4", Some(128), mode)),
        has("camellia").then(|| other_cipher("Camellia", key_bits("camellia"), mode)),
        has("aria").then(|| other_cipher("ARIA", key_bits("aria"), mode)),
    ]
    .into_iter()
    .flatten()
    .collect();
    for (word, display) in
        [("kuznyechik", "Kuznyechik"), ("salsa20", "Salsa20"), ("twofish", "Twofish"), ("serpent", "Serpent"), ("aegis", "AEGIS")]
    {
        if has(word) {
            out.push(other_cipher(display, None, mode));
        }
    }
    // Next to another cipher these are more likely the seed of a generator and
    // Ascon's hash (`TLS_AES_128_GCM_ASCONHASH256`).
    if has("seed") && out.is_empty() {
        out.push(other_cipher("SEED", Some(128), mode));
    }
    if has("ascon") && out.is_empty() {
        out.push(other_cipher("Ascon", None, mode));
    }
    out
}

fn is_weak(a: &Algorithm) -> bool {
    matches!(a.status, QuantumStatus::ClassicallyBroken | QuantumStatus::ReducedMargin)
}

fn is_broken(a: &Algorithm) -> bool {
    a.status == QuantumStatus::ClassicallyBroken
}

/// Named, but by nothing that AegisQ rates: the name as a whole is then not
/// known to be safe.
fn is_unrated(a: &Algorithm) -> bool {
    a.status == QuantumStatus::Unknown
}

/// Unknown rather than one of its parts, and with what is broken in it.
fn not_understood(parts: Vec<Algorithm>) -> Vec<Algorithm> {
    let (mut out, rest): (Vec<_>, Vec<_>) = parts.into_iter().partition(is_broken);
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
        "gost r 34.10" => public_key(&Name { words: &[Known("gostsig")] }),
        "gost r 34.11" => digests(&Name { words: &[Known("gosthash")] }),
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
    // A list of names is more than one name. `:`, `,`, `;` and `|` always
    // separate; `/` and spaces do so in a list of TLS groups, but not in
    // `AES/GCM/NoPadding`.
    let groups = raw.contains('?') || raw.contains(" / ") || {
        let s = normalise(raw);
        let words = words(&s);
        Name { words: &words }.any(POST_QUANTUM)
    };
    let list = |c: char| matches!(c, ':' | ',' | ';' | '|') || groups && (c == '/' || c.is_whitespace());
    if raw.contains(list) {
        // `;` and `|` are no part of the syntax of OpenSSL's group lists.
        let names = if groups && !raw.contains([';', '|']) {
            tls_group_list(raw).names
        } else {
            raw.split(list).map(|s| s.trim().to_string()).collect()
        };
        let parts: Vec<Vec<Algorithm>> = names.iter().filter(|n| !n.is_empty()).map(|n| identify_one(n)).collect();
        // `rsa:3072` and `ML-KEM 768` are one name: a part of them says
        // nothing. A removed group (`-X25519`) leaves a shorter list.
        if !parts.is_empty() && parts.iter().all(|p| !p.is_empty()) && (parts.len() > 1 || raw.contains(":-")) {
            let mut seen = HashSet::new();
            return parts.into_iter().flatten().filter(|a| seen.insert(a.clone())).collect();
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
    if let Some(found) = post_quantum(raw, &s, &name) {
        return found;
    }
    if let Some(found) = suite(raw, &s, &name) {
        // What is worse than safe stays as it was read; a name of which only
        // safe parts were read must not say more than that (CB-4).
        let safe = !found.is_empty() && found.iter().all(|a| a.status.is_pq_safe());
        return if safe && (has_unread_part(&name, &found) || says_more(&name, &found)) { not_understood(found) } else { found };
    }

    // --- Classical public key, with what is broken or weak beside it ---
    let mut out = public_key(&name);
    let mut hashes = digests(&name);
    if !out.is_empty() {
        if name.any(&["kdf", "hkdf"]) {
            // A digest in a key derivation needs no collision resistance.
            hashes = hashes.iter().map(|h| kdf(if name.has("hkdf") { "HKDF" } else { "KDF" }, Some(h))).collect();
        } else if name.has("ssh") && name.has("rsa") && hashes.is_empty() {
            // `ssh-rsa` and its certificates sign with SHA-1 (RFC 8332).
            hashes.push(sha1());
        }
        out.extend(hashes.into_iter().filter(is_broken));
        // Only the padding says RSA in `AES/CBC/PKCS1Padding`.
        let by_padding = name.has("rsapad") && !name.has("rsa");
        out.extend(ciphers(&name).into_iter().filter(|a| by_padding || is_weak(a)));
        return out;
    }

    // --- Symmetric ciphers, MACs, key derivation and digests ---
    let hash = hashes.first();
    if name.has("pbe") {
        out.push(kdf("PBE", hash));
        out.extend(ciphers(&name));
    } else if let encrypts @ [_, ..] = ciphers(&name).as_slice() {
        out.extend_from_slice(encrypts);
        if name.has("hmac") {
            out.extend(hashes.iter().map(hmac).filter(|a| is_weak(a) || is_unrated(a)));
        } else {
            out.extend(hashes.into_iter().filter(|a| is_broken(a) || is_unrated(a)));
        }
        out.extend(other_macs(&name));
    } else if let Some((_, display)) = KDFS.iter().find(|(w, _)| name.has(w)) {
        out.push(kdf(display, hash));
        out.extend(hashes.iter().skip(1).map(|h| kdf(display, Some(h))).filter(is_weak));
    } else if name.has("hmac") {
        if hashes.is_empty() {
            out.push(unknown("HMAC", Family::Hmac, Primitive::Mac));
        }
        out.extend(hashes.iter().map(hmac));
    } else if name.has("umac") {
        out.push(umac(name.number_after("umac")));
    } else if let Some((_, display)) = [("cmac", "CMAC"), ("gmac", "GMAC")].iter().chain(UNRATED_MACS).find(|(w, _)| name.has(w)) {
        out.push(unknown(display, Family::Other, Primitive::Mac));
    } else {
        out.extend(hashes);
    }
    let unread = |out: &[Algorithm]| has_unread_part(&name, out) || out.iter().any(|a| a.status.is_pq_safe()) && says_more(&name, out);
    if !out.is_empty() && (name.unexplained() || unread(&out)) {
        return not_understood(out);
    }
    out
}

/// MACs that AegisQ names but does not rate, whatever cipher is beside them.
/// CMAC and GMAC are as strong as their cipher.
const UNRATED_MACS: &[(&str, &str)] = &[("kmac", "KMAC"), ("siphash", "SipHash"), ("poly1305", "Poly1305")];

/// The MACs beside a cipher that are weaker than it, or not rated.
fn other_macs(name: &Name) -> Vec<Algorithm> {
    let of_cipher = |w: &str| w == "poly1305" && name.any(&["chacha", "chacha20", "xchacha20", "salsa20"]);
    let unrated = UNRATED_MACS.iter().filter(|(w, _)| name.has(w) && !of_cipher(w));
    let mut out: Vec<Algorithm> = unrated.map(|(_, display)| unknown(display, Family::Other, Primitive::Mac)).collect();
    if name.has("umac") {
        out.push(umac(name.number_after("umac")));
    }
    out
}

/// Whether a name of which only `symmetric` algorithms were read has a word
/// that no rule used and that says that there is more: a public-key part
/// (`SHA256withGOST`, `25519-sha256`, `KEM-AES-256`), or a cipher weakened for
/// export.
fn has_unread_part(name: &Name, symmetric: &[Algorithm]) -> bool {
    // `gss-` names a key exchange and `Noise_` a handshake.
    if name.any(&["gss", "noise", "krb5", "25519", "group", "exchange", "mgf"])
        || name.has("gost") && !name.any(&["gosthash", "gost28147", "magma", "kuznyechik"])
        || name.filler(&["kem", "anon", "hybrid", "composite", "pq", "prehash", "export", "export1024", "exp", "exp1024"])
    {
        return true;
    }
    let only = |primitives: &[Primitive]| symmetric.iter().all(|a| primitives.contains(&a.primitive));
    // A MAC is a signature of a kind (`HMAC_SIGN_SHA256`).
    if name.filler(&["sign", "signature"]) && !symmetric.iter().any(|a| a.primitive == Primitive::Mac) {
        return true;
    }
    // `HMACwithSHA256` and `PBEWithSHA1AndDESede` are complete, `SHA256with`
    // and `ssh-sha256` are not.
    only(&[Primitive::Hash, Primitive::Xof]) && (name.any(&["with", "ssh"]) || name.filler(&["cert", "sk", "webauthn", "es", "ss"]))
}

/// Whether a name of which only `symmetric` algorithms were read has a number,
/// a mode or a mark that none of them explains: `AES-256-56`, `SHA512-NULL`,
/// `SHA256-draft` and `ChaCha20-8` are not what they start with.
fn says_more(name: &Name, symmetric: &[Algorithm]) -> bool {
    let any = |p: &dyn Fn(&Algorithm) -> bool| symmetric.iter().any(p);
    let encrypts = !ciphers(name).is_empty();
    // A tag can be cut (`hmac-sha1-96`), and a key derivation has a cost
    // (`scrypt-16384-8-1`).
    let mac = any(&|a| a.primitive == Primitive::Mac) || name.any(&["hmac", "cmac", "umac", "gmac", "kmac"]);
    let cost = KDFS.iter().any(|(w, _)| name.has(w)) || name.has("pbe");
    let sizes = Sizes { slh_dsa: false, modulus: false, date_until: name.date_until() };
    name.words.iter().enumerate().any(|(i, w)| match *w {
        Number(n) => {
            let before = i.checked_sub(1).and_then(|i| name.words.get(i)).copied();
            let explained = match before {
                Some(Known("aes" | "rijndael" | "camellia" | "aria")) => matches!(n, 128 | 192 | 256),
                Some(Known("chacha20" | "xchacha20")) => matches!(n, 256 | 7539 | 8439),
                // The bits of feedback, and the length of a key, a nonce or a
                // tag, in bits or bytes: `aes-128-cfb8`, `AES-CCM-16-64-128`.
                // The length of the output, which `digests` has judged.
                Some(Number(_)) if i >= 2 && name.words[i - 2] == Known("shake") => true,
                Some(Known("sha")) if matches!(n, 3224 | 3256 | 3384 | 3512) => true,
                Some(Known(mode)) if MODES.contains(&mode) => tag_or_key(n) || n == 1,
                Some(Number(_)) if name.words[..i].iter().any(|w| matches!(w, Known("ccm" | "gcm"))) => tag_or_key(n),
                Some(Filler("eax" | "cts" | "wrap" | "kwp")) => tag_or_key(n),
                Some(Filler("pkcs")) => true,
                _ => sizes.explain(name, i, n),
            };
            !explained && !cost && !(mac && matches!(n, 32 | 64 | 80) || mac && tag_or_key(n))
        }
        Known("null" | "draft") | Filler("none" | "simple" | "robust" | "128s" | "128f" | "192s" | "192f" | "256s" | "256f") => true,
        // `AES-256-CBC-MAC` does not encrypt, and is not secure for messages
        // of different lengths.
        Filler("mac") => i > 0 && name.words[i - 1] == Known("cbc"),
        // The IV of a CBC mode; any other has none of the kind.
        Filler("essiv") => !name.has("cbc"),
        Known(mode) if MODES.contains(&mode) => !encrypts && !mac && !cost,
        _ => false,
    })
}

fn tag_or_key(n: u32) -> bool {
    matches!(n, 8 | 12 | 13 | 16 | 32 | 64 | 96 | 128 | 160 | 192 | 224 | 256 | 384 | 512)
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

/// The parameter sets that the final standards define: FIPS 203, FIPS 204 and,
/// for FN-DSA, the sets of the submission. Any other number after one of these
/// names is no such algorithm.
const PARAMETER_SETS: &[(&str, &[u32])] = &[
    ("mlkem", &[512, 768, 1024]),
    ("mldsa", &[44, 65, 87]),
    ("hashmldsa", &[44, 65, 87]),
    // The sets of FIPS 205 are named by digest, size and `s` or `f`.
    ("slhdsa", &[]),
    ("hashslhdsa", &[]),
    ("fndsa", &[512, 1024]),
];

/// Fillers that say nothing about which post-quantum algorithm a name means.
/// Any other (`none`, `new`, `export`, a version) may say that it is not the
/// standard's.
const BESIDE_POST_QUANTUM: &[&str] = &[
    "kem",
    "pq",
    "sign",
    "signature",
    "hybrid",
    "composite",
    "prehash",
    "ph",
    "pure",
    "hash",
    "digest",
    "and",
    "for",
    "key",
    "bit",
    "bits",
    "size",
    "ksecattrkeytype",
    "ckm",
    "ckk",
    "id",
    "oid",
    "nid",
    "evp",
    "alg",
    "algo",
    "algorithm",
    "algorithms",
    "algorithmname",
    "crypto",
    "encryption",
    "openssl",
    "openssh",
    "bcrypt",
    "cng",
    "org",
    "com",
    "www",
    "w3",
    "http",
    "https",
    "urn",
    "xmldsig",
    "xmldsig11",
    "xmlenc",
    "xmlenc11",
    "more",
    "nist",
    "fips",
    "rfc",
    "jca",
    "sun",
    "bc",
    "pkcs",
    "padding",
    "cert",
    "sk",
];

/// Whether something in the name of a post-quantum algorithm was not
/// understood: then it may be another algorithm, a draft of it, or none.
fn is_other_variant(raw: &str, name: &Name) -> bool {
    let has_final = PARAMETER_SETS.iter().any(|(w, _)| name.has(w));
    // `!mlkem768`, `-X25519MLKEM768` and `ML-KEM-768=0` do not offer it.
    let sign = raw.trim_start().starts_with('-') || raw.contains(['|', ';', ',', '!', '~', '<', '>', '=', '&', '^', '%', '$', '\\']);
    // Once for the whole name, so that a long one is read in linear time.
    let hash_based = name.any(&["slhdsa", "hashslhdsa", "sphincs"]);
    let sphincs = name.has("sphincs");
    let grouped = name.any(&["dh", "gostsig", "gosthash"]);
    let rsa = name.any(&["rsa", "rsapad"]);
    let encrypts = !ciphers(name).is_empty();
    let sizes = Sizes { slh_dsa: name.any(&["slhdsa", "hashslhdsa"]), modulus: rsa || name.has("dh"), date_until: name.date_until() };
    let unread = |(i, w): (usize, &Word)| {
        let before = i.checked_sub(1).and_then(|i| name.words.get(i)).copied();
        match *w {
            Number(n) => !sizes.explain(name, i, n),
            Filler("none") => name.words.get(i + 1) != Some(&Known("with")),
            Filler("128s" | "128f" | "192s" | "192f" | "256s" | "256f") => !hash_based,
            // `ssh-mldsa65-cert-v01`.
            Filler("v") => before != Some(Filler("cert")),
            // The variants of SPHINCS+ before its standard.
            Filler("simple" | "robust") => !sphincs,
            Filler(f) => !BESIDE_POST_QUANTUM.contains(&f),
            Known("gost" | "group" | "exchange") => !grouped,
            Known("mgf") => !rsa,
            Known(mode) if MODES.contains(&mode) => !encrypts,
            _ => false,
        }
    };
    sign || name.unexplained() || has_final && name.has("draft") || name.words.iter().enumerate().any(unread)
}

/// What the numbers of a post-quantum name can belong to.
struct Sizes {
    slh_dsa: bool,
    /// RSA or finite-field Diffie-Hellman is in the name.
    modulus: bool,
    /// The date in `http://www.w3.org/2021/04/xmldsig-more#ml-dsa-65` is
    /// before this word.
    date_until: usize,
}

impl Sizes {
    /// Whether the number `n`, the word `i` of `name`, is a size or a parameter
    /// set of the algorithm before it.
    fn explain(&self, name: &Name, i: usize, n: u32) -> bool {
        let digest = |n: u32| matches!(n, 224 | 256 | 384 | 512);
        let word = |back: usize| i.checked_sub(back).and_then(|i| name.words.get(i)).copied();
        // `SLH-DSA-SHA2-128` leaves out `s` or `f`.
        let category = matches!(n, 128 | 192 | 256) && self.slh_dsa;
        i < self.date_until
            || match word(1) {
                Some(Known("sha")) => (1..=3).contains(&n) || digest(n) || category,
                Some(Known("shake")) => matches!(n, 128 | 256) || category,
                Some(Known(
                    "rsa" | "dh" | "ffdhe" | "modp" | "group" | "aes" | "camellia" | "aria" | "chacha" | "rc4" | "des" | "umac",
                )) => true,
                Some(Known("blake2" | "blake2b" | "blake2s" | "blake3" | "ripemd")) => true,
                Some(Known(k)) if PARAMETER_SETS.iter().any(|(w, _)| *w == k) => {
                    PARAMETER_SETS.iter().any(|(w, sets)| *w == k && sets.contains(&n))
                }
                Some(Known(k)) if POST_QUANTUM.contains(&k) => true,
                Some(Number(2 | 3)) if word(2) == Some(Known("sha")) => digest(n) || category,
                Some(Number(512)) if word(2) == Some(Known("sha")) => matches!(n, 224 | 256),
                Some(Filler("fips")) => matches!(n, 203..=206),
                Some(Filler("rfc")) => true,
                Some(Filler("v")) => word(2) == Some(Filler("cert")),
                // `mldsa44_pss2048`.
                _ => MODULI.contains(&n) && self.modulus,
            }
    }
}

/// The broken and weak algorithms next to a post-quantum one: its name must
/// not hide them.
fn weak_beside(s: &str, name: &Name) -> Vec<Algorithm> {
    let mut out: Vec<Algorithm> = ciphers(name)
        .into_iter()
        // `Dilithium2-AES` expands its seed with AES: no part of its own.
        .filter(|a| is_weak(a) || is_unrated(a) && a.family != Family::Aes)
        .collect();
    if name.has("null") {
        out.push(no_encryption());
    }
    out.extend(other_macs(name));
    // In a suite the digest at the end is the MAC's, as in `suite`.
    let mac = name.has("hmac") || !ciphers(name).is_empty() && ["-sha", "-sha1", "-md5"].iter().any(|e| s.ends_with(e));
    let hashes = digests_beside(name);
    if mac {
        out.extend(hashes.iter().map(hmac).filter(is_weak));
    } else if name.any(&["kdf", "hkdf"]) {
        out.extend(hashes.iter().map(|h| kdf(if name.has("hkdf") { "HKDF" } else { "KDF" }, Some(h))).filter(is_weak));
    } else {
        out.extend(hashes.iter().filter(|h| is_broken(h)).cloned());
    }
    // One without a size is a part of the scheme, as in `XMSS-SHA2_10_256`.
    out.extend(hashes.into_iter().filter(|h| is_unrated(h) && !h.name.ends_with("(unrecognised size)")));
    out
}

/// The digests in the name of a post-quantum algorithm, without the one that a
/// parameter set of SLH-DSA or SPHINCS+ is named after: `SHA2-128s`,
/// `sha256-192f`, `SHAKE-256`.
fn digests_beside(name: &Name) -> Vec<Algorithm> {
    if !name.any(&["slhdsa", "hashslhdsa", "sphincs"]) {
        return digests(name);
    }
    let words = name.words;
    let size = |i: usize| match words.get(i) {
        Some(Filler("128s" | "128f" | "192s" | "192f" | "256s" | "256f")) => true,
        // A bare number is one behind the scheme alone: before it, it is the
        // length of a digest of its own (CA-2).
        Some(Number(128 | 192 | 256)) => {
            [2, 3].iter().filter_map(|back| i.checked_sub(*back)).any(|at| matches!(words[at], Known("slhdsa" | "hashslhdsa" | "sphincs")))
        }
        _ => false,
    };
    let mut rest: Vec<Word> = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let family = match (words[i], words.get(i + 1)) {
            (Known("sha"), Some(Number(2 | 256))) | (Known("shake"), Some(Number(128 | 256))) if size(i + 2) => 3,
            // `sphincssha2128fsimple`.
            (Known("sha"), Some(Number(2128 | 2192 | 2256))) => 2,
            (Known("shake"), _) if size(i + 1) => 2,
            _ => 0,
        };
        if family == 0 {
            rest.push(words[i]);
        }
        i += family.max(1);
    }
    digests(&Name { words: &rest })
}

fn post_quantum(raw: &str, s: &str, name: &Name) -> Option<Vec<Algorithm>> {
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
    let mut classical = {
        let mut rest: Vec<Word> = Vec::new();
        let mut skip_number = false;
        for w in name.words {
            let pq = matches!(w, Known(k) if POST_QUANTUM.contains(k));
            if !pq && !(skip_number && matches!(w, Number(_))) {
                rest.push(*w);
            }
            skip_number = pq;
        }
        public_key(&Name { words: &rest })
    };
    let weak = weak_beside(s, name);
    let mut out: Vec<Algorithm> = Vec::new();
    // What is not understood may be the classical half, or another scheme.
    let other_variant = is_other_variant(raw, name);
    let read = |a: Algorithm, understood: bool| if understood || !a.status.is_pq_safe() { a } else { unrecognised_variant(a) };
    let understood = !other_variant && !name.has("25519");

    // --- Key encapsulation, alone or in a hybrid ---
    for (word, draft) in [("mlkem", false), ("kyber", true)] {
        if !name.has(word) {
            continue;
        }
        let set = set(word, &[512, 768, 1024]);
        if classical.is_empty() || !out.is_empty() {
            out.push(read(if draft { kyber(set) } else { ml_kem(set.unwrap_or(0)) }, understood));
            continue;
        }
        // Its other half is understood, so `25519` is explained. A name that
        // only contains a hybrid's name (`notx25519mlkem768`) is not that
        // hybrid (U6-F11).
        out.push(read(hybrid_of(set, draft, name, &classical), !other_variant));
        // The key exchange is the half of the hybrid. What else is there
        // signs (`ECDHE-KYBER-RSA-AES256-GCM-SHA384`), and is not protected.
        let exchange = classical.iter().position(|a| a.primitive == Primitive::KeyAgree);
        if let Some(half) = exchange.or_else(|| classical.iter().position(|a| a.primitive == Primitive::Pke)) {
            if !is_broken(&classical[half]) {
                classical.remove(half);
            }
        }
    }
    // tinyssh and OpenSSH 8.0 used sntrup4591761 before sntrup761 (RFC 9941).
    // No document of NIST gives the older set a category.
    let hybrid_sntrup = name.has("sntrup") && name.has("x25519") && !name.any(&["mlkem", "kyber"]);
    let hybrid_sntrup = match name.number_after("sntrup").filter(|_| hybrid_sntrup) {
        Some(761) => Some(hybrid_kem("sntrup761x25519-sha512", 1)),
        Some(4591761) => Some(hybrid_kem("sntrup4591761x25519-sha512", 0)),
        _ => None,
    };
    if let Some(a) = hybrid_sntrup.clone() {
        out.push(read(a, understood));
        classical.retain(|a| a.family != Family::Xdh);
    }

    // --- Signatures, alone or in a composite ---
    // The pre-hash versions: `HashML-DSA-65`, `id-hash-ml-dsa-65-with-sha512`,
    // `CKM_HASH_SLH_DSA_SHA256`.
    let prehash = name.any(&["hashmldsa", "hashslhdsa"]) || s.contains("hash-ml-dsa") || s.contains("hash-slh-dsa");
    let sets = [44, 65, 87];
    let mut signatures = Vec::new();
    if name.any(&["mldsa", "hashmldsa"]) {
        let set = set("mldsa", &sets).or_else(|| set("hashmldsa", &sets)).unwrap_or(0);
        signatures.push(if prehash { hash_ml_dsa(set) } else { ml_dsa(set) });
    }
    if name.has("dilithium") {
        signatures.push(dilithium(set("dilithium", &[2, 3, 5])));
    }
    if name.any(&["slhdsa", "hashslhdsa"]) {
        let set = slh_param(s);
        signatures.push(if prehash { hash_slh_dsa(set.as_deref()) } else { slh_dsa(set.as_deref()) });
    }
    if name.has("sphincs") {
        signatures.push(sphincs(slh_param(s).as_deref()));
    }
    if name.has("fndsa") {
        signatures.push(fn_dsa(set("fndsa", &[512, 1024]).unwrap_or(0)));
    }
    if name.has("falcon") {
        // Falcon is also the name of other products.
        let set = set("falcon", &[512, 1024]);
        signatures.push(if name.unexplained() && set.is_none() { unrecognised_name() } else { falcon(set) });
    }
    // FIPS 204 section 5.4 and FIPS 205 section 10.2 ask for an approved digest
    // as strong as the parameter set: with MD5 or SHA-1, ML-DSA-87 with
    // SHA-256, or any with SM3, it is not the standard's.
    let beside = digests_beside(name);
    let sound = !digests(name).iter().any(is_broken) && !beside.iter().any(is_unrated);
    // In a composite the digest can be that of the classical signature.
    let judged: &[Algorithm] = if prehash || classical.is_empty() { &beside } else { &[] };
    // One of an unknown length is not long enough either.
    let too_short = |a: &Algorithm| judged.iter().any(|h| h.classical_bits.is_none_or(|b| b < digest_bits_for(a)));
    for a in signatures {
        let sound = sound && !too_short(&a);
        let a = match classical.first() {
            Some(c) if a.primitive == Primitive::Signature => {
                let composite = composite_signature(a, c);
                if !is_broken(c) {
                    classical.remove(0);
                }
                composite
            }
            _ => a,
        };
        out.push(read(a, understood && sound));
    }

    // --- What else the name says ---
    let mut rest = classical;
    if name.has("sike") {
        rest.push(broken_post_quantum("SIKE", Primitive::Kem));
    }
    if name.has("rainbow") {
        rest.push(broken_post_quantum("Rainbow", Primitive::Signature));
    }
    let unrated = UNRATED_POST_QUANTUM.iter().filter(|(w, ..)| name.has(w) && (*w != "sntrup" || hybrid_sntrup.is_none()));
    rest.extend(unrated.map(|(_, n, p)| unknown(n, Family::Other, *p)));
    rest.extend(weak);
    for a in rest {
        if !out.iter().any(|b| b.name == a.name) {
            out.push(a);
        }
    }
    Some(out)
}

/// The strength against collisions that a digest signed with `a` needs: 128,
/// 192 or 256 bits for the categories 1 and 2, 3 and 4, and 5.
fn digest_bits_for(a: &Algorithm) -> u16 {
    match a.nist_quantum_level {
        0..=2 => 128,
        3 | 4 => 192,
        _ => 256,
    }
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
    let of = |family: Family| classical.iter().any(|a| a.family == family);
    let half = if x25519 {
        "X25519"
    } else if of(Family::Dh) {
        "FFDH"
    } else if of(Family::Rsa) && !of(Family::Ecdh) && !of(Family::Xdh) {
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
    // `SHAKE128-SLH-DSA-SHAKE-256f`: the `s` behind 128 is that of the name.
    let flat = flat.replace("slhdsa", "|").replace("sphincs", "|");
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
    let encrypts = ciphers(name);
    let null = name.has("null");
    let prefixed = name.position("tls") == Some(0) || name.position("tls13") == Some(0);
    if name.has("scsv") && prefixed {
        // A signalling value such as TLS_FALLBACK_SCSV is no algorithm.
        return Some(vec![]);
    }
    let first = name.words.iter().find(|w| !matches!(w, Filler(_))).copied();
    let opens = matches!(first, Some(Known(w)) if SUITE_KEY_EXCHANGE.contains(&w));
    let ending = s.rsplit('-').next().unwrap_or_default();
    let mac_ending = matches!(ending, "sha" | "sha256" | "sha384" | "md5" | "ccm" | "ccm8") || ending.starts_with("gost");
    let integrity_only = prefixed && encrypts.is_empty() && matches!(name.words.get(1), Some(Known("sha")));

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

    let something = !encrypts.is_empty() || null;
    if !(prefixed && (something || integrity_only || name.has("with")) || (opens && s.contains('-') || bare) && something) {
        return None;
    }
    // `CKM_RSA_AES_KEY_WRAP` is no suite.
    if opens && !mac_ending && !name.any(&["poly1305", "with", "gcm", "cbc"]) {
        return None;
    }

    let mut out = Vec::new();
    let keys = public_key(name);
    let (no_key_exchange, no_cipher) = (keys.is_empty(), encrypts.is_empty());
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
