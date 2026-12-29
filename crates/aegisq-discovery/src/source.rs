//! Source-code detection: regular-expression rules over cryptographic API
//! call sites in common languages.
//!
//! This is deliberately simple and explainable: every finding names the rule
//! that produced it. Rules are line-based; for the grammars in [`crate::ast`]
//! they also run on multi-line calls rendered as one logical line. The
//! spellings of comments, numbers and strings the rules need not know are
//! dealt with in `source/lexical.rs`, with and without a syntax tree.

use aegisq_core::algorithm::{self as alg, Algorithm, Family, Primitive};
use aegisq_core::untrusted::Context;
use aegisq_core::{AssetKind, Confidence, Finding, Location, Usage};
use regex::{Regex, RegexSet};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::sync::{LazyLock, OnceLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Lang {
    Python,
    Jvm,
    Go,
    Js,
    Rust,
    C,
    CSharp,
    Solidity,
    Ruby,
    Php,
}

impl Lang {
    pub fn from_extension(ext: &str) -> Option<Lang> {
        Some(match ext.to_ascii_lowercase().as_str() {
            "py" | "pyw" => Lang::Python,
            "java" | "kt" | "kts" | "scala" | "groovy" => Lang::Jvm,
            "go" => Lang::Go,
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => Lang::Js,
            "rs" => Lang::Rust,
            "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" | "m" | "mm" => Lang::C,
            "cs" => Lang::CSharp,
            "sol" => Lang::Solidity,
            "rb" => Lang::Ruby,
            "php" => Lang::Php,
            _ => return None,
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            Lang::Python => "python",
            Lang::Jvm => "jvm",
            Lang::Go => "go",
            Lang::Js => "javascript",
            Lang::Rust => "rust",
            Lang::C => "c",
            Lang::CSharp => "csharp",
            Lang::Solidity => "solidity",
            Lang::Ruby => "ruby",
            Lang::Php => "php",
        }
    }
}

/// How a rule turns a match into an algorithm.
#[derive(Clone, Copy)]
pub(crate) enum Algo {
    /// A fixed algorithm.
    Fixed(fn() -> Algorithm),
    /// Identify the `alg` capture group.
    Capture,
    /// Identify `template` with `{alg}` replaced by the `alg` capture group.
    Template(&'static str),
    /// RSA with the key size in the `bits` (or `bits2`) capture group.
    RsaBits,
    /// A generic EC key on the curve in the `alg` capture group.
    EcCurve,
    /// An OpenSSL list of TLS groups in the `list` capture group.
    GroupList,
    /// An OpenSSL list of TLS cipher suites in the `list` capture group.
    CipherList,
    /// Like `Capture`, but a bare hash means "signature chosen by the key", and
    /// the hash itself if it is weak.
    KeyDependentSignature,
}

/// A pattern rule. Grammar modules in [`crate::ast`] may hold their own
/// tables of these (see `rule_tables`), built with the `rule!` macro.
pub(crate) struct Rule {
    pub(crate) id: &'static str,
    pub(crate) langs: &'static [Lang],
    pub(crate) pattern: &'static str,
    pub(crate) algo: Algo,
    pub(crate) usage: Usage,
    pub(crate) confidence: Confidence,
    pub(crate) note: Option<&'static str>,
    /// An identifier rule ([`vocab`]): its pattern names the structural
    /// context, and a match may start inside a string literal (never in a
    /// comment or documentation).
    pub(crate) literal: bool,
}

const PY: &[Lang] = &[Lang::Python];
const JVM: &[Lang] = &[Lang::Jvm];
const GO: &[Lang] = &[Lang::Go];
const JS: &[Lang] = &[Lang::Js];
const RS: &[Lang] = &[Lang::Rust];
const C: &[Lang] = &[Lang::C];
const CS: &[Lang] = &[Lang::CSharp];
const SOL: &[Lang] = &[Lang::Solidity];
const RB: &[Lang] = &[Lang::Ruby];
const PHP: &[Lang] = &[Lang::Php];

use Confidence::{High as H, Medium as M};
use Usage::{
    Authentication as AUTH, DataEncryption as ENC, Integrity as INT, KeyEstablishment as KEX, TransactionSigning as TX, Unknown as UNK,
};

macro_rules! rule {
    ($id:expr, $langs:expr, $pat:expr, $algo:expr, $usage:expr, $conf:expr) => {
        Rule { id: $id, langs: $langs, pattern: $pat, algo: $algo, usage: $usage, confidence: $conf, note: None, literal: false }
    };
    ($id:expr, $langs:expr, $pat:expr, $algo:expr, $usage:expr, $conf:expr, $note:expr) => {
        Rule { id: $id, langs: $langs, pattern: $pat, algo: $algo, usage: $usage, confidence: $conf, note: Some($note), literal: false }
    };
}
#[allow(unused_imports)] // For the grammar rule tables in crate::ast.
pub(crate) use rule;

/// A bracket and what it encloses, with one more bracket in it for each `+`:
/// `$open`, `$close` and `$other` are the classes of what opens it, closes it
/// and is neither.
macro_rules! closed {
    ($open:literal $other:literal $close:literal) => {
        concat!($open, $other, "*", $close)
    };
    ($open:literal $other:literal $close:literal + $($deeper:tt)*) => {
        concat!($open, "(?:", $other, "|", closed!($open $other $close $($deeper)*), ")*", $close)
    };
}
/// Text with any parentheses in it closed, up to nine deep: what stands before
/// an argument of a call that is matched by its name, so that
/// `new(key.encode("utf-8"), MODE_ECB)` is read to its end and
/// `keygen(f(key_size=1), n)` does not lend its number to the outer call.
/// Brackets in strings do not count ([`Masked`]). A call that nests deeper is
/// not read: the rules that use this need another one for the call alone, so
/// that it is reported without what stands in its arguments.
macro_rules! args {
    () => {
        concat!("(?:[^()]|", closed!(r"\(" "[^()]" r"\)" + + + + + + + +), ")*?")
    };
}
/// One such argument, up to its comma, with any brackets in it closed.
macro_rules! arg {
    () => {
        concat!(r"(?:[^(),\[\]{}]|", closed!(r"[(\[{]" r"[^()\[\]{}]" r"[)\]}]" + + + + + + + +), ")*,")
    };
}
/// The shortest text between two properties of one object literal, with whole
/// objects in it.
macro_rules! gap {
    () => {
        concat!("(?:[^{}]|", closed!(r"\{" "[^{}]" r"\}" + + + + + + + +), ")*?")
    };
}
#[allow(unused_imports)] // For the grammar rule tables in crate::ast.
pub(crate) use {arg, closed, gap};

/// Whether a rule reads past the arguments or properties before the one it
/// wants, and so needs the brackets of the text to be the code's.
fn reads_past(pattern: &str) -> bool {
    [args!(), arg!(), gap!()].iter().any(|p| pattern.contains(p))
}

fn rsa_unknown() -> Algorithm {
    alg::rsa(None)
}
fn ecdsa_unknown() -> Algorithm {
    alg::ecdsa(None)
}
fn ecdh_unknown() -> Algorithm {
    alg::ecdh(None)
}
fn ecdsa_k1() -> Algorithm {
    alg::ecdsa(Some("secp256k1"))
}
fn dsa_unknown() -> Algorithm {
    alg::dsa(None)
}
fn dh_unknown() -> Algorithm {
    alg::dh(None)
}
fn aes_unknown() -> Algorithm {
    alg::aes(None, None)
}
fn aes_ecb() -> Algorithm {
    alg::aes(None, Some("ecb"))
}
/// ML-KEM where the parameter set is not in the matched text.
fn ml_kem_unknown() -> Algorithm {
    alg::ml_kem(0)
}

/// Ordered most-specific first: on a given line, the first rule to report an
/// algorithm family wins.
static RULES: &[Rule] = &[
    // ---------------- Python (cryptography, PyCryptodome, stdlib, PyJWT) ----
    rule!(
        "py.crypto.rsa.keygen.bits",
        PY,
        concat!(
            r"rsa\.generate_private_key\((?:",
            args!(),
            r"\bkey_size\s*=\s*(?P<bits>\d{3,5})|",
            arg!(),
            r"\s*(?P<bits2>\d{3,5})\s*[,)])"
        ),
        Algo::RsaBits,
        UNK,
        H
    ),
    rule!("py.crypto.rsa.keygen", PY, r"rsa\.generate_private_key\(", Algo::Fixed(rsa_unknown), UNK, H),
    rule!("py.crypto.rsa.oaep", PY, r"padding\.OAEP\(", Algo::Fixed(rsa_unknown), KEX, M),
    // PSS is a signature padding only; PKCS1v15 pads RSA signatures and RSA
    // encryption alike, so its use is left to the algorithm.
    rule!("py.crypto.rsa.pss", PY, r"padding\.PSS\(", Algo::Fixed(rsa_unknown), AUTH, H),
    rule!("py.crypto.rsa.pkcs1v15", PY, r"padding\.PKCS1v15\(", Algo::Fixed(rsa_unknown), UNK, M),
    rule!("py.crypto.ec.keygen", PY, r"ec\.generate_private_key\(\s*ec\.(?P<alg>\w+)", Algo::EcCurve, UNK, H),
    rule!("py.crypto.ec.keygen.unsized", PY, r"\bec\.generate_private_key\(", Algo::Fixed(ecdsa_unknown), UNK, H),
    rule!("py.crypto.ecdsa", PY, r"ec\.ECDSA\(", Algo::Fixed(ecdsa_unknown), AUTH, H),
    rule!("py.crypto.ecdh", PY, r"ec\.ECDH\(\)", Algo::Fixed(ecdh_unknown), KEX, H),
    rule!("py.crypto.ed25519", PY, r"Ed25519PrivateKey|Ed25519PublicKey", Algo::Fixed(alg::ed25519), AUTH, H),
    rule!("py.crypto.ed448", PY, r"Ed448PrivateKey|Ed448PublicKey", Algo::Fixed(alg::ed448), AUTH, H),
    rule!("py.crypto.x448", PY, r"X448PrivateKey|X448PublicKey", Algo::Fixed(alg::x448), KEX, H),
    rule!("py.crypto.x25519", PY, r"X25519PrivateKey|X25519PublicKey", Algo::Fixed(alg::x25519), KEX, H),
    rule!("py.crypto.dh", PY, r"dh\.generate_parameters\(", Algo::Fixed(dh_unknown), KEX, H),
    rule!("py.crypto.dsa", PY, r"\bdsa\.(?:generate_private_key|generate_parameters)\(", Algo::Fixed(dsa_unknown), AUTH, H),
    // The package `rsa`.
    rule!("py.rsa.newkeys", PY, r"\brsa\.newkeys\(\s*(?:nbits\s*=\s*)?(?P<bits>\d{3,5})", Algo::RsaBits, UNK, H),
    rule!("py.rsa.newkeys.unsized", PY, r"\brsa\.newkeys\(", Algo::Fixed(rsa_unknown), UNK, H),
    rule!("py.crypto.cipher.ecb", PY, r"modes\.ECB\(", Algo::Fixed(aes_ecb), ENC, M),
    rule!(
        "py.crypto.cipher",
        PY,
        r"algorithms\.(?P<alg>AES(?:128|256)?|TripleDES|Blowfish|ARC4|ChaCha20|CAST5|SEED|IDEA|RC2|SM4|Camellia)\b",
        Algo::Capture,
        ENC,
        H
    ),
    rule!(
        "py.crypto.aead.keygen",
        PY,
        r"\b(?:AESGCM|AESCCM)\.generate_key\(\s*bit_length\s*=\s*(?P<alg>128|192|256)",
        Algo::Template("aes-{alg}-gcm"),
        ENC,
        H
    ),
    rule!("py.crypto.aead", PY, r"\b(?P<alg>AESGCM|ChaCha20Poly1305|AESCCM)\(", Algo::Capture, ENC, H),
    rule!(
        "py.hashlib.pbkdf2",
        PY,
        concat!(r#"\bhashlib\.pbkdf2_hmac\((?:\s*['"](?P<alg>[\w-]+)['"]|"#, args!(), r#"\bhash_name\s*=\s*['"](?P<alg2>[\w-]+)['"])"#),
        Algo::Template("pbkdf2-hmac-{alg}"),
        UNK,
        H
    ),
    // The name can be given as `name=`, in any place.
    rule!(
        "py.hashlib.new",
        PY,
        concat!(r#"hashlib\.new\((?:\s*['"](?P<alg>[^'"]+)['"]|"#, args!(), r#"\bname\s*=\s*['"](?P<alg2>[^'"]+)['"])"#),
        Algo::Capture,
        INT,
        H
    ),
    rule!(
        "py.hashlib.file_digest",
        PY,
        concat!(
            r#"\bhashlib\.file_digest\((?:"#,
            arg!(),
            r#"\s*['"](?P<alg>[^'"]+)['"]|"#,
            args!(),
            r#"\bdigest\s*=\s*['"](?P<alg2>[^'"]+)['"])"#
        ),
        Algo::Capture,
        INT,
        H
    ),
    rule!(
        "py.hmac.hash",
        PY,
        concat!(
            r"\bhmac\.(?:new|digest)\(",
            args!(),
            r#"(?:hashlib\.(?P<alg>md5|sha1|sha224|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512)\b|['"](?P<alg2>md5|sha1|sha224|sha256|sha384|sha512)['"])"#
        ),
        Algo::Template("hmac-{alg}"),
        INT,
        H
    ),
    rule!("py.hmac", PY, r"\bhmac\.(?:new|digest)\(", Algo::Template("hmac"), INT, M),
    rule!(
        "py.hashlib",
        PY,
        r"hashlib\.(?P<alg>md5|sha1|sha224|sha256|sha384|sha512|sha3_224|sha3_256|sha3_384|sha3_512|blake2b|blake2s)\(",
        Algo::Capture,
        INT,
        H
    ),
    rule!(
        "py.crypto.hashes",
        PY,
        r"hashes\.(?P<alg>MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA512_224|SHA512_256|SHA3_224|SHA3_256|SHA3_384|SHA3_512|SM3)\(",
        Algo::Capture,
        INT,
        M
    ),
    // A hash passed or stored as a value (`hashlib.sha256`, `hashes.SHA256`)
    // still decides the algorithm; after the call rules, so a call keeps
    // their confidence.
    rule!("py.hashlib.ref.sha2", PY, r"\bhashlib\.sha(?P<alg>224|256|384|512)\b", Algo::Template("sha-{alg}"), INT, M),
    rule!(
        "py.hashlib.ref",
        PY,
        r"\bhashlib\.(?P<alg>md5|sha1|sha3_224|sha3_256|sha3_384|sha3_512|blake2b|blake2s)\b",
        Algo::Capture,
        INT,
        M
    ),
    rule!("py.crypto.hashes.ref.sha2", PY, r"\bhashes\.SHA(?P<alg>224|256|384|512)\b", Algo::Template("sha-{alg}"), INT, M),
    rule!("py.crypto.hashes.ref", PY, r"\bhashes\.(?P<alg>MD5|SHA1|SHA3_224|SHA3_256|SHA3_384|SHA3_512)\b", Algo::Capture, INT, M),
    rule!("py.pycryptodome.rsa", PY, r"RSA\.generate\(\s*(?P<bits>\d{3,5})", Algo::RsaBits, UNK, H),
    // Here and in the other `.unsized` rules: a key size that is not a number
    // the scan can read still makes an RSA key.
    rule!("py.pycryptodome.rsa.unsized", PY, r"\bRSA\.generate\(", Algo::Fixed(rsa_unknown), UNK, H),
    rule!("py.pycryptodome.pkcs1", PY, r"PKCS1_(?:OAEP|v1_5)\.new\(", Algo::Fixed(rsa_unknown), KEX, H),
    rule!("py.pycryptodome.ecc", PY, r#"ECC\.generate\(\s*curve\s*=\s*['"](?P<alg>[\w-]+)['"]"#, Algo::EcCurve, UNK, H),
    rule!("py.pycryptodome.ecc.unsized", PY, r"\bECC\.generate\(", Algo::Fixed(ecdsa_unknown), UNK, H),
    // The value of `MODE_ECB` is 1.
    rule!(
        "py.pycryptodome.aes.ecb",
        PY,
        concat!(r"AES\.new\((?:", args!(), r"\bMODE_ECB\b|", arg!(), r"\s*(?:mode\s*=\s*)?1\s*[,)])"),
        Algo::Fixed(aes_ecb),
        ENC,
        H
    ),
    rule!(
        "py.pycryptodome.aes",
        PY,
        concat!(r"AES\.new\(", args!(), "MODE_(?P<alg>GCM|CBC|CTR|CCM|CFB|OFB|EAX|SIV)"),
        Algo::Template("aes-{alg}"),
        ENC,
        H
    ),
    // The mode is chosen at run time, or stands where the scan cannot read it.
    rule!(AES_UNSIZED, PY, r"\bAES\.new\(", Algo::Fixed(aes_unknown), ENC, H),
    rule!("py.pycryptodome.des", PY, r"\b(?P<alg>DES3|DES|ARC4|Blowfish)\.new\(", Algo::Capture, ENC, H),
    rule!("py.pycryptodome.rc2", PY, r"\bARC2\.new\(", Algo::Template("rc2"), ENC, H),
    rule!(
        "py.pycryptodome.hash",
        PY,
        r"\b(?P<alg>MD2|MD4|MD5|SHA|SHA1|SHA224|SHA256|SHA384|SHA512|RIPEMD160)\.new\(",
        Algo::Capture,
        INT,
        H
    ),
    rule!(
        "py.pycryptodome.hmac.hash",
        PY,
        concat!(r"\bHMAC\.new\(", args!(), r"\b(?P<alg>MD5|SHA|SHA1|SHA224|SHA256|SHA384|SHA512)\s*[,)]"),
        Algo::Template("hmac-{alg}"),
        INT,
        H
    ),
    rule!("py.pycryptodome.hmac", PY, r"\bHMAC\.new\(", Algo::Template("hmac"), INT, M),
    rule!("py.ssl.ciphers", PY, r#"\.set_ciphers\(\s*['"](?P<list>[^'"]+)['"]"#, Algo::CipherList, UNK, H),
    rule!("py.jwt", PY, concat!(r"jwt\.encode\(", args!(), r#"algorithm\s*=\s*['"](?P<alg>\w+)['"]"#), Algo::Capture, AUTH, H),
    rule!("py.paramiko", PY, r"paramiko\.(?P<alg>RSAKey|ECDSAKey|Ed25519Key|DSSKey)", Algo::Capture, AUTH, M),
    rule!("py.oqs.kem", PY, r#"oqs\.KeyEncapsulation\(\s*['"](?P<alg>[\w+-]+)['"]"#, Algo::Capture, KEX, H),
    rule!("py.oqs.sig", PY, r#"oqs\.Signature\(\s*['"](?P<alg>[\w+-]+)['"]"#, Algo::Capture, AUTH, H),
    rule!("py.eth", PY, r"Account\.sign_transaction\(|\.sign_transaction\(|eth_account|coincurve", Algo::Fixed(ecdsa_k1), TX, M),
    // ---------------- JVM (JCA / JCE, BouncyCastle, jjwt, web3j) -------------
    rule!(
        "jvm.cipher.default-aes",
        JVM,
        r#"Cipher\.getInstance\(\s*"AES"\s*[,)]"#,
        Algo::Fixed(aes_ecb),
        ENC,
        H,
        "\"AES\" without mode defaults to AES/ECB/PKCS5Padding in the SunJCE provider"
    ),
    rule!("jvm.cipher", JVM, r#"Cipher\.getInstance\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, ENC, H),
    rule!("jvm.signature", JVM, r#"Signature\.getInstance\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, AUTH, H),
    rule!("jvm.keyagreement", JVM, r#"KeyAgreement\.getInstance\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, KEX, H),
    rule!("jvm.kem", JVM, r#"KEM\.getInstance\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, KEX, H),
    rule!("jvm.keypairgen", JVM, r#"KeyPairGenerator\.getInstance\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, UNK, H),
    rule!("jvm.keygen", JVM, r#"KeyGenerator\.getInstance\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, ENC, M),
    rule!(
        "jvm.keyfactory",
        JVM,
        r#"\b(?:KeyFactory|AlgorithmParameterGenerator)\.getInstance\(\s*"(?P<alg>[^"]+)""#,
        Algo::Capture,
        UNK,
        M
    ),
    // A key for a weak cipher or MAC: what uses it can be elsewhere.
    rule!(
        "jvm.keyspec",
        JVM,
        concat!(
            r"\bnew\s+SecretKeySpec\(",
            args!(),
            r#""(?P<alg>(?i:DES|DESede|TripleDES|RC2|RC4|ARCFOUR|Blowfish|HmacMD5|HmacSHA1))"\s*\)"#
        ),
        Algo::Capture,
        UNK,
        M
    ),
    rule!("jvm.keyspec.des", JVM, r"\bDESKeySpec\(", Algo::Fixed(alg::des), ENC, H),
    rule!("jvm.keyspec.3des", JVM, r"\bDESedeKeySpec\(", Algo::Fixed(alg::triple_des), ENC, H),
    // Bouncy Castle's own classes.
    rule!("jvm.bc.digest", JVM, r"\bnew\s+(?P<alg>MD2|MD4|MD5|SHA1|RIPEMD160)Digest\(", Algo::Capture, INT, H),
    rule!("jvm.bc.engine", JVM, r"\bnew\s+(?P<alg>DES|DESede|RC2|RC4|Blowfish)Engine\(", Algo::Capture, ENC, H),
    rule!("jvm.digest", JVM, r#"MessageDigest\.getInstance\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, INT, H),
    // Password-based encryption names its digest and cipher.
    rule!("jvm.secretkeyfactory", JVM, r#"SecretKeyFactory\.getInstance\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, UNK, H),
    rule!("jvm.mac", JVM, r#"Mac\.getInstance\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, INT, H),
    rule!(
        "jvm.cipher.unwrap",
        JVM,
        concat!(r"\.unwrap\(", args!(), r#""(?P<alg>[^"]+)"\s*,\s*Cipher\.(?:SECRET|PRIVATE|PUBLIC)_KEY\b"#),
        Algo::Capture,
        UNK,
        M
    ),
    // Commons Codec, and Spring's class of the same name.
    rule!(
        "jvm.codec.digest",
        JVM,
        r"\bDigestUtils\.(?P<alg>md2|md5|sha|sha1|sha256|sha384|sha512|sha512_224|sha512_256|sha3_224|sha3_256|sha3_384|sha3_512)(?:Hex|Digest|DigestAsHex)?\(",
        Algo::Capture,
        INT,
        H
    ),
    rule!(
        "jvm.codec.digest.get",
        JVM,
        r"\bDigestUtils\.get(?P<alg>Md2|Md5|Sha|Sha1|Sha256|Sha384|Sha512|Sha512_224|Sha512_256|Sha3_224|Sha3_256|Sha3_384|Sha3_512)Digest\(",
        Algo::Capture,
        INT,
        H
    ),
    rule!("jvm.codec.digest.name", JVM, r#"\b(?:DigestUtils\.getDigest|new\s+DigestUtils)\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, INT, H),
    rule!(
        "jvm.codec.digest.constant",
        JVM,
        r"\bMessageDigestAlgorithms\.(?P<alg>MD2|MD5|SHA_1|SHA_224|SHA_256|SHA_384|SHA_512|SHA_512_224|SHA_512_256|SHA3_224|SHA3_256|SHA3_384|SHA3_512)\b",
        Algo::Capture,
        INT,
        M
    ),
    rule!(
        "jvm.codec.hmac",
        JVM,
        r"\bHmacUtils\.(?:hmac|getHmac)(?P<alg>Md5|Sha1|Sha256|Sha384|Sha512)(?:Hex)?\(|\bHmacAlgorithms\.HMAC_(?P<alg2>MD5|SHA_1|SHA_224|SHA_256|SHA_384|SHA_512)\b",
        Algo::Template("hmac-{alg}"),
        INT,
        H
    ),
    rule!("jvm.guava.hash", JVM, r"\bHashing\.(?P<alg>md5|sha1|sha256|sha384|sha512)\(", Algo::Capture, INT, H),
    rule!("jvm.guava.hmac", JVM, r"\bHashing\.hmac(?P<alg>Md5|Sha1|Sha256|Sha512)\(", Algo::Template("hmac-{alg}"), INT, H),
    rule!("jvm.ecspec", JVM, r#"ECGenParameterSpec\(\s*"(?P<alg>[^"]+)""#, Algo::EcCurve, UNK, H),
    rule!("jvm.rsa.init", JVM, r"RSAKeyGenParameterSpec\(\s*(?P<bits>\d{3,5})", Algo::RsaBits, UNK, M),
    rule!("jvm.rsa.init.unsized", JVM, r"\bnew\s+RSAKeyGenParameterSpec\(", Algo::Fixed(rsa_unknown), UNK, M),
    rule!("jvm.jjwt", JVM, r"SignatureAlgorithm\.(?P<alg>RS\d{3}|PS\d{3}|ES\d{3}|HS\d{3})", Algo::Capture, AUTH, H),
    rule!("jvm.web3j", JVM, r"Sign\.signMessage\(|TransactionEncoder\.signMessage\(|Credentials\.create\(", Algo::Fixed(ecdsa_k1), TX, M),
    // ---------------- Go -------------------------------------------------------
    rule!("go.rsa.keygen", GO, concat!(r"rsa\.GenerateKey\(", arg!(), r"\s*(?P<bits>\d{3,5})"), Algo::RsaBits, UNK, H),
    rule!("go.rsa.keygen.unsized", GO, r"\brsa\.GenerateKey\(", Algo::Fixed(rsa_unknown), UNK, H),
    rule!("go.rsa.sign", GO, r"rsa\.(?:SignPKCS1v15|SignPSS)\(", Algo::Fixed(rsa_unknown), AUTH, H),
    rule!("go.rsa.verify", GO, r"rsa\.(?:VerifyPKCS1v15|VerifyPSS)\(", Algo::Fixed(rsa_unknown), AUTH, H),
    rule!("go.rsa.encrypt", GO, r"rsa\.(?:EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15)\(", Algo::Fixed(rsa_unknown), KEX, H),
    rule!("go.dsa", GO, r"\bdsa\.(?:GenerateParameters|GenerateKey|Sign)\(", Algo::Fixed(dsa_unknown), AUTH, H),
    rule!("go.ecdsa.keygen", GO, r"ecdsa\.GenerateKey\(\s*elliptic\.(?P<alg>P\d+)\(", Algo::Template("ecdsa-{alg}"), AUTH, H),
    rule!("go.ecdsa.keygen.unsized", GO, r"\becdsa\.GenerateKey\(", Algo::Fixed(ecdsa_unknown), AUTH, H),
    rule!("go.ecdsa.sign", GO, r"ecdsa\.(?:Sign|SignASN1)\(", Algo::Fixed(ecdsa_unknown), AUTH, H),
    rule!("go.ecdsa.verify", GO, r"ecdsa\.(?:Verify|VerifyASN1)\(", Algo::Fixed(ecdsa_unknown), AUTH, H),
    rule!("go.ecdh", GO, r"ecdh\.(?P<alg>X25519|P256|P384|P521)\(\)", Algo::Template("ecdh-{alg}"), KEX, H),
    rule!("go.ed25519", GO, r"ed25519\.(?:GenerateKey|Sign|NewKeyFromSeed)\(", Algo::Fixed(alg::ed25519), AUTH, H),
    rule!("go.ed25519.verify", GO, r"ed25519\.(?:Verify|VerifyWithOptions)\(", Algo::Fixed(alg::ed25519), AUTH, H),
    rule!("go.x25519", GO, r"curve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\(", Algo::Fixed(alg::x25519), KEX, H),
    rule!(
        "go.mlkem",
        GO,
        r"mlkem\.(?:GenerateKey|NewDecapsulationKey|NewEncapsulationKey)(?P<alg>768|1024)\(",
        Algo::Template("ml-kem-{alg}"),
        KEX,
        H
    ),
    rule!("go.tls.curve", GO, r"tls\.(?P<alg>X25519MLKEM768|X25519|CurveP256|CurveP384|CurveP521)\b", Algo::Capture, KEX, H),
    // The packages `sha256` and `sha512` also hold SHA-224, SHA-384 and
    // SHA-512/t: `sha512.New384`, `sha256.Sum224`.
    rule!(
        "go.hash.variant",
        GO,
        r"\bsha256\.(?:New|Sum)(?P<alg>224)\(|\bsha512\.(?:New|Sum)(?P<alg2>384|512_224|512_256)\(",
        Algo::Template("sha-{alg}"),
        INT,
        H
    ),
    rule!("go.hash", GO, r"\b(?P<alg>md4|md5|sha1|ripemd160|sha256|sha512)\.(?:New|Sum(?:256|512)?)\(", Algo::Capture, INT, H),
    rule!(
        "go.hmac.variant",
        GO,
        r"hmac\.New\(\s*(?:sha256\.New(?P<alg>224)|sha512\.New(?P<alg2>384|512_224|512_256))\b",
        Algo::Template("hmac-sha-{alg}"),
        INT,
        H
    ),
    rule!("go.hmac.hash", GO, r"hmac\.New\(\s*(?P<alg>md5|sha1|sha256|sha512)\.New\b", Algo::Template("hmac-{alg}"), INT, H),
    rule!("go.hmac", GO, r"hmac\.New\(", Algo::Template("hmac"), INT, M),
    // The digest of a key derivation, before it is read as one on its own.
    rule!(
        "go.pbkdf2.hash",
        GO,
        concat!(r"\bpbkdf2\.Key\(", args!(), r"\b(?P<alg>md5|sha1|sha256|sha512)\.New\b"),
        Algo::Template("pbkdf2-hmac-{alg}"),
        UNK,
        H
    ),
    rule!(
        "go.hkdf.hash",
        GO,
        concat!(r"\bhkdf\.(?:New|Key|Extract|Expand)\(", args!(), r"\b(?P<alg>md5|sha1|sha256|sha512)\.New\b"),
        Algo::Template("hkdf-{alg}"),
        UNK,
        H
    ),
    rule!("go.pbkdf2", GO, r"\bpbkdf2\.Key\(", Algo::Template("pbkdf2"), UNK, M),
    rule!("go.hkdf", GO, r"\bhkdf\.(?:New|Key|Extract|Expand)\(", Algo::Template("hkdf"), UNK, M),
    // `crypto.MD5.New()`, of the packages that register themselves there.
    rule!(
        "go.crypto.hash",
        GO,
        r"\bcrypto\.(?P<alg>MD4|MD5|MD5SHA1|SHA1|SHA224|SHA256|SHA384|SHA512|RIPEMD160|SHA3_224|SHA3_256|SHA3_384|SHA3_512|SHA512_224|SHA512_256)\.New\(",
        Algo::Capture,
        INT,
        H
    ),
    // A broken digest given to a signature: `rsa.SignPKCS1v15(r, k, crypto.SHA1,
    // d)`. What a value is compared with is not used.
    rule!(
        "go.crypto.hash.value",
        GO,
        r"(?:\bcase\b[^:]*|[!=]=\s*)\bcrypto\.\w+|\bcrypto\.(?P<alg>MD4|MD5|MD5SHA1|SHA1|RIPEMD160)\b",
        Algo::Capture,
        INT,
        M
    ),
    // A broken digest passed or stored as a value (`newMAC(md5.New, key)`). In
    // the calls that are named here it is an HMAC's.
    rule!(
        "go.hash.value",
        GO,
        concat!(r"\b(?:hmac\.New|hkdf\.\w+|pbkdf2\.Key)\(", args!(), r"\b\w+\.New\b|\b(?P<alg>md4|md5|sha1|ripemd160)\.New\b"),
        Algo::Capture,
        INT,
        M
    ),
    rule!("go.3des", GO, r"des\.NewTripleDESCipher\(", Algo::Fixed(alg::triple_des), ENC, H),
    rule!("go.des", GO, r"des\.NewCipher\(", Algo::Fixed(alg::des), ENC, H),
    rule!("go.rc4", GO, r"rc4\.NewCipher\(", Algo::Fixed(alg::rc4), ENC, H),
    rule!("go.aes", GO, r"aes\.NewCipher\(", Algo::Fixed(aes_unknown), ENC, M),
    rule!("go.eth", GO, r"types\.SignTx\(|crypto\.Sign\(\s*\w+,\s*\w*[Pp]riv", Algo::Fixed(ecdsa_k1), TX, M),
    // ---------------- JavaScript / TypeScript --------------------------------
    rule!(
        "js.keypair",
        JS,
        r#"generateKeyPair(?:Sync)?\(\s*['"](?P<alg>rsa|rsa-pss|dsa|ed25519|ed448|x25519|x448|dh)['"]"#,
        Algo::Capture,
        UNK,
        H
    ),
    rule!("js.keypair.ec", JS, r#"generateKeyPair(?:Sync)?\(\s*['"]ec['"]"#, Algo::Fixed(ecdsa_unknown), UNK, H),
    rule!("js.rsa.modulus", JS, r"modulusLength\s*:\s*(?P<bits>\d{3,5})", Algo::RsaBits, UNK, M),
    // The key in quotes: the match starts in a string.
    Rule { literal: true, ..rule!("js.rsa.modulus.quoted", JS, r#"['"]modulusLength['"]\s*:\s*(?P<bits>\d{3,5})"#, Algo::RsaBits, UNK, M) },
    rule!("js.nodersa", JS, r#"\bnew\s+NodeRSA\(\s*\{\s*['"]?b['"]?\s*:\s*(?P<bits>\d{3,5})"#, Algo::RsaBits, UNK, H),
    // The first two alternatives capture nothing, so a WebCrypto ECDH curve
    // is not also reported as an ECDSA key (js.webcrypto.ecdh.curve reports it).
    rule!(
        "js.namedcurve",
        JS,
        concat!(
            r#"\bname\s*:\s*['"]ECDH['"]"#,
            gap!(),
            r#"\bnamedCurve\s*:\s*['"][\w-]+['"]|\bnamedCurve\s*:\s*['"][\w-]+['"]"#,
            gap!(),
            r#"\bname\s*:\s*['"]ECDH['"]|namedCurve\s*:\s*['"](?P<alg>[\w-]+)['"]"#
        ),
        Algo::EcCurve,
        UNK,
        M
    ),
    rule!("js.sign", JS, r#"create(?:Sign|Verify)\(\s*['"](?P<alg>[^'"]+)['"]"#, Algo::KeyDependentSignature, AUTH, H),
    rule!("js.hash", JS, r#"createHash\(\s*['"](?P<alg>[^'"]+)['"]"#, Algo::Capture, INT, H),
    // `crypto.hash('md5', data)`, only with its module: the name says little.
    rule!("js.hash.oneshot", JS, r#"\bcrypto\.hash\(\s*['"](?P<alg>[^'"]+)['"]"#, Algo::Capture, INT, H),
    rule!("js.tls.ciphers", JS, r#"\bciphers['"]?\s*[:=]\s*['"](?P<list>[^'"]+)['"]"#, Algo::CipherList, UNK, M),
    rule!("js.hmac", JS, r#"createHmac\(\s*['"](?P<alg>[^'"]+)['"]"#, Algo::Template("hmac-{alg}"), INT, H),
    rule!("js.hkdf", JS, r#"\bhkdf(?:Sync)?\(\s*['"](?P<alg>[^'"]+)['"]"#, Algo::Template("hkdf-{alg}"), UNK, H),
    // What module `imports` calls the packages `md5`, `sha1` and the like.
    rule!("js.npm.digest", JS, r"\bnpm_digest\.(?P<alg>md5|sha1)\(", Algo::Capture, INT, H),
    rule!("js.pbkdf2", JS, r"\bpbkdf2(?:Sync)?\(", Algo::Template("pbkdf2"), UNK, M),
    rule!("js.forge.hmac", JS, r"\bhmac\.create\(\)", Algo::Template("hmac"), INT, M),
    rule!("js.cipher", JS, r#"create(?:Cipheriv|Decipheriv|Cipher)\(\s*['"](?P<alg>[^'"]+)['"]"#, Algo::Capture, ENC, H),
    rule!("js.ecdh", JS, r#"createECDH\(\s*['"](?P<alg>[^'"]+)['"]"#, Algo::Template("ecdh-{alg}"), KEX, H),
    rule!("js.dh", JS, r"createDiffieHellman(?:Group)?\(", Algo::Fixed(dh_unknown), KEX, H),
    rule!(
        "js.webcrypto",
        JS,
        r#"name\s*:\s*['"](?P<alg>RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|Ed25519|X25519|AES-GCM|AES-CBC|AES-CTR|AES-KW)['"]"#,
        Algo::Capture,
        UNK,
        M
    ),
    rule!("js.jose", JS, r#"(?:algorithm|alg)\s*:\s*['"](?P<alg>(?:RS|PS|ES|HS)\d{3}K?|EdDSA)['"]"#, Algo::Capture, AUTH, H),
    rule!(
        "js.cryptojs",
        JS,
        r"CryptoJS\.(?P<alg>MD5|SHA1|SHA256|SHA512|AES|TripleDES|DES|RC4|HmacMD5|HmacSHA1|HmacSHA256)\b",
        Algo::Capture,
        UNK,
        H
    ),
    rule!("js.forge.rsa", JS, r"pki\.rsa\.generateKeyPair\(\s*(?:\{\s*bits\s*:\s*)?(?P<bits>\d{3,5})", Algo::RsaBits, UNK, H),
    rule!("js.forge.rsa.unsized", JS, r"\bpki\.rsa\.generateKeyPair\(", Algo::Fixed(rsa_unknown), UNK, H),
    rule!("js.eth", JS, r"new\s+(?:ethers\.)?Wallet\(|\.signTransaction\(|\.signMessage\(", Algo::Fixed(ecdsa_k1), TX, M),
    // ---------------- Rust -----------------------------------------------------
    rule!("rs.rsa.keygen", RS, concat!(r"RsaPrivateKey::new\(", arg!(), r"\s*(?P<bits>\d{3,5})"), Algo::RsaBits, UNK, H),
    rule!("rs.rsa", RS, r"\b(?:RsaPrivateKey|RsaPublicKey|Pkcs1v15Sign|Oaep)\b", Algo::Fixed(rsa_unknown), UNK, M),
    rule!("rs.ecdsa", RS, r"\b(?P<alg>p256|p384|p521)::ecdsa\b", Algo::Template("ecdsa-{alg}"), AUTH, H),
    rule!("rs.ecdh", RS, r"\b(?P<alg>p256|p384|p521)::ecdh\b", Algo::Template("ecdh-{alg}"), KEX, H),
    rule!("rs.k256", RS, r"\bk256::ecdsa\b|\bsecp256k1::", Algo::Fixed(ecdsa_k1), AUTH, H),
    rule!("rs.ed25519", RS, r"ed25519_dalek::", Algo::Fixed(alg::ed25519), AUTH, H),
    rule!("rs.x25519", RS, r"x25519_dalek::", Algo::Fixed(alg::x25519), KEX, H),
    // The sizes in `RSA_PKCS1_2048_8192_SHA256` are the range it accepts.
    rule!(
        "rs.ring.sig",
        RS,
        r"signature::(?:(?P<alg>ECDSA_P256\w*|ECDSA_P384\w*|ED25519)|(?P<alg2>RSA_PKCS1|RSA_PSS)\w*)\b",
        Algo::Capture,
        AUTH,
        H
    ),
    rule!("rs.ring.agree", RS, r"agreement::(?P<alg>X25519|ECDH_P256|ECDH_P384)\b", Algo::Capture, KEX, H),
    rule!("rs.ring.keypair.ecdsa", RS, r"\bEcdsaKeyPair::", Algo::Fixed(ecdsa_unknown), AUTH, H),
    rule!("rs.ring.keypair.rsa", RS, r"\bRsaKeyPair::", Algo::Fixed(rsa_unknown), AUTH, H),
    rule!("rs.ring.keypair.ed25519", RS, r"\bEd25519KeyPair::", Algo::Fixed(alg::ed25519), AUTH, H),
    rule!("rs.rustls.kx", RS, r"kx_group::(?P<alg>X25519MLKEM768|MLKEM768|X25519|SECP256R1|SECP384R1)\b", Algo::Capture, KEX, H),
    rule!("rs.mlkem", RS, r"\b(?P<alg>MlKem512|MlKem768|MlKem1024)\b", Algo::Capture, KEX, H),
    rule!("rs.mldsa", RS, r"\b(?P<alg>MlDsa44|MlDsa65|MlDsa87)\b", Algo::Capture, AUTH, H),
    rule!("rs.aesgcm", RS, r"\bAes(?P<alg>128|256)Gcm\b", Algo::Template("aes-{alg}-gcm"), ENC, H),
    rule!("rs.chacha", RS, r"\bChaCha20Poly1305\b", Algo::Fixed(alg::chacha20_poly1305), ENC, H),
    rule!(
        "rs.hash",
        RS,
        r"\b(?:(?P<alg>Md2|Md4|Md5|Ripemd160|Sha1|Sha256|Sha512)::(?:new|new_with_prefix|digest|default)|(?P<alg2>md5)::compute)\(",
        Algo::Capture,
        INT,
        H
    ),
    rule!(
        "rs.hash.trait",
        RS,
        r"<\s*(?:\w+::)*(?P<alg>Md2|Md4|Md5|Ripemd160|Sha1|Sha256|Sha512)\s+as\s+(?:\w+::)*Digest\s*>::(?:new|new_with_prefix|digest)\(",
        Algo::Capture,
        INT,
        H
    ),
    rule!("rs.openssl.md.name", RS, r#"\bMessageDigest::from_name\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, INT, H),
    rule!("rs.rc4", RS, r"\bRc4(?:::<[\w:]+>)?::(?:new|new_from_slice)\(", Algo::Fixed(alg::rc4), ENC, H),
    rule!("rs.des", RS, r"des::(?:TdesEde3|Des)\b", Algo::Fixed(alg::triple_des), ENC, H),
    // ---------------- C / C++ (OpenSSL) ---------------------------------------
    rule!(
        "c.openssl.rsa.bits",
        C,
        concat!(
            r"(?:(?:RSA_generate_key_ex|EVP_PKEY_CTX_set_rsa_keygen_bits)\(",
            arg!(),
            r"|(?:RSA_generate_key|EVP_RSA_gen)\()\s*(?P<bits>\d{3,5})"
        ),
        Algo::RsaBits,
        UNK,
        H
    ),
    rule!(
        "c.openssl.rsa.unsized",
        C,
        r"\b(?:RSA_generate_key(?:_ex)?|EVP_PKEY_CTX_set_rsa_keygen_bits|EVP_RSA_gen)\(",
        Algo::Fixed(rsa_unknown),
        UNK,
        H
    ),
    rule!("c.openssl.pkey.name", C, r#"EVP_PKEY_(?:CTX_new_from_name|Q_keygen)\([^"]*"(?P<alg>[^"]+)""#, Algo::Capture, UNK, H),
    rule!("c.openssl.pkey.ec", C, r"\bEVP_PKEY_EC\b", Algo::Fixed(ecdsa_unknown), UNK, M),
    rule!("c.openssl.pkey", C, r"\bEVP_PKEY_(?P<alg>RSA|ED25519|ED448|X25519|X448|DH|DSA)\b", Algo::Capture, UNK, M),
    rule!("c.openssl.nid", C, r"\bNID_(?P<alg>X9_62_prime256v1|secp384r1|secp521r1|secp256k1)\b", Algo::EcCurve, UNK, H),
    rule!(
        "c.openssl.md",
        C,
        r"\bEVP_(?P<alg>md2|md4|md5|md5_sha1|mdc2|ripemd160|sha1|sha224|sha256|sha384|sha512|sha3_224|sha3_256|sha3_384|sha3_512)\(\s*\)",
        Algo::Capture,
        INT,
        H
    ),
    rule!("c.mbedtls.digest", C, r"\bmbedtls_(?P<alg>md2|md4|md5|sha1|ripemd160)(?:_starts)?(?:_ret)?\(", Algo::Capture, INT, H),
    rule!("c.mbedtls.des", C, r"\bmbedtls_des_(?:setkey_(?:enc|dec)|crypt_(?:ecb|cbc))\(", Algo::Fixed(alg::des), ENC, H),
    rule!("c.mbedtls.3des", C, r"\bmbedtls_des3_(?:set[23]key_(?:enc|dec)|crypt_(?:ecb|cbc))\(", Algo::Fixed(alg::triple_des), ENC, H),
    rule!("c.mbedtls.rc4", C, r"\bmbedtls_arc4_(?:setup|crypt)\(", Algo::Fixed(alg::rc4), ENC, H),
    // The names that libgcrypt, CNG and CryptoAPI give weak algorithms. What a
    // value is compared with is not used, and a header defines them all.
    rule!(
        "c.constant",
        C,
        concat!(
            r"(?:\bcase\s+|[!=]=\s*|#\s*define\s+)(?:GCRY|BCRYPT|CALG)_\w+|",
            r"\bGCRY_(?:MD|CIPHER)_(?P<alg>MD2|MD4|MD5|SHA1|RMD160|3DES|DES|ARCFOUR)\b|",
            r"\b(?:BCRYPT_(?P<alg2>MD2|MD4|MD5|SHA1|3DES|DES|RC2|RC4)_ALGORITHM|CALG_(?P<alg3>MD2|MD4|MD5|SHA1|3DES|DES|RC2|RC4))\b"
        ),
        Algo::Capture,
        UNK,
        M
    ),
    // OpenSSL's one-shot and streaming digests, and CommonCrypto's.
    rule!("c.digest", C, r"\b(?:CC_)?(?P<alg>MD2|MD4|MD5|RIPEMD160|SHA1|SHA224|SHA256|SHA384|SHA512)(?:_Init)?\(", Algo::Capture, INT, M),
    rule!(
        "c.openssl.legacy.des",
        C,
        r"\bDES_(?:set_key(?:_checked|_unchecked)?|ecb_encrypt|ncbc_encrypt)\(",
        Algo::Fixed(alg::des),
        ENC,
        H
    ),
    rule!("c.openssl.legacy.3des", C, r"\bDES_e(?:cb3|de3_c[bf][cb]\d*)_encrypt\(", Algo::Fixed(alg::triple_des), ENC, H),
    rule!("c.openssl.legacy", C, r"\b(?P<alg>RC2|RC4|BF)_set_key\(", Algo::Capture, ENC, H),
    rule!(
        "c.openssl.name",
        C,
        concat!(r"\b(?:EVP_get_(?:digest|cipher)byname\(|EVP_(?:MD|CIPHER)_fetch\(", arg!(), r#")\s*"(?P<alg>[^"]+)""#),
        Algo::Capture,
        UNK,
        H
    ),
    rule!(
        "c.openssl.cipher",
        C,
        r"\bEVP_(?P<alg>aes_(?:128|192|256)_(?:gcm|cbc|ecb|ctr|ccm|cfb\d*|ofb)|(?:des_ede3|des_ede|des|desx|rc2|rc2_40|rc2_64|bf|cast5|idea|seed)_(?:cbc|ecb|cfb\d*|ofb)|des_ede3?|rc4|rc4_40|rc4_hmac_md5|chacha20_poly1305)\(\s*\)",
        Algo::Capture,
        ENC,
        H
    ),
    rule!(
        "c.openssl.groups",
        C,
        concat!(r"SSL(?:_CTX)?_set1_(?:groups|curves)_list\(", arg!(), r#"\s*"(?P<list>[^"]+)""#),
        Algo::GroupList,
        KEX,
        H
    ),
    rule!(
        "c.openssl.ciphers",
        C,
        concat!(r"\bSSL(?:_CTX)?_set_(?:cipher_list|ciphersuites)\(", arg!(), r#"\s*"(?P<list>[^"]+)""#),
        Algo::CipherList,
        UNK,
        H
    ),
    // ---------------- C# / .NET -----------------------------------------------
    rule!("cs.rsa.bits", CS, r"(?:RSA\.Create|new\s+RSACryptoServiceProvider)\(\s*(?P<bits>\d{3,5})\s*\)", Algo::RsaBits, UNK, H),
    rule!("cs.rsa", CS, r"\bRSA\.Create\(|new\s+RSACryptoServiceProvider\(", Algo::Fixed(rsa_unknown), UNK, H),
    rule!("cs.ecdsa", CS, r"\bECDsa\.Create\(", Algo::Fixed(ecdsa_unknown), AUTH, H),
    rule!("cs.ecdh", CS, r"\bECDiffieHellman\.Create\(", Algo::Fixed(ecdh_unknown), KEX, H),
    // A curve passed to ECDiffieHellman is consumed without a capture (so no
    // finding): it is an ECDH key there (`cs.ecdh.curve`), not an EC key of
    // unknown use.
    rule!(
        "cs.curve",
        CS,
        r"\b(?:ECDiffieHellman\.Create|new\s+ECDiffieHellman(?:Cng|OpenSsl))\(\s*(?:curve\s*:\s*)?ECCurve\.NamedCurves\.\w+|NamedCurves\.(?P<alg>nistP256|nistP384|nistP521)\b",
        Algo::EcCurve,
        UNK,
        M
    ),
    rule!(
        "cs.hash",
        CS,
        r"\b(?P<alg>MD5|SHA1|SHA256|SHA384|SHA512)\.(?:Create|HashData)\(|new\s+(?P<alg2>MD5|SHA1)CryptoServiceProvider",
        Algo::Capture,
        INT,
        H
    ),
    rule!(
        "cs.pbkdf2.hash",
        CS,
        concat!(r"\bnew\s+Rfc2898DeriveBytes\(", args!(), r"\bHashAlgorithmName\.(?P<alg>MD5|SHA1|SHA256|SHA384|SHA512)\b"),
        Algo::Template("pbkdf2-hmac-{alg}"),
        UNK,
        H
    ),
    rule!(
        "cs.pbkdf2",
        CS,
        r"\bnew\s+Rfc2898DeriveBytes\(",
        Algo::Template("pbkdf2"),
        UNK,
        M,
        "the constructors without a hash algorithm use HMAC-SHA-1"
    ),
    rule!(
        "cs.create.name",
        CS,
        r#"\b(?:(?:HashAlgorithm|KeyedHashAlgorithm|HMAC|SymmetricAlgorithm|AsymmetricAlgorithm)\.Create|CryptoConfig\.CreateFromName)\(\s*"(?:System\.Security\.Cryptography\.)?(?P<alg>[^"]+)""#,
        Algo::Capture,
        UNK,
        H
    ),
    rule!("cs.symmetric", CS, r"\b(?P<alg>TripleDES|DES|RC2)\.Create\(", Algo::Capture, ENC, H),
    rule!("cs.ecb", CS, r"CipherMode\.ECB\b", Algo::Fixed(aes_ecb), ENC, M),
    rule!("cs.aes", CS, r"\bAes\.Create\(|\bnew\s+AesGcm\(", Algo::Fixed(aes_unknown), ENC, M),
    rule!("cs.mlkem", CS, r"\bMLKem\.(?:GenerateKey|ImportEncapsulationKey)", Algo::Fixed(ml_kem_unknown), KEX, M),
    // ---------------- Solidity -------------------------------------------------
    rule!(
        "sol.ecrecover",
        SOL,
        r"\becrecover\(|ECDSA\.recover\(",
        Algo::Fixed(ecdsa_k1),
        TX,
        H,
        "on-chain authorisation relies on secp256k1 ECDSA signatures"
    ),
    // ---------------- Ruby / PHP -----------------------------------------------
    // Ruby needs no brackets around the arguments of a call.
    rule!("rb.rsa", RB, r"OpenSSL::PKey::RSA\.(?:new|generate)(?:\(\s*|\s+)(?P<bits>\d{3,5})", Algo::RsaBits, UNK, H),
    rule!(
        "rb.pkey.rsa",
        RB,
        concat!(
            r#"\bOpenSSL::PKey\.generate_key(?:\(|\s+)\s*['"]RSA(?:-PSS)?['"]"#,
            args!(),
            r#"\brsa_keygen_bits['"]?\s*(?::|=>)\s*(?P<bits>\d{3,5})"#
        ),
        Algo::RsaBits,
        UNK,
        H
    ),
    rule!("rb.pkey", RB, r#"\bOpenSSL::PKey\.generate_(?:key|parameters)(?:\(|\s+)\s*['"](?P<alg>[^'"]+)['"]"#, Algo::Capture, UNK, H),
    rule!("rb.rsa.unsized", RB, r"\bOpenSSL::PKey::RSA\.(?:new\(|generate(?:\(|\s))", Algo::Fixed(rsa_unknown), UNK, H),
    rule!("rb.dsa", RB, r"\bOpenSSL::PKey::DSA\.(?:new|generate)(?:\(|\s+)\s*\d", Algo::Fixed(dsa_unknown), AUTH, H),
    rule!("rb.digest", RB, r"(?:OpenSSL::)?Digest::(?P<alg>MD4|MD5|RMD160|SHA1|SHA256|SHA384|SHA512)\b", Algo::Capture, INT, H),
    rule!(
        "rb.digest.name",
        RB,
        r#"OpenSSL::Digest(?:(?:::Digest)?\.(?:new|digest|hexdigest|base64digest)(?:\(|\s)|\()\s*['"](?P<alg>[^'"]+)['"]"#,
        Algo::Capture,
        INT,
        H
    ),
    rule!(
        "rb.hmac.name",
        RB,
        concat!(
            r#"OpenSSL::HMAC\.(?:(?:digest|hexdigest|base64digest)(?:\(|\s)\s*['"](?P<alg>[^'"]+)['"]|new(?:\(|\s)"#,
            arg!(),
            r#"\s*['"](?P<alg2>[^'"]+)['"])"#
        ),
        Algo::Template("hmac-{alg}"),
        INT,
        H
    ),
    rule!("rb.cipher", RB, r#"OpenSSL::Cipher(?:::Cipher)?\.new(?:\(|\s)\s*['"](?P<alg>[^'"]+)['"]"#, Algo::Capture, ENC, H),
    rule!("rb.cipher.class", RB, r"\bOpenSSL::Cipher::(?P<alg>DES|RC2|RC4|BF)\.new\b", Algo::Capture, ENC, H),
    rule!("php.rsa", PHP, r#"['"]private_key_bits['"]\s*=>\s*(?P<bits>\d{3,5})"#, Algo::RsaBits, UNK, H),
    rule!("php.rsa.unsized", PHP, r#"['"]private_key_bits['"]\s*=>"#, Algo::Fixed(rsa_unknown), UNK, H),
    // Any argument but none; the function's own definition is left out below.
    rule!("php.hash", PHP, r"\b(?P<alg>(?i:md5|sha1))(?i:_file)?\(\s*[^\s)]", Algo::Capture, INT, M),
    rule!(
        "php.hash.name",
        PHP,
        concat!(
            r"\b(?i:hash|hash_init|hash_file)\(\s*['\x22](?P<alg>[^'\x22]+)['\x22]|\b(?i:openssl_digest)\(",
            arg!(),
            r"\s*['\x22](?P<alg2>[^'\x22]+)['\x22]"
        ),
        Algo::Capture,
        INT,
        H
    ),
    rule!("php.hmac.name", PHP, r#"\b(?i:hash_hmac(?:_file)?)\(\s*['"](?P<alg>[^'"]+)['"]"#, Algo::Template("hmac-{alg}"), INT, H),
    rule!("php.pbkdf2", PHP, r#"\b(?i:hash_pbkdf2)\(\s*['"](?P<alg>[^'"]+)['"]"#, Algo::Template("pbkdf2-hmac-{alg}"), UNK, H),
    rule!("php.hkdf", PHP, r#"\b(?i:hash_hkdf)\(\s*['"](?P<alg>[^'"]+)['"]"#, Algo::Template("hkdf-{alg}"), UNK, H),
    rule!(
        "php.sign",
        PHP,
        concat!(
            r"\b(?i:openssl_(?:sign|verify))\(",
            arg!(),
            arg!(),
            arg!(),
            r"\s*(?:['\x22](?P<alg>[^'\x22]+)['\x22]|OPENSSL_ALGO_(?P<alg2>MD2|MD4|MD5|SHA1|SHA224|SHA256|SHA384|SHA512)\b)"
        ),
        Algo::KeyDependentSignature,
        AUTH,
        M
    ),
    rule!("php.cipher", PHP, concat!(r"(?i:openssl_(?:en|de)crypt)\(", arg!(), r#"\s*['"](?P<alg>[^'"]+)['"]"#), Algo::Capture, ENC, H),
];

struct Compiled {
    rule: &'static Rule,
    re: Regex,
    /// See [`reads_past`].
    past: bool,
}

/// The rule for an AES call of PyCryptodome whose mode is not known. The mode can
/// then be a selection made at run time, which module `dynamic` records.
pub(crate) const AES_UNSIZED: &str = "py.pycryptodome.aes.unsized";

mod code;
pub mod dynamic;
mod helpers;
mod imports;
mod lexical;
pub use helpers::{module_name, CallSite, CrossFile, Helper, SourceScan, MAX_ALGORITHMS};
#[cfg(feature = "ast")]
pub(crate) use lexical::blank;
pub(crate) use lexical::{java_escapes, line_ends, without_false_comments};
mod versions;
mod vocab;

/// The grammar modules' rule tables, then [`RULES`], then the identifier
/// vocabulary ([`vocab::RULES`]): a grammar's own rules are more specific,
/// so they come first, and call-site rules win over bare identifiers.
static COMPILED: LazyLock<Vec<Compiled>> = LazyLock::new(|| {
    crate::ast::rule_tables()
        .into_iter()
        .flatten()
        .chain(RULES)
        .chain(vocab::RULES)
        .map(|rule| {
            let re = Regex::new(rule.pattern).unwrap_or_else(|e| panic!("rule {}: {e}", rule.id));
            Compiled { rule, re, past: reads_past(rule.pattern) }
        })
        .collect()
});

/// The rules of one language, and all of them as one pattern set.
struct LangRules {
    rules: Vec<&'static Compiled>,
    set: RegexSet,
}

impl LangRules {
    fn of(lang: Lang) -> &'static LangRules {
        static ALL: [OnceLock<LangRules>; 10] = [const { OnceLock::new() }; 10];
        ALL[lang as usize].get_or_init(|| {
            let rules: Vec<&Compiled> = COMPILED.iter().filter(|c| c.rule.langs.contains(&lang)).collect();
            let set = RegexSet::new(rules.iter().map(|c| c.rule.pattern)).expect("the rules compile, each and together");
            LangRules { rules, set }
        })
    }

    /// The rules that match somewhere in `text`, in order. A file of a million
    /// short lines would spend its time on starting every rule on each.
    fn matching(&'static self, text: &Masked) -> impl Iterator<Item = &'static Compiled> {
        let raw = self.set.matches(&in_ascii(text.raw));
        let masked = text.masked.as_deref().map(|m| self.set.matches(&in_ascii(m)));
        let found = move |i: &usize| raw.matched(*i) || (self.rules[*i].past && masked.as_ref().is_some_and(|m| m.matched(*i)));
        (0..self.rules.len()).filter(found).map(|i| self.rules[i])
    }
}

/// A segment's text, and the same text with the brackets and commas in its
/// strings and comments taken out, for the rules that read past arguments:
/// `new(b"Th1s(1s", MODE_ECB)` closes the bracket it opens.
struct Masked<'a> {
    raw: &'a str,
    /// `None` if there are none. As long as `raw`.
    masked: Option<String>,
}

impl<'a> Masked<'a> {
    fn new(lang: Lang, raw: &'a str) -> Masked<'a> {
        Masked { raw, masked: lexical::without_brackets(lang, raw) }
    }

    /// The matches of `c`. Where strings start is a guess (a quote in a regular
    /// expression, a window of a long line), so a match that only the text as
    /// written has counts too.
    fn captures<'t>(&'t self, c: &Compiled) -> Vec<regex::Captures<'t>> {
        let raw = c.re.captures_iter(self.raw);
        let Some(masked) = self.masked.as_deref().filter(|_| c.past) else { return raw.collect() };
        let start = |c: &regex::Captures| c.get(0).map_or(0, |m| m.start());
        let mut all: Vec<_> = c.re.captures_iter(masked).collect();
        let first: HashSet<usize> = all.iter().map(start).collect();
        all.extend(raw.filter(|c| !first.contains(&start(c))));
        all.sort_by_key(start);
        all
    }
}

/// Whether the expression `arg` is the name of one algorithm, as a rule reads it:
/// `Digest::SHA256`, with what makes a value of it (`.new`, `.getJcaName()`).
fn is_named(lang: Lang, arg: &str) -> bool {
    static MEMBERS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\(?\)*(?:\.\w+(?:\(\))?)*$").expect("compiles"));
    // JavaScript has no value for an algorithm but its name: a call gives
    // something else, such as a digest.
    if lang == Lang::Js && arg.contains('(') {
        return false;
    }
    let masked = Masked::new(lang, arg);
    let named = |c: &Compiled, caps: &regex::Captures| {
        let Some(m) = caps.get(0) else { return false };
        let (before, after) = (arg[..m.start()].trim_start_matches("new "), &arg[m.end()..]);
        before.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | ':'))
            && !m.as_str().starts_with(['"', '\'', '`'])
            && MEMBERS.is_match(after)
            && !algorithms_for(c, lang, arg, caps).is_empty()
    };
    LangRules::of(lang).matching(&masked).any(|c| masked.captures(c).iter().any(|caps| named(c, caps)))
}

/// `text` with an ASCII character of the same class for every other one: `\b`
/// makes a large pattern set slow on text that is not ASCII. No rule names a
/// character outside ASCII, so what matches `text` matches this too.
fn in_ascii(text: &str) -> Cow<'_, str> {
    static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\w").expect("compiles"));
    if text.is_ascii() {
        return Cow::Borrowed(text);
    }
    let class = |c: char| match c {
        _ if c.is_ascii() => c,
        _ if c.is_whitespace() => ' ',
        _ if WORD.is_match(c.encode_utf8(&mut [0; 4])) => 'x',
        _ => '\u{1}',
    };
    text.chars().map(class).collect()
}

/// Usage implied by the algorithm itself, used when the rule does not know.
fn usage_from_algorithm(a: &Algorithm, rule_usage: Usage) -> Usage {
    if rule_usage != Usage::Unknown {
        // A symmetric cipher found by a "signature" rule is still encryption etc.
        return match (rule_usage, a.primitive) {
            (Usage::Authentication, Primitive::Hash) => Usage::Integrity,
            (Usage::KeyEstablishment, Primitive::Ae | Primitive::BlockCipher | Primitive::StreamCipher) => Usage::DataEncryption,
            _ => rule_usage,
        };
    }
    match a.primitive {
        Primitive::KeyAgree | Primitive::Kem => Usage::KeyEstablishment,
        Primitive::Signature => Usage::Authentication,
        Primitive::Ae | Primitive::BlockCipher | Primitive::StreamCipher => Usage::DataEncryption,
        Primitive::Hash | Primitive::Mac | Primitive::Xof => Usage::Integrity,
        _ => Usage::Unknown,
    }
}

/// The rules that capture the whole name that a call of a cryptographic API
/// takes for its algorithm: such a call uses one also if AegisQ does not know
/// the name (C1-F8). With each, whether a name that is put together at run
/// time (`"AES" + mode`) is a runtime selection (module `dynamic`). The other
/// rules match a fixed list of names, or cannot fail to give an algorithm.
const NAME_RULES: &[(&str, bool)] = &[
    ("py.hashlib.new", true),
    ("py.jwt", false),
    ("py.oqs.kem", false),
    ("py.oqs.sig", false),
    ("jvm.cipher", true),
    ("jvm.signature", true),
    ("jvm.keyagreement", true),
    ("jvm.kem", true),
    ("jvm.keypairgen", true),
    ("jvm.keygen", true),
    ("jvm.digest", true),
    ("jvm.mac", true),
    ("jvm.secretkeyfactory", true),
    ("jvm.cipher.unwrap", false),
    ("js.hash", true),
    ("js.hash.oneshot", true),
    ("js.cipher", true),
    ("jvm.keyfactory", true),
    ("py.hashlib.file_digest", true),
    ("rs.openssl.md.name", false),
    ("rb.pkey", true),
    ("c.openssl.pkey.name", false),
    ("c.openssl.name", true),
    ("c.openssl.md", false),
    ("cs.create.name", true),
    ("cs.bc.keypairgen", false),
    ("cs.bc.keygen", false),
    ("cs.bc.cipher", false),
    ("cs.bc.signer", false),
    ("cs.bc.digest", false),
    ("cs.bc.agreement", false),
    ("rb.cipher", true),
    ("rb.digest.name", true),
    ("php.cipher", true),
    ("php.hash.name", true),
];

const UNRECOGNISED: &str = "AegisQ does not know the algorithm name in this call, so it is unknown what the call uses";

/// Whether the text before a match leaves no doubt that the call is one of
/// the cryptographic API. `createHash("...")` alone can be a function of the
/// project that hashes its argument; it counts with its module, also if that
/// comes from the file's imports.
fn is_crypto_api(rule: &str, before: &str) -> bool {
    if before.ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '$')) {
        return false;
    }
    let module = || before.trim_end().strip_suffix('.').map(|b| b.trim_end_matches(['?', ')', '\'', '"', ' ']));
    !rule.starts_with("js.")
        || module().is_some_and(|b| b.get(b.len().saturating_sub(6)..).is_some_and(|w| w.eq_ignore_ascii_case("crypto")))
}

/// The rules for functions that have a short name and no module: a project can
/// have its own, and C code declares them.
const BARE_RULES: &[&str] = &["c.digest", "php.hash", "php.hash.name", "php.hmac.name", "php.pbkdf2", "php.hkdf"];

/// Whether what `before` ends with is no name that a `::` after it could belong
/// to.
fn after_no_name(before: &str) -> bool {
    let word = before.rsplit(|c: char| !(c.is_alphanumeric() || c == '_')).next().unwrap_or("");
    match word {
        "" => !before.ends_with('>'),
        _ => ["return", "co_return", "co_yield", "co_await", "throw", "else", "do", "case", "and", "or", "not"].contains(&word),
    }
}

/// Whether `text[at..]`, a match of a [`BARE_RULES`] rule that ends at `end`, is a
/// call of that function and not of a method, its definition or, in C, its
/// declaration (`int MD5_Init(MD5_CTX *c);`).
fn calls_bare_function(lang: Lang, text: &str, at: Range<usize>) -> bool {
    let before = text[..at.start].trim_end();
    if dynamic::is_definition(text, at.start) || before.ends_with("->") {
        return false;
    }
    let before = match before.strip_suffix("::") {
        // C++: `::MD5(…)`, of the global namespace, and `return ::MD5(…)`, which
        // is read in one piece. `Hasher::MD5(…)` is a method.
        Some(b) if lang == Lang::C && after_no_name(b) => b.trim_end(),
        Some(_) => return false,
        None => before,
    };
    if lang != Lang::C {
        // `new Md5($x)` makes an object of a class of the project.
        return !before.ends_with('$') && !before.rsplit(|c: char| !(c.is_alphanumeric() || c == '_')).next().is_some_and(|w| w == "new");
    }
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let last = before.rsplit(|c: char| !word(c)).next().unwrap_or("");
    let spaced = before.len() < at.start;
    let declared = |s: &str| s.ends_with(word) && !matches!(s.rsplit(|c| !word(c)).next(), Some("return" | "else" | "do"));
    if last.is_empty() {
        // `unsigned char *MD5(…)`, but not `x = *MD5(…)`.
        let pointer = before.trim_end_matches(['*', ' ']);
        if before.ends_with('*') && declared(pointer) && !pointer.contains(['=', '(', ',']) {
            return false;
        }
    } else if spaced && declared(before) {
        return false;
    }
    // The parameters of a declaration start with a type; `SHA1()` declares or
    // creates an object of a class of that name.
    let first = text[at.end..].trim_start();
    let word = first.split(|c| !word(c)).next().unwrap_or("");
    !first.starts_with(')')
        && !matches!(
            word,
            "const" | "unsigned" | "struct" | "void" | "MD5_CTX" | "SHA_CTX" | "SHA256_CTX" | "SHA512_CTX" | "MD4_CTX" | "MD2_CTX"
        )
}

/// The algorithms that rule `c` reads from the match `caps` in `text`.
fn algorithms_for(c: &Compiled, lang: Lang, text: &str, caps: &regex::Captures) -> Vec<(Algorithm, bool)> {
    if BARE_RULES.contains(&c.rule.id) && !caps.get(0).is_some_and(|m| calls_bare_function(lang, text, m.range())) {
        return Vec::new();
    }
    let found = named_algorithms(c, lang, text, caps);
    let Some((_, recorded)) = NAME_RULES.iter().find(|(id, _)| *id == c.rule.id) else { return found };
    let Some(all) = caps.get(0) else { return found };
    let rest = text[all.end()..].trim_start();
    let part = rest.starts_with('+') || (lang == Lang::Php && rest.starts_with('.'));
    // `"SHA" + bits` is not Java's `SHA`, which is SHA-1.
    let prefix = part && caps.name("alg").or_else(|| caps.name("alg2")).is_some_and(|m| text[m.range()].eq_ignore_ascii_case("sha"));
    if !found.is_empty() && !prefix {
        return found;
    }
    if (part && *recorded) || !is_crypto_api(c.rule.id, &text[..all.start()]) {
        return Vec::new();
    }
    vec![(alg::unrecognised_name(), false)]
}

/// The key size a match captured, if it is one: `4096 / n` is not 4096 bits,
/// and a number in a comment or a string between the call and its end
/// (`bits  # TODO key_size=4096`) is no argument. The size is then unknown.
fn key_size(lang: Lang, text: &str, caps: &regex::Captures) -> Option<u32> {
    let (all, m) = (caps.get(0)?, caps.name("bits").or_else(|| caps.name("bits2"))?);
    let rest = &text[m.end()..];
    let known = !lexical::continues(rest.as_bytes(), lang)
        && !lexical::in_text(lang, &text[all.start()..m.start()])
        && !lexical::overridden(lang, rest);
    known.then(|| m.as_str().parse().ok()).flatten()
}

fn named_algorithms(c: &Compiled, lang: Lang, text: &str, caps: &regex::Captures) -> Vec<(Algorithm, bool)> {
    // `caps` can be of the masked text.
    let get = |n: &str| caps.name(n).map(|m| &text[m.range()]);
    let cap = get("alg").or_else(|| get("alg2")).or_else(|| get("alg3"));
    match c.rule.algo {
        Algo::Fixed(f) => vec![(f(), false)],
        Algo::Capture => cap.map(alg::identify_all).unwrap_or_default().into_iter().map(|a| (a, false)).collect(),
        Algo::Template(t) => {
            let s = t.replace("{alg}", cap.unwrap_or(""));
            alg::identify_all(&s).into_iter().map(|a| (a, false)).collect()
        }
        Algo::RsaBits => vec![(alg::rsa(key_size(lang, text, caps)), false)],
        Algo::EcCurve => cap.map(|c| vec![(alg::ec_public_key(c), false)]).unwrap_or_default(),
        Algo::KeyDependentSignature => {
            let v = cap.map(alg::identify_all).unwrap_or_default();
            if v.iter().any(|a| a.primitive == Primitive::Signature || a.primitive == Primitive::Pke) {
                v.into_iter().map(|a| (a, false)).collect()
            } else {
                // What signs is not known, but the digest is: a weak one is said.
                let weak = v.into_iter().filter(|a| a.primitive == Primitive::Hash && is_weak(a));
                weak.map(|a| (a, false)).chain([(alg::key_dependent_signature(), false)]).collect()
            }
        }
        Algo::CipherList => {
            // As the server's configuration is read; keywords that select suites
            // by a property (`HIGH`) say nothing about which.
            let entries = get("list").unwrap_or("").split([':', ',', ' ', ';']);
            let list = crate::protocols::cipher_list(entries.map(|e| (e, 0)));
            let mut found: Vec<_> = list.offered.iter().flat_map(|(e, _)| crate::protocols::cipher_list_entry(e)).collect();
            // `@SECLEVEL=0` lets in what the list does not say.
            found.extend(list.no_level.map(|_| alg::unrecognised_name()));
            found.into_iter().map(|a| (a, false)).collect()
        }
        Algo::GroupList => {
            let mut seen_pq = false;
            let mut out = Vec::new();
            let list = alg::tls_group_list(get("list").unwrap_or(""));
            for g in &list.names {
                let known = alg::identify_all(g);
                if known.is_empty() {
                    out.push((alg::unrecognised_name(), false));
                }
                for a in known {
                    let fallback = seen_pq && !a.status.is_pq_safe();
                    seen_pq |= a.status.is_pq_safe();
                    out.push((a, fallback));
                }
            }
            if !list.not_read.is_empty() {
                out.push((alg::unrecognised_name(), false));
            }
            out
        }
    }
}

/// What a line reports already.
#[derive(Default)]
struct LineState {
    names: HashSet<String>,
    /// The algorithms of rules that are done with, and of a call or option
    /// bag the line is part of.
    seen: Vec<Algorithm>,
}

impl LineState {
    /// Whether the line already says all that `a` says: an algorithm of the
    /// same family, with every size, curve and mode that `a` has. RSA after
    /// RSA-2048 adds nothing; RSA-1024 after RSA-4096 is another key.
    fn covers(&self, a: &Algorithm) -> bool {
        self.names.contains(&a.name) || self.seen.iter().any(|s| says(s, a))
    }

    /// Whether another algorithm of the line says all that `a` says, and more.
    fn says_more(&self, a: &Algorithm) -> bool {
        self.seen.iter().any(|s| says(s, a) && !says(a, s))
    }
}

/// Whether `s` has the family of `a` and every size, curve and mode of it.
fn says(s: &Algorithm, a: &Algorithm) -> bool {
    let within = |new: &Option<String>, old: &Option<String>| new.is_none() || new == old;
    !matches!(a.family, Family::Other | Family::HybridKem)
        && s.family == a.family
        && within(&a.parameter_set, &s.parameter_set)
        && within(&a.curve, &s.curve)
        && within(&a.mode, &s.mode)
}

/// What a file reports already.
#[derive(Default)]
struct Reported {
    lines: BTreeMap<usize, LineState>,
    /// (Byte of the file, algorithm) of what was matched in rendered calls.
    places: HashSet<(usize, String)>,
}

impl Reported {
    /// What `findings` of the same file say.
    fn of(findings: &[Finding]) -> Reported {
        let mut out = Reported::default();
        for f in findings {
            let Some(line) = f.location.line.and_then(|l| l.checked_sub(1)) else { continue };
            let state = out.lines.entry(line).or_default();
            if let Some(a) = &f.algorithm {
                state.names.insert(a.name.clone());
                state.seen.push(a.clone());
            }
            if let AssetKind::Protocol(p) = &f.asset {
                state.names.extend(p.weak_versions.iter().cloned());
            }
        }
        out
    }
}

/// Whether the value of a constant can be shown: a size, or a string that
/// only names algorithms, and the name is not one of a secret. Any other value can be the key of the call it is
/// an argument of (a call of `hmac.new(SIGNING_KEY, ...)` is a finding).
fn shown_value(r: &crate::ast::Resolved) -> bool {
    let value = r.value.as_str();
    let quote = |c: char| matches!(c, '"' | '\'' | '`');
    let text = value.find(quote).map_or(value, |i| value[i..].trim_matches(quote));
    aegisq_core::untrusted::is_shown_constant(constant_name(r), text)
}

/// The name without the wrapper it is a parameter of: `make_key(bits)`.
fn constant_name(r: &crate::ast::Resolved) -> &str {
    r.name.rsplit('(').next().unwrap_or_default().trim_end_matches(')')
}

/// Longer evidence and notes are cut: a report shows less of them, and the
/// name of a constant can be much longer than the value it stands for.
const MAX_SHOWN: usize = 4 * crate::ast::MAX_CALL_TEXT;

/// The start of a name, as evidence and notes show it.
fn head(name: &str) -> &str {
    name.char_indices().nth(aegisq_core::untrusted::MAX_NAME).map_or(name, |(end, _)| &name[..end])
}

/// The rendered call as evidence, with the name of each constant whose
/// value is not shown in place of the value. What a name is put in for is
/// looked for in the call's own text only: a name can hold the value of
/// another constant, or its own, and would be replaced again and again.
fn call_evidence(call: &crate::ast::CallText) -> Cow<'_, str> {
    let hidden = distinct(call).filter(|r| !r.value.is_empty() && !shown_value(r));
    let mut hidden: Vec<(&str, &str)> = hidden.map(|r| (r.value.as_str(), constant_name(r))).collect();
    if hidden.is_empty() {
        return Cow::Borrowed(&call.text);
    }
    hidden.sort_by_key(|(value, _)| *value);
    hidden.dedup_by_key(|(value, _)| *value);
    // The longest of the values that each one starts with. A text starts with
    // the last value that is not after it in order, with one of these, or
    // with none.
    let mut shorter: Vec<Option<usize>> = Vec::with_capacity(hidden.len());
    for i in 0..hidden.len() {
        let mut j = i.checked_sub(1);
        while let Some(k) = j.filter(|k| !hidden[i].0.starts_with(hidden[*k].0)) {
            j = shorter[k];
        }
        shorter.push(j);
    }
    let mut out = String::with_capacity(call.text.len());
    let mut rest = call.text.as_str();
    while let Some(c) = rest.chars().next().filter(|_| out.len() < MAX_SHOWN) {
        let mut found = hidden.partition_point(|(value, _)| *value <= rest).checked_sub(1);
        while let Some(k) = found.filter(|k| !rest.starts_with(hidden[*k].0)) {
            found = shorter[k];
        }
        match found {
            Some(k) => {
                out.push_str(head(hidden[k].1));
                rest = &rest[hidden[k].0.len()..];
            }
            None => {
                out.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
    }
    out.into()
}

/// The constants of a call, each once: it is listed for each of its uses.
fn distinct(call: &crate::ast::CallText) -> impl Iterator<Item = &crate::ast::Resolved> {
    let mut seen = HashSet::new();
    call.resolved.iter().filter(move |r| seen.insert((r.name.as_str(), r.value.as_str(), r.line)))
}

/// What a finding of the call says about the constants in it.
fn resolved_notes(call: &crate::ast::CallText) -> Option<String> {
    let mut parts = distinct(call).map(resolved_note);
    let mut note = format!("syntax analysis resolved {}", parts.next()?);
    while let Some(part) = parts.next() {
        if note.len() + part.len() > MAX_SHOWN {
            note.push_str(&format!(", and {} more", 1 + parts.count()));
            break;
        }
        note.push_str(", ");
        note.push_str(&part);
    }
    Some(note)
}

fn resolved_note(r: &crate::ast::Resolved) -> String {
    if shown_value(r) {
        format!("{} = {} (line {})", head(&r.name), r.value, r.line)
    } else {
        format!("{} (line {}; its value is not shown)", head(&r.name), r.line)
    }
}

struct Segment<'a> {
    /// The text to match, with its literals normalised ([`lexical`]).
    text: &'a str,
    /// The 0-based line of a match that starts at an offset of `text`.
    line: &'a dyn Fn(usize) -> usize,
    /// The byte of the file that an offset of `text` comes from, for text
    /// that can hold what another segment holds (a call in a chain).
    origin: Option<&'a dyn Fn(usize) -> Option<usize>>,
    note: Option<String>,
    /// The text to record: the physical line or the rendered call, as written.
    evidence: &'a str,
    /// For a window of a long line (DA-8), where in the line an offset of
    /// `text` is: the evidence starts just before each match, not at the start
    /// of the line.
    excerpt: Option<&'a dyn Fn(usize) -> usize>,
    /// The byte of the file that the evidence starts at.
    from: usize,
    /// For lines read as one, the evidence for a match at an offset of `text`:
    /// the text to cut it from, the byte of the file that this starts at, and
    /// where in it the evidence starts.
    part: Option<&'a dyn Fn(usize) -> (&'a str, usize, usize)>,
    /// A value in the text is not certain: only what is weak is reported.
    doubt: bool,
}

/// Whether `a` is broken or too weak today, whatever else is known.
fn is_weak(a: &Algorithm) -> bool {
    a.status == alg::QuantumStatus::ClassicallyBroken || (a.is_shor_breakable() && a.classical_bits.is_some_and(|b| b < 112))
}

/// The note of a finding from a value that is not certain.
const DOUBT: &str = "a macro that is not known is given this name and could give it another value";

/// Lines longer than this are matched in overlapping windows of this size
/// (DA-8): a minified bundle is one long line, and skipping it left a scan
/// reading as clean. Matches are found within one window, so a single
/// match longer than [`WINDOW_OVERLAP`] that straddles two windows is the
/// residual limit.
pub(crate) const MAX_LINE: usize = 2000;
/// How far consecutive windows of a long line overlap.
pub(crate) const WINDOW_OVERLAP: usize = 400;

/// The windows of `line`, each `(offset in line, text)`: the line itself if
/// it is at most [`MAX_LINE`] bytes, else windows of at most that size,
/// cut at character boundaries, each starting [`WINDOW_OVERLAP`] bytes
/// (or a little more) before the previous one ends.
pub(crate) fn windows(line: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut start = Some(0usize);
    std::iter::from_fn(move || {
        let s = start?;
        let mut end = (s + MAX_LINE).min(line.len());
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        if end >= line.len() {
            start = None;
        } else {
            let mut next = end.saturating_sub(WINDOW_OVERLAP).max(s + 1);
            while !line.is_char_boundary(next) {
                next += 1;
            }
            start = Some(next);
        }
        Some((s, &line[s..end]))
    })
}

/// Where an excerpt of a long line starts for a match at `at`: about 40
/// bytes before it.
fn excerpt_start(at: usize) -> usize {
    at.saturating_sub(40)
}

/// Run the language's rules over one segment (a physical line, or a call
/// rendered as a logical line). `accept` filters matches by their range and
/// whether the rule is an identifier rule (which may start in a string).
/// `states` holds what is reported already and `context` what is open around
/// the segment.
fn scan_segment(
    lang: Lang,
    rel_path: &str,
    seg: &Segment,
    accept: &dyn Fn(Range<usize>, bool) -> bool,
    states: &mut Reported,
    context: &Context,
    out: &mut Vec<Finding>,
) {
    // The findings of a line mostly have the same excerpt: it is made once.
    let excerpts: RefCell<HashMap<_, String>> = RefCell::default();
    let shown = |mut f: Finding, at: usize| {
        let (text, from, start) = match seg.part {
            Some(part) => part(at),
            None => (seg.evidence, seg.from, seg.excerpt.map_or(0, |place| excerpt_start(place(at)))),
        };
        let mut made = excerpts.borrow_mut();
        f.evidence = made.entry((from, start, text.len())).or_insert_with(|| context.redact(text, from, start)).clone();
        f
    };
    // The rules read each call in one piece; places are those of `seg.text`.
    let tight = lexical::tight(lang, seg.text);
    let masked = Masked::new(lang, &tight.text);
    // With a value in doubt it is the same call as without.
    let texts = [masked.masked.as_deref(), Some(masked.raw)].into_iter().flatten().filter(|_| !seg.doubt);
    for (at, version, mut f) in texts.flat_map(|t| versions::scan(lang, rel_path, t)) {
        let r = tight.range(at..at + 1);
        let line = (seg.line)(r.start);
        if accept(r.clone(), false) && states.lines.entry(line).or_default().names.insert(version.into()) {
            f.location.line = Some(line + 1);
            out.push(shown(f, r.start));
        }
    }
    for c in LangRules::of(lang).matching(&masked) {
        let algos: Vec<(Algorithm, bool, usize)> = masked
            .captures(c)
            .into_iter()
            .filter_map(|caps| {
                let m = caps.get(0)?;
                let r = Some(tight.range(m.range())).filter(|r| accept(r.clone(), c.rule.literal))?;
                // C is read without a grammar, and prints `"MD5(%s)= %s"`. In a
                // window it is not known where a string starts.
                let quoted = c.rule.id == "c.digest" && seg.excerpt.is_none() && lexical::in_text(lang, &tight.text[..m.start()]);
                (!quoted).then_some((r.start, caps))
            })
            .flat_map(|(at, caps)| algorithms_for(c, lang, &tight.text, &caps).into_iter().map(move |(a, f)| (a, f, at)))
            .collect();
        if algos.is_empty() {
            continue;
        }
        let mut reported = Vec::new();
        for (a, fallback, at) in algos {
            if seg.doubt && !is_weak(&a) {
                continue;
            }
            let line = (seg.line)(at);
            // The same place in the file, matched in another call around it.
            if let Some(o) = seg.origin.and_then(|f| f(at)) {
                if !states.places.insert((o, a.name.clone())) {
                    continue;
                }
            }
            let st = states.lines.entry(line).or_default();
            // A fixed post-quantum parameter set is the rule's default for the
            // API, not read from the code.
            let default = matches!(c.rule.algo, Algo::Fixed(_)) && a.status.is_pq_safe() && st.seen.iter().any(|s| s.family == a.family);
            if default || st.covers(&a) {
                continue;
            }
            st.names.insert(a.name.clone());
            reported.push((line, a.clone()));
            let usage = usage_from_algorithm(&a, c.rule.usage);
            let unrecognised = a.name == alg::unrecognised_name().name;
            let mut f = Finding::new(
                AssetKind::Algorithm,
                Some(a),
                usage,
                Location { path: rel_path.to_string(), line: Some(line + 1) },
                c.rule.id,
            )
            .with_confidence(if seg.doubt { aegisq_core::Confidence::Low } else { c.rule.confidence });
            if seg.doubt {
                f = f.with_note(DOUBT);
            }
            f = shown(f, at);
            f.fallback = fallback;
            if unrecognised {
                f = f.with_note(UNRECOGNISED);
            }
            if let Some(n) = c.rule.note {
                f = f.with_note(n);
            }
            if let Some(n) = &seg.note {
                f = f.with_note(n.clone());
            }
            out.push(f);
        }
        for (line, a) in reported {
            states.lines.entry(line).or_default().seen.push(a);
        }
    }
}

/// Scan one source file's contents with line rules only.
pub fn scan_source(lang: Lang, rel_path: &str, text: &str) -> Vec<Finding> {
    scan_source_with(lang, rel_path, text, None)
}

/// Scan one source file's contents. With a syntax [`Analysis`], calls that
/// span lines or pass constants are also matched as logical lines (before
/// the physical line, so their more precise result wins), and matches that
/// start inside string literals or comments are discarded, except that an
/// identifier rule (module `vocab`) may start at a string literal's opening quote.
///
/// [`Analysis`]: crate::ast::Analysis
pub fn scan_source_with(lang: Lang, rel_path: &str, text: &str, syntax: Option<&crate::ast::Analysis>) -> Vec<Finding> {
    scan_source_full(lang, rel_path, text, syntax).findings
}

/// [`scan_source_with`], and with a syntax analysis and the
/// `experimental-helpers` feature also helper following (module
/// `helpers`): calls in the file to its own helpers are reported,
/// and the file's helpers and its bare calls of imported names are
/// returned for following across files.
pub fn scan_source_full(lang: Lang, rel_path: &str, text: &str, syntax: Option<&crate::ast::Analysis>) -> SourceScan {
    let text: &str = &line_ends(text);
    // A tree and a text read from its start know nothing of `#if`: a part that is
    // left out can hold anything, and a call can have a directive in it.
    let parts = code::Code::branches(lang, text);
    let context = Context::with(text, parts.iter().map(code::Code::text).collect());
    let mut scan = scan_lines(lang, rel_path, text, syntax, None, &[], &context);
    // Where the findings of each reading start.
    let mut from = vec![0];
    for part in &parts {
        from.push(scan.findings.len());
        let more = scan_lines(lang, rel_path, text, None, Some(part), &scan.findings, &context);
        scan.findings.extend(more.findings);
        scan.incomplete |= more.incomplete;
    }
    if !parts.is_empty() {
        // One reading can know more of a call than another one before it: `RSA`
        // and `RSA-2048` for one call say it twice. Two findings of one reading
        // are of two calls, unless one has the first line of what the other has.
        let after: Vec<Reported> = from.iter().skip(1).map(|n| Reported::of(&scan.findings[*n..])).collect();
        let mut lines: HashMap<(usize, usize), Vec<(Algorithm, String)>> = HashMap::new();
        let reading = |n: usize| from.partition_point(|start| *start <= n) - 1;
        for (n, f) in scan.findings.iter().enumerate() {
            if let (Some(line), Some(a)) = (f.location.line, &f.algorithm) {
                lines.entry((reading(n), line)).or_default().push((a.clone(), f.evidence.clone()));
            }
        }
        let mut n = 0;
        scan.findings.retain(|f| {
            let reading = reading(n);
            n += 1;
            let (Some(line), Some(a)) = (f.location.line, &f.algorithm) else { return true };
            let later = after.get(reading).zip(line.checked_sub(1)).and_then(|(known, l)| known.lines.get(&l));
            let same = lines.get(&(reading, line)).into_iter().flatten();
            let mut same = same.filter(|(_, evidence)| evidence.len() > f.evidence.len() && evidence.starts_with(&f.evidence));
            !later.is_some_and(|line| line.says_more(a)) && !same.any(|(s, _)| says(s, a) && !says(a, s))
        });
    }
    scan
}

/// [`scan_source_full`] for one reading of the file: with `only`, no other than
/// that one is made, and what `before` has is not reported again.
fn scan_lines(
    lang: Lang,
    rel_path: &str,
    text: &str,
    syntax: Option<&crate::ast::Analysis>,
    only: Option<&code::Code>,
    before: &[Finding],
    context: &Context,
) -> SourceScan {
    let mut out = Vec::new();
    let mut offset = 0;
    // Rendered calls and option bags that reported findings, with the
    // algorithms they reported (see `in_bag` below).
    let mut rendered: Vec<(&str, Vec<Algorithm>)> = Vec::new();
    // What the lines from this one on report already: a call that spans
    // lines reports on the line its algorithm is on.
    let mut states = Reported::of(before);
    let mut starts = Vec::new();
    if syntax.is_some() {
        starts.push(0);
        starts.extend(text.bytes().enumerate().filter(|(_, b)| *b == b'\n').map(|(i, _)| i + 1));
    }
    let mut comments = lexical::Comments::default();
    // Each line is read twice: by itself, and as what comes before it, or the
    // tree, says (module `code`). What either reading finds counts.
    let alone = only.is_some();
    let read = if alone { None } else { code::Code::read(lang, text, syntax) };
    let whole = only.or(read.as_ref());
    // For each reading, the line from which lines are joined again, and the
    // brackets open there.
    let (mut chain_ends, mut open) = ([0, 0], (0, false));
    let imports = imports::Imports::read(lang, text, syntax);
    for (idx, raw) in text.split_inclusive('\n').enumerate() {
        aegisq_core::clock::tick();
        let line_start = offset;
        offset += raw.len();
        let line = raw.trim_end_matches(['\n', '\r']);
        while states.lines.first_key_value().is_some_and(|(l, _)| *l < idx) {
            states.lines.pop_first();
        }

        if let Some(calls) = syntax.and_then(|a| a.calls.get(&idx)) {
            // Of calls that start at the same place, as in a chain, the inner
            // one first: its text says most about a match in both.
            let mut calls: Vec<&crate::ast::CallText> = calls.iter().collect();
            calls.sort_by_key(|c| (c.pieces.first().map_or(usize::MAX, |p| p.1), !c.doubt, c.text.len()));
            for call in calls {
                let note = resolved_notes(call);
                let origin = |s: usize| call.origin(s);
                // A match at a property key belongs to the line of the call.
                let at = |s: usize| {
                    let o = origin(s).filter(|_| s < call.callee_end);
                    o.map_or(idx, |o| (starts.partition_point(|l| *l <= o) - 1).max(idx))
                };
                let matched = lexical::normalise(lang, &call.text);
                let evidence = call_evidence(call);
                let seg = Segment {
                    text: &matched,
                    line: &at,
                    origin: Some(&origin),
                    note,
                    evidence: &evidence,
                    excerpt: None,
                    from: call.origin(0).unwrap_or(line_start),
                    part: None,
                    doubt: call.doubt,
                };
                let before = out.len();
                scan_segment(lang, rel_path, &seg, &|r, _| call.accepts(r.start), &mut states, context, &mut out);
                for q in imports.qualify_call(&call.text) {
                    let matched = lexical::normalise(lang, &q.text);
                    let place = |s: usize| q.place(s);
                    let seg = Segment {
                        text: &matched,
                        line: &|s| place(s).map_or(idx, at),
                        origin: Some(&|s| place(s).and_then(origin)),
                        note: Some(seg.note.iter().chain([&q.note]).cloned().collect::<Vec<_>>().join("; ")),
                        evidence: &evidence,
                        excerpt: None,
                        from: seg.from,
                        part: None,
                        doubt: call.doubt,
                    };
                    let accept = |r: Range<usize>, _: bool| place(r.start).is_some_and(|o| call.accepts(o));
                    scan_segment(lang, rel_path, &seg, &accept, &mut states, context, &mut out);
                }
                let algorithms: Vec<Algorithm> = out[before..].iter().filter_map(|f| f.algorithm.clone()).collect();
                if !algorithms.is_empty() {
                    if rendered.len() == 64 {
                        rendered.remove(0);
                    }
                    rendered.push((&call.text, algorithms));
                }
            }
        }

        let trimmed = line.trim_start();
        let indent = line_start + (line.len() - trimmed.len());
        // Only what is a comment is skipped, not a line that starts with one.
        let code = match syntax {
            Some(a) if trimmed.is_empty() || a.is_comment(indent..indent + trimmed.trim_end().len()) => None,
            // The grammar reads `#pragma warning disable A.B()` as code.
            Some(_) if lexical::is_label(lang, trimmed) => None,
            Some(_) => Some(Cow::Borrowed(line)),
            None if alone => None,
            None => comments.strip(lang, line),
        };
        let own = whole.map(|w| w.line(lang, line_start..offset)).filter(|own| !own.is_empty());
        // The first reading has it all, with a comment after it at most.
        let same = code.as_ref().zip(own).is_some_and(|(code, own)| code.starts_with(own));
        let mut joined_before = None;
        for (by_file, code) in [(false, code), (true, own.map(Cow::Borrowed))] {
            let Some(code) = code else { continue };
            let again = by_file && same;
            let matched = if again { Cow::Borrowed("") } else { lexical::normalise(lang, &code) };
            let here = |_: usize| idx;
            // An identifier rule may start at the opening quote of a string
            // literal, which is where identifiers such as "RS256" live, but not
            // inside a longer literal (a template string that quotes "RS256");
            // comments and documentation stay inert for every rule.
            let live = |s: usize, literal: bool| match syntax {
                None if alone => {
                    let o = line_start + s;
                    let start = whole.and_then(|w| w.string_at(o));
                    start.is_none_or(|start| literal && opens_at(start, text.as_bytes(), o))
                }
                None => true,
                Some(a) => {
                    let o = line_start + s;
                    !a.is_inert(o) || (literal && opens_literal(a, text.as_bytes(), o))
                }
            };
            if line.len() > MAX_LINE {
                if again {
                    continue;
                }
                // DA-8: a long line is matched window by window, as the line
                // (one finding per algorithm, comments and strings inert). What
                // stands between the parts of a call goes first, or it could fill a
                // window. The evidence is cut from the line as written.
                let tight = lexical::tight(lang, &matched);
                for (ws, w) in windows(&tight.text) {
                    let place = |s: usize| tight.origin(ws + s);
                    let excerpt: Option<&dyn Fn(usize) -> usize> = Some(&place);
                    let seg = Segment {
                        text: w,
                        line: &here,
                        origin: None,
                        note: None,
                        evidence: line,
                        excerpt,
                        from: line_start,
                        part: None,
                        doubt: false,
                    };
                    let accept = |r: Range<usize>, literal: bool| live(place(r.start), literal);
                    scan_segment(lang, rel_path, &seg, &accept, &mut states, context, &mut out);
                }
                for q in imports.qualify(&code, idx) {
                    let matched = lexical::normalise(lang, &q.text);
                    for (ws, w) in windows(&matched) {
                        let note = Some(q.note.clone());
                        // Only a match with a place is accepted.
                        let place = |s: usize| q.place(ws + s).unwrap_or(0);
                        let excerpt: Option<&dyn Fn(usize) -> usize> = Some(&place);
                        let seg = Segment {
                            text: w,
                            line: &here,
                            origin: None,
                            note,
                            evidence: line,
                            excerpt,
                            from: line_start,
                            part: None,
                            doubt: false,
                        };
                        let accept = |r: Range<usize>, literal: bool| q.place(ws + r.start).is_some_and(|o| live(o, literal));
                        scan_segment(lang, rel_path, &seg, &accept, &mut states, context, &mut out);
                    }
                }
                continue;
            }
            let from = line_start;
            let seg = Segment {
                text: &matched,
                line: &here,
                origin: None,
                note: None,
                evidence: line,
                excerpt: None,
                from,
                part: None,
                doubt: false,
            };
            // A line whose first token is an option-bag key that a rendered
            // logical line was matched at instead belongs to that bag: what the
            // bag already reported is not reported again from its lines.
            let in_bag = syntax.is_some_and(|a| a.is_inert(indent) && !a.in_string_literal(indent) && !a.in_comment(indent));
            if in_bag {
                let own = trimmed.trim_end_matches(',');
                if let Some((_, algorithms)) = rendered.iter().rev().find(|(t, _)| t.contains(own)) {
                    states.lines.entry(idx).or_default().seen.extend(algorithms.iter().cloned());
                }
            }
            if !again {
                scan_segment(lang, rel_path, &seg, &|r, literal| live(r.start, literal), &mut states, context, &mut out);
            }
            // Names wrapped at the dot, and calls whose arguments are on later
            // lines: the lines are read as one, and what lies on more than one of
            // them counts. `middle`: the first one is in a call that starts earlier.
            let chain_end = &mut chain_ends[usize::from(by_file)];
            let middle = idx > 0 && idx == *chain_end;
            let read = match whole {
                _ if idx < *chain_end => None,
                // With a tree there is a text of each call.
                Some(w) if by_file => syntax.is_none().then(|| w.joined(lang, line_start)).flatten(),
                _ => {
                    // A comment that the line starts in can be blanked already.
                    let brackets = if middle { (open.0, open.1 && *code == *line) } else { (0, false) };
                    lexical::joined(lang, &code, raw.len(), &text[offset..], syntax.is_none(), Some(brackets))
                }
            };
            if let Some(j) = &read {
                *chain_end = idx + j.next;
                if !by_file {
                    open = j.open;
                }
            }
            if let Some(j) = read.as_ref().filter(|j| !by_file || joined_before.as_ref() != Some(&j.text)) {
                let matched = lexical::normalise(lang, &j.text);
                let at = |s: usize| idx + j.origin(s).1;
                let part = |s: usize| {
                    let (text, from, start) = j.excerpt(s, middle);
                    (text, line_start + from, start)
                };
                let seg = Segment {
                    text: &matched,
                    line: &at,
                    origin: None,
                    note: None,
                    evidence: &j.text,
                    excerpt: None,
                    from,
                    part: Some(&part),
                    doubt: false,
                };
                let accept = |r: Range<usize>, literal: bool| j.spans(&r) && live(j.origin(r.start).0, literal);
                scan_segment(lang, rel_path, &seg, &accept, &mut states, context, &mut out);
                for q in imports.qualify_call(&j.text) {
                    let matched = lexical::normalise(lang, &q.text);
                    let at = |s: usize| q.place(s).map_or(idx, at);
                    let note = Some(q.note.clone());
                    let seg = Segment {
                        text: &matched,
                        line: &at,
                        origin: None,
                        note,
                        evidence: &j.text,
                        excerpt: None,
                        from,
                        part: Some(&|s| part(q.place(s).unwrap_or(0))),
                        doubt: false,
                    };
                    let accept = |r: Range<usize>, literal: bool| {
                        q.place(r.start)
                            .map(|o| j.origin(o))
                            .is_some_and(|(o, row)| live(o, literal) && !imports.covers(text, line_start + o, idx + row))
                    };
                    scan_segment(lang, rel_path, &seg, &accept, &mut states, context, &mut out);
                }
            }
            joined_before = read.map(|j| j.text);
            // The same line with its imported names qualified (module
            // `imports`): a match counts only if it starts in or right after an
            // inserted qualifier, and is accepted or not as the name it
            // qualifies. What the line itself reported is not reported again.
            if again {
                continue;
            }
            for q in imports.qualify(&code, idx) {
                let matched = lexical::normalise(lang, &q.text);
                let seg = Segment {
                    text: &matched,
                    line: &here,
                    origin: None,
                    note: Some(q.note.clone()),
                    evidence: line,
                    excerpt: None,
                    from,
                    part: None,
                    doubt: false,
                };
                let accept = |r: Range<usize>, literal: bool| q.place(r.start).is_some_and(|o| live(o, literal));
                scan_segment(lang, rel_path, &seg, &accept, &mut states, context, &mut out);
            }
        }
    }
    let mut scan = SourceScan { findings: out, incomplete: imports.ran_out(), ..SourceScan::default() };
    if let Some(a) = syntax.filter(|a| cfg!(feature = "experimental-helpers") && (!a.functions.is_empty() || !imports.is_empty())) {
        helpers::follow(rel_path, text, a, &imports, context, &mut scan);
    }
    scan
}

/// The longest opening of a string literal that [`opens_literal`] follows.
const MAX_OPENING: usize = 32;

/// Whether byte `o` of `src` is the opening quote of a string literal: the
/// literal starts at `o` (after a prefix such as `b`, `r#`, `@` or `$`, or
/// the other quotes of a triple-quoted string), or the quote sits just
/// outside a literal's range.
fn opens_literal(a: &crate::ast::Analysis, src: &[u8], o: usize) -> bool {
    let Some(start) = a.literal_start(o) else {
        return !a.is_inert(o) && a.in_string_literal(o + 1);
    };
    opens_at(start, src, o)
}

/// The same for the string literal that starts at `start`.
fn opens_at(start: usize, src: &[u8], o: usize) -> bool {
    let opener = |c: u8| c.is_ascii_alphabetic() || matches!(c, b'@' | b'$' | b'#') || Some(&c) == src.get(o);
    // Quotes, prefix and the `#` of Rust: no more than this. A long string of
    // letters and quotes must not be read back to its start for each match.
    o - start <= MAX_OPENING && src[start..o].iter().all(|c| opener(*c))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegisq_core::QuantumStatus;

    fn scan(lang: Lang, src: &str) -> Vec<(String, Usage, String)> {
        scan_source(lang, "x", src).into_iter().map(|f| (f.algorithm.unwrap().name, f.usage, f.detector)).collect()
    }

    fn names(lang: Lang, src: &str) -> Vec<String> {
        scan(lang, src).into_iter().map(|t| t.0).collect()
    }

    #[test]
    fn all_rules_compile() {
        let grammar_rules: usize = crate::ast::rule_tables().iter().map(|t| t.len()).sum();
        assert_eq!(COMPILED.len(), grammar_rules + RULES.len() + vocab::RULES.len());
        let mut ids: Vec<&str> = COMPILED.iter().map(|c| c.rule.id).collect();
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), n, "rule ids are unique across all tables");
    }

    /// The pattern set that finds the rules to try leaves none out, also on text
    /// outside ASCII.
    #[test]
    fn the_rules_that_match_are_found_together() {
        let texts = [
            "hashlib.md5(x); MD5.Create(); md5.New(); EVP_md5(); md5($a); Md5::new()",
            "\u{e9}hashlib.md5(x) \u{65e5}MD5.new(x) \u{301}md5($a) \u{bd}md5.New() \u{a0}RSA.generate(\u{a0}1024)",
            "crypto.createHash('md5')\u{2028}Cipher.getInstance(\"\u{65e5}\") \"RS256\" TLS_RSA_WITH_RC4_128_MD5",
            "new RSACng(1024) { modulusLength: 1024 } // \u{1f600}",
        ];
        for lang in (0..10).map(|i| [PY, JVM, GO, JS, RS, C, CS, SOL, RB, PHP][i][0]) {
            for text in texts {
                let each: Vec<&str> =
                    COMPILED.iter().filter(|c| c.rule.langs.contains(&lang) && c.re.is_match(text)).map(|c| c.rule.id).collect();
                let set: Vec<&str> = LangRules::of(lang).matching(&Masked::new(lang, text)).map(|c| c.rule.id).collect();
                assert!(each.iter().all(|id| set.contains(id)), "{lang:?} {text}: {each:?} {set:?}");
                assert_eq!(set.iter().filter(|id| each.contains(id)).copied().collect::<Vec<_>>(), each, "in order");
            }
        }
    }

    /// A constant's value is evidence only when it names an algorithm or a
    /// size (AI review of 2026-12-23, U2-F1).
    #[cfg(feature = "ast")]
    #[test]
    fn u2_f1_the_value_of_a_key_constant_is_not_copied() {
        for (lang, grammar, text) in [
            (
                Lang::Python,
                "py",
                "import hmac, hashlib\nSIGNING_KEY = \"tigerlilycorrecthorse\"\n\n\ndef f(m):\n    return hmac.new(SIGNING_KEY, m, hashlib.md5)\n",
            ),
            (
                Lang::Js,
                "js",
                "const crypto = require('crypto');\nconst signing = 'tigerlilycorrecthorse';\nmodule.exports = (m) => crypto.createHmac('md5', signing).update(m);\n",
            ),
        ] {
            let a = crate::ast::analyze(crate::ast::Grammar::for_extension(grammar).unwrap(), text).unwrap();
            let scan = scan_source_full(lang, "a", text, Some(&a));
            assert!(!scan.findings.is_empty(), "{text}");
            let all = format!("{:?} {:?}", scan.findings, dynamic::scan(lang, "a", text, Some(&a)));
            for piece in ["tigerlil", "ycorrect", "cthorse"] {
                assert!(!all.contains(piece), "{all}");
            }
        }
        // A size and an algorithm stay in the note and in the evidence.
        let text = "BITS = 1024\nk = rsa.generate_private_key(public_exponent=65537, key_size=BITS)\n";
        let a = crate::ast::analyze(crate::ast::Grammar::for_extension("py").unwrap(), text).unwrap();
        let f = scan_source_full(Lang::Python, "a", text, Some(&a)).findings;
        assert!(f[0].evidence.contains("key_size=1024") && f[0].notes[0].contains("BITS = 1024 (line 1)"), "{f:?}");
    }

    #[cfg(feature = "ast")]
    fn with_syntax(ext: &str, lang: Lang, text: &str) -> Vec<Finding> {
        let a = crate::ast::analyze(crate::ast::Grammar::for_extension(ext).unwrap(), text).unwrap();
        scan_source_full(lang, "a", text, Some(&a)).findings
    }

    /// What a file named `x.{ext}` reports, with and without syntax: the names
    /// of the algorithms, and `?api` for a selection that is not decided.
    fn reported(ext: &str, src: &str) -> Vec<Vec<String>> {
        [false, true]
            .into_iter()
            .map(|syntax| {
                let mut stats = crate::ScanStats::default();
                let found =
                    crate::scan_bytes_with(&format!("x.{ext}"), src.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, syntax, &mut stats);
                let mut names: Vec<String> = found.iter().filter_map(|f| f.algorithm.as_ref().map(|a| a.name.clone())).collect();
                names.extend(stats.runtime_selections.iter().map(|r| format!("?{}", r.api)));
                names.sort();
                names.dedup();
                names
            })
            .collect()
    }

    /// U2A-1, U2A-2, U2A-5, U2X-3, U2X-5, U2X-6: other ways to write a call
    /// that was found in one way only.
    #[test]
    fn a_weak_algorithm_is_found_in_every_form_of_the_call() {
        let mut wrong = Vec::new();
        for (ext, src, want) in [
            ("py", "hashlib.new(name=\"md5\")", "MD5"),
            ("py", "hashlib.new(name = 'sha1', data=b'')", "SHA-1"),
            ("py", "hashlib.new(data=b'x', name=\"md5\")", "MD5"),
            ("py", "hashlib.new(usedforsecurity=False, name='md5')", "MD5"),
            ("py", "import hashlib\nhashlib.new(\n    name=\"md5\",\n    usedforsecurity=False,\n)", "MD5"),
            ("py", "from hashlib import new\nnew(name='md5')", "MD5"),
            ("py", "from hashlib import *\nmd5(x)", "MD5"),
            ("py", "from hashlib import *\nnew('md5')", "MD5"),
            ("py", "hashlib.file_digest(f, \"md5\")", "MD5"),
            ("py", "hashlib.file_digest(f, digest='md5')", "MD5"),
            ("py", "hashlib.pbkdf2_hmac(password=p, salt=s, iterations=1, hash_name=\"md5\")", "PBKDF2-HMAC-MD5"),
            ("py", "hashlib.pbkdf2_hmac('sha1', p, s, 1)", "PBKDF2-HMAC-SHA-1"),
            ("py", "dsa.generate_private_key(1024)", "DSA"),
            ("py", "rsa.newkeys(1024)", "RSA-1024"),
            ("js", "crypto.createHash(/* don't */ \"md5\")", "MD5"),
            ("js", "crypto.createHash( /* a */ /* b' */ 'md5')", "MD5"),
            ("js", "crypto.subtle.digest({name:\"SHA-1\"}, d)", "SHA-1"),
            ("js", "crypto.subtle.digest({ name: 'SHA-1' }, d)", "SHA-1"),
            ("js", "crypto.subtle.digest('sha-1', d)", "SHA-1"),
            ("js", "import MD5 from 'crypto-js/md5';\nMD5(x);", "MD5"),
            ("js", "const md5 = require('md5');\nmd5(x);", "MD5"),
            ("js", "import sha1 from 'sha1';\nsha1(x);", "SHA-1"),
            ("js", "crypto.hkdfSync(\"sha1\", k, s, i, 32)", "HKDF-SHA-1"),
            ("js", "crypto.hkdf('sha1', k, s, i, 32, cb)", "HKDF-SHA-1"),
            ("js", "new NodeRSA({b:512})", "RSA-512"),
            ("js", "x = {modulusLength:4096,\"modulusLength\":1024}", "RSA-1024"),
            ("java", "class A { void f() { Cipher.getInstance(/* don't */ \"DES\"); } }", "DES"),
            ("java", "class A { void f() { new SecretKeySpec(k, \"DES\"); } }", "DES"),
            ("java", "class A { void f() { new DESKeySpec(k); } }", "DES"),
            ("java", "class A { void f() { new MD5Digest(); } }", "MD5"),
            ("java", "class A { void f() { KeyFactory.getInstance(\"DSA\"); } }", "DSA"),
            ("java", "class A { void f() { AlgorithmParameterGenerator.getInstance(\"DSA\"); } }", "DSA"),
            ("kt", "Cipher.getInstance(/* don't */ \"DES\")", "DES"),
            ("kt", "MessageDigest.getInstance(\n    \"MD5\"\n)", "MD5"),
            ("cs", "class A { void F() { HashAlgorithm.Create(/* it's */ \"MD5\"); } }", "MD5"),
            ("cs", "class A { object x = new System.Security.Cryptography.MD5CryptoServiceProvider(); }", "MD5"),
            ("cs", "class A { object x = new global::System.Security.Cryptography.DESCryptoServiceProvider(); }", "DES"),
            ("cs", "class A { object x = new Rfc2898DeriveBytes(p, s, 1000); }", "PBKDF2"),
            ("cs", "class A { object x = new Rfc2898DeriveBytes(p, s, 1000, HashAlgorithmName.MD5); }", "PBKDF2-HMAC-MD5"),
            ("go", "package a\nfunc f() { dsa.GenerateParameters(p, r, dsa.L1024N160) }", "DSA"),
            ("rs", "fn f() { <Md5 as Digest>::digest(x); }", "MD5"),
            ("rs", "fn f() { <md5::Md5 as Digest>::new(); }", "MD5"),
            ("rs", "fn f() { MessageDigest::from_name(\"md5\"); }", "MD5"),
            ("rs", "fn f() { Rc4::new(k); }", "RC4"),
            ("rb", "OpenSSL::Digest.new \"MD5\"", "MD5"),
            ("rb", "OpenSSL::Digest(\"MD5\")", "MD5"),
            ("rb", "OpenSSL::Cipher.new \"des-ecb\"", "DES"),
            ("rb", "OpenSSL::Cipher.new(\n  'des-ecb'\n)", "DES"),
            ("rb", "OpenSSL::Cipher::DES.new(:ECB)", "DES"),
            ("rb", "OpenSSL::PKey::RSA.generate 1024", "RSA-1024"),
            ("rb", "OpenSSL::PKey.generate_key(\"RSA\", rsa_keygen_bits: 1024)", "RSA-1024"),
            ("rb", "OpenSSL::HMAC.new(k, 'SHA1')", "HMAC-SHA-1"),
            ("rb", "OpenSSL::HMAC.hexdigest 'MD5', k, d", "HMAC-MD5"),
            ("php", "<?php\nMD5($x);", "MD5"),
            ("php", "<?php\nhash_pbkdf2('sha1', $p, $s, 1);", "PBKDF2-HMAC-SHA-1"),
            ("php", "<?php\nhash_hkdf('sha1', $k);", "HKDF-SHA-1"),
            ("php", "<?php\nHash('md5', $k);", "MD5"),
            ("php", "<?php\nhash(\n    'md5',\n    $x\n);", "MD5"),
            ("php", "<?php\nmd5(\n    $x\n);", "MD5"),
            ("php", "<?php\nopenssl_encrypt(\n    $x,\n    'des-ecb',\n    $k\n);", "DES"),
            ("c", "x = EVP_md5( );", "MD5"),
            ("c", "x = EVP_md5(\n);", "MD5"),
            ("c", "x = EVP_get_digestbyname(\n    \"MD5\");", "MD5"),
            ("c", "x = EVP_MD_fetch(NULL,\n    \"MD5\", NULL);", "MD5"),
            ("c", "mbedtls_md5(p, n, o);", "MD5"),
            ("c", "mbedtls_des_setkey_enc(&c, k);", "DES"),
            ("c", "gcry_md_open(&h, GCRY_MD_MD5, 0);", "MD5"),
            ("c", "BCryptOpenAlgorithmProvider(&h, BCRYPT_MD5_ALGORITHM, NULL, 0);", "MD5"),
            ("c", "CryptCreateHash(p, CALG_MD5, 0, 0, &h);", "MD5"),
        ] {
            for (i, got) in reported(ext, src).into_iter().enumerate() {
                let family = |n: &String| n == want || want == "DES" && n.starts_with("DES");
                if !got.iter().any(family) {
                    wrong.push(format!("{ext} syntax={}: {src}: {got:?}, not {want}", i == 1));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The new rules leave alone what only looks like such a call.
    #[test]
    fn what_only_looks_like_the_call_is_not_reported() {
        let mut wrong = Vec::new();
        for (ext, src) in [
            ("py", "hashlib.new(filename=\"md5\")"),
            ("py", "from hashlib import *\nmy.md5(x)"),
            ("js", "import MD5 from './md5';\nMD5(x);"),
            ("js", "digest({name:\"SHA-1\"}, d)"),
            ("php", "<?php\nnew Md5($x);"),
            ("php", "<?php\n$this->md5($x);"),
            ("php", "<?php\nclass A { function md5($x) {} }"),
            ("c", "switch (a) { case CALG_MD5: break; }"),
            ("c", "#define CALG_MD5 (ALG_CLASS_HASH | 3)"),
            ("c", "if (a == GCRY_MD_MD5) return 1;"),
            ("rb", "OpenSSL::PKey::RSA.new key"),
            ("java", "class A { void f() { new SecretKeySpec(k, \"AES\"); } }"),
        ] {
            for got in reported(ext, src) {
                if got.iter().any(|n| !n.starts_with('?')) {
                    wrong.push(format!("{ext}: {src}: {got:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// U2A-1: lines are read as one with a space between them where a line
    /// break ends a word, and with nothing where a call is wrapped.
    #[test]
    fn a_line_break_ends_a_word_in_an_open_bracket() {
        let mut wrong = Vec::new();
        for (ext, head, open, call, want) in [
            ("kt", "", "submit(Runnable {", "DigestUtils\n  .md5Hex(body)", "MD5"),
            ("kt", "", "submit(Runnable {", "KeyFactory.getInstance(\n  \"DSA\")", "DSA"),
            ("kt", "import java.security.MessageDigest as M\n", "submit(Runnable {", "M\n  .getInstance(\"MD5\")", "MD5"),
            ("kt", "import java.security.MessageDigest as M\n", "submit(Runnable {", "M.getInstance(\n  \"MD5\")", "MD5"),
            ("kt", "import java.security.MessageDigest as \u{fc}m\n", "submit(Runnable {", "\u{fc}m.getInstance(\n  \"MD5\")", "MD5"),
            ("scala", "", "f(x => {", "new SecretKeySpec(k,\n  \"DES\")", "DES"),
            ("rb", "", "foo(lambda do", "OpenSSL::PKey.generate_key(\n  \"DSA\")", "DSA"),
            ("rb", "", "foo(lambda do", "OpenSSL::Digest\n  .new(\"MD5\")", "MD5"),
            ("php", "<?php\n", "f(function () {", "md5(\n  $x)", "MD5"),
            ("c", "", "foo(", "EVP_get_digestbyname(\n  \"MD5\")", "MD5"),
        ] {
            // What ends the line before the call.
            for before in
                ["val a = b", "val a = \u{e9}", "val a = b // it's", "val a = b /* c */", "a = \"b\"", "a = b()", "", "\u{3000}b\u{a0}"]
            {
                // Not in C and Ruby, where that is no comment or no word.
                if (ext == "c" || ext == "rb") && (before.contains("//") || before.contains("/*"))
                    || (ext == "c" && before.starts_with("val"))
                {
                    continue;
                }
                for line_end in ["\n", "\r\n", "\u{3000}\n"] {
                    let src = format!("{head}{open}\n  {before}\n  {call}\n)\n").replace('\n', line_end);
                    let start = format!("  {}", call.split(['\n', '(']).next().unwrap_or(call));
                    let want_line = src[..src.rfind(&start).unwrap_or(0) + 1].lines().count();
                    let found = scan_source(Lang::from_extension(ext).unwrap(), "x", &src);
                    let named = |f: &Finding| f.algorithm.as_ref().is_some_and(|a| a.name.starts_with(want));
                    if !found.iter().any(|f| named(f) && f.location.line.is_some_and(|l| (want_line..=want_line + 1).contains(&l))) {
                        wrong.push(format!("{ext} {src:?}: {found:?}"));
                    }
                }
            }
        }
        // C joins the two lines into one word, a string goes on without a space.
        for (lang, src, want) in [
            (Lang::C, "f(EVP_\\\nmd5());", "MD5"),
            (Lang::Js, "f(crypto.createHash('md\\\n5'))", "MD5"),
            (Lang::C, "f(MessageDigest,\nEVP_md5\n());", "MD5"),
        ] {
            if !names(lang, src).iter().any(|n| n == want) {
                wrong.push(format!("{lang:?} {src:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// U2A-2: a call in a long bracket is found on whatever line it starts, as
    /// long as its arguments are not further away than one call is read.
    #[test]
    fn a_call_is_found_on_every_line_of_a_long_bracket() {
        let mut silent = Vec::new();
        for (ext, open, filler, call, want) in [
            ("php", "$app->post(\"/x\", function ($r) {", "  $a = 1;", "openssl_encrypt(\n$x,\n\"des-ecb\",\n$k)", "DES"),
            ("php", "$app->post(\"/x\", function ($r) {", "  $a = 1;", "openssl_sign(\n$x,\n$sig,\n$k,\n\"md5\")", "MD5"),
            ("php", "f(", "  g(", "openssl_sign(\n$x,\n\n\n// a\n\n$sig,\n// b\n\n\n$k,\n\n\n\"md5\")", "MD5"),
            ("c", "foo(x,", "1,", "EVP_MD_fetch(\nNULL,\n\"MD5\",\nNULL)", "MD5"),
            ("kt", "f(Runnable {", "val a = b", "MessageDigest\n.getInstance(\n\"MD5\")", "MD5"),
            ("scala", "f(x => {", "val a = b", "new SecretKeySpec(\nk,\n\"DES\")", "DES"),
            ("rb", "foo(lambda do", "a = b", "OpenSSL::HMAC\n.new(\nk,\n\"MD5\")", "MD5"),
            // Not a bracket, but as long.
            ("kt", "a", ".b()", ".unwrap(\nk,\n\"DES\",\nCipher.SECRET_KEY)", "DES"),
        ] {
            let open = if ext == "php" { format!("<?php\n{open}") } else { open.to_string() };
            // Lines so long that their bytes decide, and not their number.
            for pad in [0, 180, 700] {
                for lines in 0..=40 {
                    let filler = format!("{filler}{}\n", " ".repeat(if filler.ends_with("()") { 0 } else { pad }));
                    let pad = "x".repeat(pad);
                    let filler = filler.replace("a = ", &format!("a{pad} = "));
                    let src = format!("{open}\n{}{call}\n)\n", filler.repeat(lines));
                    let found = names(Lang::from_extension(ext).unwrap(), &src);
                    if !found.iter().any(|n| n.contains(want)) {
                        silent.push(format!("{ext} {call:?} after {lines} lines of {}: {found:?}", filler.len()));
                    }
                }
            }
        }
        assert!(silent.is_empty(), "{}", silent.join("\n"));
    }

    /// The evidence of a call far from the start of a bracket shows the call, and
    /// what the lines before it say about its literals counts.
    #[test]
    fn a_call_deep_in_a_bracket_is_in_its_evidence() {
        for (ext, call, want) in [
            ("kt", "MessageDigest\n.getInstance(\n\"MD5\")", "MessageDigest.getInstance("),
            ("php", "hash_hmac(\n\"md5\",\n$x,\n\"tiger-lily\")", "hash_hmac("),
            ("rb", "OpenSSL::HMAC\n.hexdigest(\n\"md5\",\n\"tiger-lily\", d)", "OpenSSL::HMAC.hexdigest("),
        ] {
            for lines in 0..40 {
                let src =
                    format!("{}f({{\n{}{call}\n}})\n", if ext == "php" { "<?php\n" } else { "" }, "  g(aaaaaaaa, 1),\n".repeat(lines));
                let found = scan_source(Lang::from_extension(ext).unwrap(), "x", &src);
                let shown: Vec<&str> = found.iter().map(|f| f.evidence.as_str()).collect();
                assert!(!shown.is_empty() && !shown.iter().any(|e| e.contains("tiger-lily")), "{src}: {shown:?}");
                assert!(shown.iter().any(|e| e.contains(want)), "{lines} {src}: {shown:?}");
            }
        }
    }

    /// Lines joined again start in the middle of an expression. Its literals are
    /// not in the evidence of the next call: what they belong to is not known.
    #[test]
    fn the_end_of_the_expression_before_is_not_in_the_evidence() {
        for lines in 0..40 {
            let src = format!(
                "f({}if params[:password]\n==\n\"tiger-lily\"then x end,\nk =\nOpenSSL::PKey::RSA\n.new(1024),\nOpenSSL::HMAC\n.hexdigest(\"md5\",\n\"tiger-lily\",d))\n",
                "g(aaaaaaaa, 1),\n".repeat(lines)
            );
            let found = scan_source(Lang::Ruby, "x", &src);
            assert!(found.len() >= 2 && !found.iter().any(|f| f.evidence.contains("tiger-lily")), "{lines}: {found:?}");
        }
    }

    /// X1-6: a signature with a weak digest says so.
    #[test]
    fn a_signature_names_its_weak_digest() {
        const KEY: &str = "Signature (key-dependent)";
        for (lang, src, want) in [
            (Lang::Php, "<?php openssl_sign($d, $s, $k, OPENSSL_ALGO_MD5);", &["MD5", KEY][..]),
            (Lang::Php, "<?php openssl_sign($d, $s, $k, 'sha1');", &["SHA-1", KEY]),
            (Lang::Php, "<?php openssl_verify(\n$d,\n$s,\n$k,\nOPENSSL_ALGO_SHA1);", &["SHA-1", KEY]),
            (Lang::Php, "<?php openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA256);", &[KEY]),
            (Lang::Js, "crypto.createSign(\"md5\")", &["MD5", KEY]),
            (Lang::Js, "crypto.createVerify('sha1')", &["SHA-1", KEY]),
            (Lang::Js, "crypto.createSign('sha512')", &[KEY]),
            (Lang::Js, "crypto.createSign('RSA-SHA256')", &["RSA"]),
        ] {
            let mut got = names(lang, src);
            got.sort();
            let mut want = want.to_vec();
            want.sort();
            assert_eq!(got, want, "{src}");
        }
    }

    /// A literal in every selection API, in every place that Python lets it
    /// stand, is a finding or a record.
    #[test]
    fn no_literal_of_a_selection_api_is_silent() {
        let mut silent = Vec::new();
        for (api, own) in [("hashlib.new", "name"), ("hashlib.pbkdf2_hmac", "hash_name"), ("jwt.encode", "algorithm")] {
            for literal in ["'md5'", "\"md5\"", "b'md5'", "r'md5'", "'''md5'''", "'my-hash'", "'m' 'd5'", "( 'md5' )", "'HS1'"] {
                for call in [
                    format!("{api}({own}={literal})"),
                    format!("{api}(z=1, {own} = {literal}, y=2)"),
                    format!("{api}(z=f(1, 2), {own}={literal})"),
                ] {
                    if reported("py", &call).iter().any(Vec::is_empty) {
                        silent.push(call);
                    }
                }
            }
        }
        assert!(silent.is_empty(), "{}", silent.join("\n"));
    }

    /// Lines that are read with those after them, and calls that are read up
    /// to their arguments, in files of many short pieces.
    #[test]
    fn calls_on_many_lines_are_read_in_linear_time() {
        for (ext, lang, pieces) in [
            ("kt", Lang::Jvm, &["f(\n", "Cipher.getInstance(\n", "\"DES\",", ")", "/* ' */\n", "\n", "// a\n"][..]),
            ("rb", Lang::Ruby, &["OpenSSL::Digest.new ", "f(\n", "'md5', ", "x ", "; ", "\n", "# '\n", "OpenSSL::HMAC.new(k,\n"][..]),
            ("php", Lang::Php, &["hash(\n", "f(", "'md5',", ")\n", "/*", "*/", "\n", "openssl_sign($a,\n"][..]),
            ("c", Lang::C, &["EVP_get_digestbyname(\n", "#if a\n", "\"MD5\"", ")\n", "f(", "/* \" */", "\\\n"][..]),
            ("cs", Lang::CSharp, &["System.Security.Cryptography.", "global::", "new ", "MD5.Create(", "/* ' */", "\n", " "][..]),
            ("py", Lang::Python, &["hashlib.new(\n", "name=", "'md5'", ", ", ")\n", "x=(", "\\\n"][..]),
        ] {
            crate::growth::assert_linear(
                ext,
                20_000,
                |size| {
                    let (mut out, mut seed) = (String::new(), 0x9e37_79b9_7f4a_7c15u64);
                    while out.len() < size {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        out.push_str(pieces[(seed % pieces.len() as u64) as usize]);
                    }
                    out
                },
                |text| {
                    scan_source(lang, "x", text);
                    super::dynamic::scan(lang, "x", text, None);
                },
            );
        }
    }

    /// U2X-4: arguments that a line rule cannot see leave a record.
    #[test]
    fn a_call_whose_arguments_are_far_away_is_not_silent() {
        let mut wrong = Vec::new();
        for (ext, call) in [
            ("kt", "MessageDigest.getInstance("),
            ("kt", "Cipher.getInstance("),
            ("php", "openssl_encrypt($x,"),
            ("php", "hash("),
            ("rb", "OpenSSL::Cipher.new("),
            ("rb", "OpenSSL::Digest.new("),
            ("c", "EVP_get_digestbyname("),
        ] {
            for gap in [
                "\n".to_string(),
                "\n\n\n".into(),
                format!("\n{}", "// a comment\n".repeat(40)),
                format!("\n{}", "    x(1),\n".repeat(2000)),
            ] {
                let php = if ext == "php" { "<?php\n" } else { "" };
                let src = format!("{php}{call}{gap}   \"MD5\")\n");
                if reported(ext, &src).iter().any(Vec::is_empty) {
                    wrong.push(format!("{ext} {call} {}", gap.len()));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// PB-1: a name that holds its own value twice doubled the evidence at each
    /// use, until the memory ran out.
    #[cfg(feature = "ast")]
    #[test]
    fn a_name_that_holds_its_value_is_put_in_once() {
        let uses = |name: &str, n: usize| vec![name; n].join(", ");
        let py = |n| format!("import hashlib\nx123457x123457 = 123457\nhashlib.md5({})\n", uses("x123457x123457", n));
        let f = with_syntax("py", Lang::Python, &py(26));
        assert_eq!(f.len(), 1);
        assert!(f[0].evidence.starts_with("hashlib.md5(x123457x123457, x123457x123457, "), "{}", f[0].evidence);
        assert_eq!(f[0].notes, ["syntax analysis resolved x123457x123457 (line 2; its value is not shown)"]);
        // Values that hold each other's names.
        let src = "import hashlib\na123457b765432 = 765432\nc765432d123457 = 123457\nhashlib.md5(a123457b765432, c765432d123457)\n";
        let f = with_syntax("py", Lang::Python, src);
        assert_eq!(f[0].evidence, "hashlib.md5(a123457b765432, c765432d123457)");
        // A value that another one starts with.
        let src = "import hashlib\nshort = 1234567\nlonger = 12345678\nhashlib.md5(longer, short, 1234567, 12345678, 123456)\n";
        assert_eq!(with_syntax("py", Lang::Python, src)[0].evidence, "hashlib.md5(longer, short, short, longer, 123456)");
        for (ext, lang, src) in [
            ("js", Lang::Js, format!("const x123457x123457 = 123457;\ncrypto.createHash('md5', {});\n", uses("x123457x123457", 26))),
            (
                "java",
                Lang::Jvm,
                format!(
                    "class A {{ static final int x123457x123457 = 123457; void f() {{ MessageDigest.getInstance(\"MD5\", {}); }} }}\n",
                    uses("x123457x123457", 26)
                ),
            ),
        ] {
            assert_eq!(with_syntax(ext, lang, &src).len(), 1, "{src}");
        }
    }

    /// PB-1: what a call shows of its constants is bounded, and made in linear
    /// time.
    #[cfg(feature = "ast")]
    #[test]
    fn the_evidence_of_a_call_is_bounded_and_takes_linear_time() {
        let resolved = |name: String, value: String| crate::ast::Resolved { name, value, line: 1 };
        // Names much longer than their values, and values that start with others.
        let long = "n".repeat(50_000);
        let calls = |n: usize| -> crate::ast::CallText {
            let values: Vec<String> = (0..n).map(|i| format!("{:06}", 900_000 + i % 90_000).repeat(1 + i % 3)).collect();
            crate::ast::CallText {
                text: values.join(","),
                callee_end: 0,
                keys: vec![],
                strings: vec![],
                resolved: values.iter().enumerate().map(|(i, v)| resolved(format!("{}{i}", &long[..1 + i % 50]), v.clone())).collect(),
                pieces: vec![],
                cut: false,
                doubt: false,
            }
        };
        let mut c = calls(300);
        c.resolved.push(resolved(long.clone(), "9".into()));
        let (evidence, note) = (call_evidence(&c), resolved_notes(&c).unwrap());
        assert!(evidence.len() < 2 * MAX_SHOWN && note.len() < 2 * MAX_SHOWN, "{} {}", evidence.len(), note.len());
        assert!(!evidence.contains("900000"));
        crate::growth::assert_linear("evidence of a call", 20_000, calls, |c| {
            for _ in 0..20 {
                std::hint::black_box((call_evidence(c), resolved_notes(c)));
            }
        });
    }

    /// Nor does the line of a runtime selection carry a secret, or a long
    /// line's excerpt the end of one.
    #[test]
    fn u2_f1_the_evidence_of_a_line_is_redacted() {
        let line = "sig = hmac.new(b\"tiger-lily\", m, hashlib.new(alg, b\"x\"))\n";
        let r = dynamic::scan(Lang::Python, "a.py", line, None);
        assert_eq!(r.len(), 1);
        assert!(!r[0].evidence.contains("tiger"), "{}", r[0].evidence);
        let long = format!(
            "{};k=\"QUVHSVNRLUZBS0UtS0VZLUJPRFktTk9ULUEtS0VZ\";h=crypto.createHash('md5');{}",
            "a=1;".repeat(500),
            "b=2;".repeat(500)
        );
        let f = scan_source(Lang::Js, "a.js", &long);
        assert!(!f.is_empty() && f.iter().all(|f| !f.evidence.contains("S0VZ") && f.evidence.contains("md5")), "{f:?}");
    }

    /// DA-8: a line over MAX_LINE bytes (a minified bundle) was skipped by
    /// every rule, and the scan read as complete. It is matched in
    /// overlapping windows, once per algorithm, with the match as evidence.
    #[test]
    fn da_8_long_lines_are_matched_in_windows() {
        let pad = "var a=1;".repeat(400);
        let src = format!("const c=require('crypto');{pad}c.createHash('md5');{pad}crypto.createHash('sha1');crypto.createHash('md5');\n");
        let f = scan_source(Lang::Js, "m.js", &src);
        let got: Vec<(&str, Option<usize>)> = f.iter().map(|f| (f.algorithm.as_ref().unwrap().name.as_str(), f.location.line)).collect();
        assert_eq!(got, [("MD5", Some(1)), ("SHA-1", Some(1))], "one finding per algorithm on the line");
        assert!(f.iter().all(|f| f.evidence.contains("createHash(") && f.evidence.len() <= 200), "{:?}", f[0].evidence);
        // A call across each window boundary is found: every offset of
        // a long line, with the call starting there.
        let call = "crypto.createHash('md5')";
        for at in [MAX_LINE - 10, MAX_LINE - WINDOW_OVERLAP + 1, 2 * (MAX_LINE - WINDOW_OVERLAP) - 5, 3000] {
            let line = format!("{}{call}{}", "x".repeat(at), "y".repeat(3000));
            assert_eq!(names(Lang::Js, &line), ["MD5"], "call at {at}");
        }
        // Multi-byte characters at window edges are not split.
        let line = format!("{}{call}", "é".repeat(1500));
        assert_eq!(names(Lang::Js, &line), ["MD5"]);
        // Nor in a comment before the code, which is read as spaces: the
        // windows and the evidence are cut from the same text.
        for (lang, call, name) in [(Lang::C, "EVP_md5()", "MD5"), (Lang::Js, call, "MD5"), (Lang::Php, "md5($x)", "MD5")] {
            for (pad, wide) in (0..4).flat_map(|p| ["é", "漢", "🔑"].map(|w| (p, w))) {
                let line = format!("/* {}{} */ {call};", "a".repeat(pad), wide.repeat(1500));
                assert_eq!(names(lang, &line), [name], "{lang:?} {pad} {wide}");
            }
        }
        // A comment line stays inert however long it is.
        assert!(names(Lang::Js, &format!("// {pad}{call}")).is_empty());
    }

    /// U2b-2: every match in one long string of names and quotes was traced
    /// back to the start of the string.
    #[test]
    #[cfg(feature = "ast")]
    fn a_long_string_full_of_quoted_names_is_read_in_linear_time() {
        // Small enough to be parsed within the budget by a debug build: the
        // line rules alone never look for the start of a string.
        let src = format!("x='{}';\ncrypto.createHash('md5');\n", "\"EdDSA\"".repeat(200_000 / 7));
        let mut stats = crate::ScanStats::default();
        let started = std::time::Instant::now();
        let f = crate::scan_bytes_with("a.js", src.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, true, &mut stats);
        assert!(started.elapsed() < std::time::Duration::from_secs(8), "{:?}", started.elapsed());
        assert!(f.iter().any(|f| f.location.line == Some(2)), "{f:?}");
        if stats.syntax_fallbacks > 0 {
            eprintln!("the file was not parsed in time; this run says nothing about U2b-2");
            return;
        }
        assert!(f.iter().all(|f| f.location.line == Some(2)), "names inside a longer string: {f:?}");
    }

    #[test]
    fn windows_cover_the_line_with_overlap() {
        for len in [0, 1, MAX_LINE, MAX_LINE + 1, 5 * MAX_LINE + 17] {
            let line = "a".repeat(len);
            let w: Vec<(usize, &str)> = windows(&line).collect();
            assert_eq!(w[0].0, 0);
            assert_eq!(w.last().map(|(s, t)| s + t.len()), Some(len), "the last window ends the line");
            for pair in w.windows(2) {
                let (a, b) = (pair[0], pair[1]);
                assert!(b.0 > a.0 && a.0 + a.1.len() >= b.0 + WINDOW_OVERLAP, "{len}: {:?} {:?}", (a.0, a.1.len()), (b.0, b.1.len()));
            }
            assert!(w.iter().all(|(_, t)| t.len() <= MAX_LINE));
        }
    }

    #[test]
    fn imported_names_are_matched_with_their_module() {
        let ec = "from cryptography.hazmat.primitives.asymmetric.ec import ECDSA\n";
        assert_eq!(names(Lang::Python, &format!("{ec}s = k.sign(m, ECDSA(h))")), ["ECDSA"]);
        assert!(names(Lang::Python, "s = k.sign(m, ECDSA(h))").is_empty(), "not imported: no module, no match");
        assert!(names(Lang::Python, &format!("{ec}s = obj.ECDSA(h)")).is_empty(), "an attribute is not the import");
        assert_eq!(names(Lang::Python, "from hashlib import md5 as weak\nh = weak(b'x')"), ["MD5"]);
        assert_eq!(names(Lang::Rust, "use ring::agreement::{X25519, ECDH_P256};\nlet g = [&X25519];"), ["X25519"]);
        // One finding per line, recorded with the line as written.
        let f = scan_source(Lang::Python, "x", &format!("{ec}s = k.sign(m, ECDSA(h))"));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].location.line, Some(2));
        assert_eq!(f[0].evidence, "s = k.sign(m, ECDSA(h))");
        assert!(f[0].notes.iter().any(|n| n.contains("resolved imported name ECDSA")), "{:?}", f[0].notes);
    }

    #[cfg(feature = "ast")]
    #[test]
    fn imported_names_in_comments_and_strings_stay_inert() {
        let g = crate::ast::Grammar::for_extension("py").unwrap();
        let src = "from cryptography.hazmat.primitives.asymmetric.ec import ECDSA\n# k.sign(m, ECDSA(h))\nx = \"ECDSA(h)\"\ny = k.sign(m, ECDSA(h))\n";
        let a = crate::ast::analyze(g, src).expect("parses");
        let f = scan_source_with(Lang::Python, "x", src, Some(&a));
        let lines: Vec<_> = f.iter().map(|f| f.location.line).collect();
        assert_eq!(lines, [Some(4)]);
    }

    #[test]
    fn python() {
        assert_eq!(names(Lang::Python, "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)"), ["RSA-2048"]);
        assert_eq!(names(Lang::Python, "k = ec.generate_private_key(ec.SECP256R1())"), ["ECDSA-P256"]);
        assert_eq!(names(Lang::Python, "h = hashlib.md5(data)"), ["MD5"]);
        assert_eq!(names(Lang::Python, "c = AES.new(key, AES.MODE_ECB)"), ["AES-ECB"]);
        assert_eq!(names(Lang::Python, "dek = AESGCM.generate_key(bit_length=256)"), ["AES-256-GCM"]);
        assert_eq!(names(Lang::Python, "t = jwt.encode(p, k, algorithm='ES256K')"), ["ECDSA-secp256k1"]);
        assert!(names(Lang::Python, "# hashlib.md5(x) is bad").is_empty());
    }

    #[test]
    fn jvm() {
        let v = scan(Lang::Jvm, r#"Signature s = Signature.getInstance("SHA256withECDSA");"#);
        assert_eq!(v, [("ECDSA".to_string(), Usage::Authentication, "jvm.signature".to_string())]);
        let f = scan_source(Lang::Jvm, "x", r#"Cipher c = Cipher.getInstance("AES");"#);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].algorithm.as_ref().unwrap().status, QuantumStatus::ClassicallyBroken);
        assert!(!f[0].notes.is_empty());
        assert_eq!(names(Lang::Jvm, r#"KeyAgreement.getInstance("ECDH")"#), ["ECDH"]);
        assert_eq!(scan(Lang::Jvm, r#"Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")"#)[0].0, "RSA");
        assert_eq!(names(Lang::Jvm, r#"KEM.getInstance("ML-KEM-768")"#), ["ML-KEM-768"]);
    }

    #[test]
    fn go() {
        assert_eq!(names(Lang::Go, "k, _ := rsa.GenerateKey(rand.Reader, 3072)"), ["RSA-3072"]);
        assert_eq!(names(Lang::Go, "ecdsa.GenerateKey(elliptic.P256(), rand.Reader)"), ["ECDSA-P256"]);
        assert_eq!(scan(Lang::Go, "curve := ecdh.X25519()")[0], ("X25519".into(), Usage::KeyEstablishment, "go.ecdh".into()));
        assert_eq!(names(Lang::Go, "dk, _ := mlkem.GenerateKey768()"), ["ML-KEM-768"]);
        assert_eq!(names(Lang::Python, r#"with oqs.KeyEncapsulation("ML-KEM-768") as kem:"#), ["ML-KEM-768"]);
        assert_eq!(names(Lang::Python, "signer = oqs.Signature('ML-DSA-65')"), ["ML-DSA-65"]);
        assert_eq!(names(Lang::Go, "CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}"), ["X25519MLKEM768"]);
        assert_eq!(names(Lang::Go, "b, _ := des.NewTripleDESCipher(k)"), ["3DES"]);
        // Every match on a line counts, not just the first.
        assert_eq!(names(Lang::Go, "CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}"), ["X25519", "ECDH-P256"]);
    }

    #[test]
    fn javascript() {
        assert_eq!(names(Lang::Js, "crypto.createHash('sha1')"), ["SHA-1"]);
        assert_eq!(names(Lang::Js, "crypto.createSign('SHA256')"), ["Signature (key-dependent)"]);
        assert_eq!(names(Lang::Js, "crypto.createSign('RSA-SHA256')"), ["RSA"]);
        assert_eq!(names(Lang::Js, "crypto.createCipheriv('aes-256-gcm', k, iv)"), ["AES-256-GCM"]);
        assert_eq!(names(Lang::Js, "crypto.createECDH('secp256k1')"), ["ECDH-secp256k1"]);
        assert_eq!(names(Lang::Js, "jwt.sign(p, k, { algorithm: 'RS256' })"), ["RSA"]);
        assert_eq!(scan(Lang::Js, "const tx = await wallet.signTransaction(req)")[0].1, Usage::TransactionSigning);
    }

    #[test]
    fn rust_and_c() {
        assert_eq!(names(Lang::Rust, "let k = RsaPrivateKey::new(&mut rng, 2048)?;"), ["RSA-2048"]);
        assert_eq!(names(Lang::Rust, "use p256::ecdsa::SigningKey;"), ["ECDSA-P256"]);
        assert_eq!(names(Lang::Rust, "kx_group::X25519MLKEM768"), ["X25519MLKEM768"]);
        assert_eq!(names(Lang::Rust, "let (dk, ek) = MlKem768::generate(&mut rng);"), ["ML-KEM-768"]);
        assert_eq!(names(Lang::C, "RSA_generate_key_ex(rsa, 1024, e, NULL);"), ["RSA-1024"]);
        assert_eq!(names(Lang::C, "EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, k, iv);"), ["AES-128-CBC"]);
        assert_eq!(names(Lang::C, r#"EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);"#), ["ML-DSA-65"]);
    }

    #[test]
    fn group_lists_mark_fallbacks() {
        let f = scan_source(Lang::C, "x", r#"SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256");"#);
        let v: Vec<(String, bool)> = f.iter().map(|f| (f.algorithm.clone().unwrap().name, f.fallback)).collect();
        assert_eq!(v, [("X25519MLKEM768".to_string(), false), ("X25519".to_string(), true), ("ECDH-P256".to_string(), true)]);
    }

    #[test]
    fn solidity_and_dotnet() {
        assert_eq!(scan(Lang::Solidity, "address s = ecrecover(h, v, r, s);")[0].1, Usage::TransactionSigning);
        assert_eq!(names(Lang::CSharp, "using var rsa = RSA.Create(2048);"), ["RSA-2048"]);
        assert_eq!(names(Lang::CSharp, "var h = MD5.Create();"), ["MD5"]);
    }

    /// C1-F2, C1-F7, C1-F8, C1-F9: what the rules take from a call is what
    /// the call says.
    #[test]
    fn rules_keep_the_variant_the_call_names() {
        let go = |src| names(Lang::Go, src);
        assert_eq!(go("h := sha512.New512_256()"), ["SHA-512/256"]);
        assert_eq!(go("h := sha512.Sum384(b)"), ["SHA-384"]);
        assert_eq!(go("h := sha256.New224()"), ["SHA-224"]);
        assert_eq!(go("h := sha256.Sum256(b)"), ["SHA-256"]);
        assert_eq!(go("m := hmac.New(sha512.New384, k)"), ["HMAC-SHA-384"]);
        assert_eq!(go("m := hmac.New(sha512.New512_224, k)"), ["HMAC-SHA-512/224"]);

        let cs = |src| names(Lang::CSharp, src);
        assert_eq!(cs("MLKem.GenerateKey(MLKemAlgorithm.MLKem1024)"), ["ML-KEM-1024"]);
        assert_eq!(cs("MLKem.GenerateKey(alg)"), ["ML-KEM"], "no guessed parameter set");

        let py = |src| names(Lang::Python, src);
        assert_eq!(py("c = Cipher(algorithms.SM4(k), modes.CBC(iv))"), ["SM4"]);
        assert_eq!(py("k = paramiko.DSSKey(filename=p)"), ["DSA"]);
        assert_eq!(py("h = hashlib.sha3_224(b)"), ["SHA3-224"]);

        let jvm = |src| names(Lang::Jvm, src);
        for (name, want) in [("EC", "EC"), ("ElGamal", "ElGamal"), ("XDH", "XDH")] {
            let src = format!("KeyPairGenerator.getInstance(\"{name}\")");
            assert_eq!(names(Lang::Jvm, &src), [want]);
        }
        for (name, want) in [("MD2", "MD2"), ("SHA", "SHA-1"), ("SHA-512/256", "SHA-512/256")] {
            let src = format!("MessageDigest.getInstance(\"{name}\")");
            assert_eq!(names(Lang::Jvm, &src), [want]);
        }
        assert_eq!(jvm("Cipher.getInstance(\"RC2\")"), ["RC2"]);
        assert!(!jvm("KeyAgreement.getInstance(\"ECCDHwithSHA384KDF\")").iter().any(|n| n.starts_with("SHA")));

        let c = |list| scan_source(Lang::C, "f", &format!("SSL_CTX_set1_groups_list(ctx, \"{list}\");"));
        let offered = |list| c(list).iter().map(|f| f.algorithm.as_ref().unwrap().name.clone()).collect::<Vec<_>>();
        assert!(!offered("DEFAULT:-X25519MLKEM768").contains(&"X25519MLKEM768".to_string()));
        assert_eq!(offered("X25519MLKEM768 / X25519"), ["X25519MLKEM768", "X25519"]);
        assert!(c("*X25519MLKEM768 / *X25519")[1].fallback);
    }

    /// DISCOVERY_ACCURACY_REPORT section 3.3: verification calls, HMAC and
    /// hash constructors, and key types the rules missed.
    #[test]
    fn verify_side_and_constructor_rules() {
        let go = |src| names(Lang::Go, src);
        assert_eq!(go("ok := ecdsa.Verify(k, h, r, s)"), ["ECDSA"]);
        assert_eq!(go("ok := ecdsa.VerifyASN1(k, h, sig)"), ["ECDSA"]);
        assert_eq!(go("if !ed25519.Verify(pub, msg, sig) {"), ["Ed25519"]);
        assert_eq!(go("return rsa.VerifyPKCS1v15(k, m.Hash, h, sig)"), ["RSA"]);
        assert_eq!(go("return rsa.VerifyPSS(k, m.Hash, h, sig, opts)"), ["RSA"]);
        assert_eq!(go("m := hmac.New(sha256.New, key)"), ["HMAC-SHA-256"]);
        assert_eq!(go("m := hmac.New(sha1.New, key)"), ["HMAC-SHA-1"]);
        assert_eq!(go("hasher := hmac.New(m.Hash.New, keyBytes)"), ["HMAC"]);
        for (src, usage) in [("ecdsa.Verify(k, h, r, s)", Usage::Authentication), ("hmac.New(sha256.New, k)", Usage::Integrity)] {
            assert_eq!(scan(Lang::Go, src)[0].1, usage, "{src}");
        }

        let py = |src| names(Lang::Python, src);
        assert_eq!(py("key.verify(sig, msg, padding.PKCS1v15(), self.hash_alg())"), ["RSA"]);
        assert_eq!(py("sig = key.sign(msg, padding.PSS(mgf=m, salt_length=32), h)"), ["RSA"]);
        assert_eq!(scan(Lang::Python, "padding.PSS(")[0].1, Usage::Authentication);
        assert_eq!(py("return Ed448PublicKey.from_public_bytes(x)"), ["Ed448"]);
        assert_eq!(py("k = X448PrivateKey.generate()"), ["X448"]);
        assert_eq!(py("SHA256: ClassVar[HashlibHash] = hashlib.sha256"), ["SHA-256"]);
        assert_eq!(py("SHA512: ClassVar[type[hashes.HashAlgorithm]] = hashes.SHA512"), ["SHA-512"]);
        assert_eq!(py("SHA384: ClassVar[HashlibHash] = hashlib.sha384"), ["SHA-384"]);
        assert_eq!(py("SHA384: ClassVar[type[hashes.HashAlgorithm]] = hashes.SHA384"), ["SHA-384"]);
        assert_eq!(py("h = hashes.SHA3_384"), ["SHA3-384"]);
        assert_eq!(py("hmac.new(key, msg, digestmod='sha384')"), ["HMAC-SHA-384"]);
        assert_eq!(py("return hmac.new(key, msg, self.hash_alg).digest()"), ["HMAC"]);
        assert_eq!(py("hmac.new(key, msg, digestmod='sha1')"), ["HMAC-SHA-1"]);
        assert_eq!(py("hmac.digest(key, msg, 'sha256')"), ["HMAC-SHA-256"]);
        // The hash an HMAC is built on is reported as well: it is in use.
        assert_eq!(py("hmac.new(key, msg, hashlib.sha256).digest()"), ["HMAC-SHA-256", "SHA-256"]);
        // A call keeps the call rule and its confidence.
        assert_eq!(scan(Lang::Python, "h = hashlib.sha256(b'x')")[0].2, "py.hashlib");
        assert_eq!(scan(Lang::Python, "h = hashes.SHA256()")[0].2, "py.crypto.hashes");
        // Lookalikes are not hashes.
        assert!(py("x = myhashlib.sha256").is_empty());
        assert!(py("import hmac\nhmac.compare_digest(a, b)").is_empty());

        let js = |src| names(Lang::Js, src);
        assert_eq!(js("var prf = forge.hmac.create();"), ["HMAC"]);
        assert_eq!(js("return crypto.pbkdf2Sync(p, s, c, dkLen).toString('binary');"), ["PBKDF2"]);
        assert_eq!(js("return crypto.pbkdf2(p, s, c, dkLen, md, function(err, key) {"), ["PBKDF2"]);

        let rs = |src| names(Lang::Rust, src);
        assert_eq!(rs("let doc = EcdsaKeyPair::generate_pkcs8(alg, rng)?;"), ["ECDSA"]);
        assert_eq!(rs("let k = RsaKeyPair::generate(key_size)?;"), ["RSA"]);
        assert_eq!(rs("let k = Ed25519KeyPair::from_pkcs8(doc.as_ref())?;"), ["Ed25519"]);

        assert_eq!(names(Lang::Jvm, r#"return (SecretKey) cipher.unwrap(encryptedCEK, "AES", Cipher.SECRET_KEY);"#), ["AES"]);
        assert!(names(Lang::Jvm, r#"Optional.of("AES").unwrap()"#).is_empty());
    }
}
