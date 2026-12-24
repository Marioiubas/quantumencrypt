//! Algorithm-identifier vocabulary: the names that protocols and libraries
//! give algorithms (JOSE `RS256` to `A256GCMKW`, SSH `ssh-ed25519`, TLS
//! cipher-suite names, rcgen/webpki signature constants).
//!
//! An identifier in a string is not always a use: it may be an error
//! message, a log line or documentation. So these rules are narrow by
//! construction:
//!
//! * a token in a string must be the **whole** literal (`"HS256"`, never
//!   `"HS256 is not allowed"`) — the pattern holds both quotes;
//! * a bare identifier must sit in a typed context: an object key
//!   (`HS256: ...`), a qualified constant (`JWSAlgorithm.PS256`,
//!   `SigningMethodES384`, `&PKCS_ED25519`) or a suite name with its
//!   `TLS_` prefix and hash suffix;
//! * ambiguous names are left out: curve names (`P-256`, `SECP256R1`) are
//!   both ECDH and ECDSA, and `kty` `EC`/`OKP` names no algorithm;
//! * comments and documentation never match (string-literal starts are
//!   allowed only for these rules, only at the opening quote of a literal
//!   where the syntax analysis says the offset is a string literal, and not
//!   on a line that belongs to a rendered option bag);
//! * Rust string literals are not read: Rust names algorithms through types
//!   and constants, and its strings are mostly test fixtures and messages.
//!
//! Every rule is Medium confidence unless the context is a library type.

use super::{alg, ecdh_unknown, ecdsa_unknown, rsa_unknown, Algo, Algorithm, Lang, Rule, AUTH, ENC, H, INT, JS, JVM, KEX, M, RS, UNK};

const ALL: &[Lang] = &[Lang::Python, Lang::Jvm, Lang::Go, Lang::Js, Lang::Rust, Lang::C, Lang::CSharp, Lang::Ruby, Lang::Php];
/// The languages whose string literals are read for identifiers. Not Rust:
/// Rust code names algorithms through types and constants (matched below),
/// and its string literals are mostly test fixtures and messages.
const STR: &[Lang] = &[Lang::Python, Lang::Jvm, Lang::Go, Lang::Js, Lang::C, Lang::CSharp, Lang::Ruby, Lang::Php];
const JVM_CS: &[Lang] = &[Lang::Jvm, Lang::CSharp];
const GO: &[Lang] = &[Lang::Go];

fn ecdsa_p521() -> Algorithm {
    alg::identify_all("ES512").into_iter().next().unwrap_or_else(ecdsa_unknown)
}

/// An identifier rule: a match may start in a string literal.
macro_rules! ident {
    ($($t:tt)*) => {
        Rule { literal: true, ..rule!($($t)*) }
    };
}

pub(super) static RULES: &[Rule] = &[
    // ---------------- JOSE: JWS ----------------
    ident!(
        "vocab.jws.quoted",
        STR,
        r#"['"](?P<alg>(?:HS|RS|PS)(?:256|384|512)|ES256K?|ES384|ES512|EdDSA|Ed25519|Ed448|ML-DSA-(?:44|65|87))['"]"#,
        Algo::Capture,
        AUTH,
        M
    ),
    // PyJWT's non-standard alias of ES512.
    ident!("vocab.jws.es521", STR, r#"['"]ES521['"]"#, Algo::Fixed(ecdsa_p521), AUTH, M),
    rule!("vocab.jws.key", JS, r"^\s*(?P<alg>(?:HS|RS|PS)(?:256|384|512)|ES256K?|ES384|ES512|EdDSA)\s*:", Algo::Capture, AUTH, M),
    rule!(
        "vocab.jws.const",
        JVM_CS,
        r"\b(?:JWSAlgorithm|AlgorithmIdentifiers|SignatureAlgorithm|SecurityAlgorithms)\.(?P<alg>(?:HS|RS|PS)(?:256|384|512)|ES256K?|ES384|ES512|EdDSA|Ed25519)\b",
        Algo::Capture,
        AUTH,
        H
    ),
    rule!(
        "vocab.jws.go",
        GO,
        r"\bSigningMethod(?P<alg>(?:HS|RS|PS)(?:256|384|512)|ES256|ES384|ES512|EdDSA|Ed25519)\b",
        Algo::Capture,
        AUTH,
        H
    ),
    // ---------------- JOSE: JWE ----------------
    ident!(
        "vocab.jwe.kw",
        STR,
        r#"['"](?:(?:ECDH-ES|PBES2-HS(?:256|384|512))\+)?A(?P<alg>128|192|256)KW['"]"#,
        Algo::Template("aes-{alg}-kw"),
        KEX,
        M
    ),
    ident!("vocab.jwe.ecdh", STR, r#"['"]ECDH-ES(?:\+A(?:128|192|256)KW)?['"]"#, Algo::Fixed(ecdh_unknown), KEX, M),
    ident!("vocab.jwe.pbes2", STR, r#"['"]PBES2-HS(?:256|384|512)\+A(?:128|192|256)KW['"]"#, Algo::Template("pbkdf2"), KEX, M),
    ident!("vocab.jwe.gcmkw", STR, r#"['"]A(?P<alg>128|192|256)GCMKW['"]"#, Algo::Template("aes-{alg}-gcm"), KEX, M),
    ident!("vocab.jwe.gcm", STR, r#"['"]A(?P<alg>128|192|256)GCM['"]"#, Algo::Template("aes-{alg}-gcm"), ENC, M),
    ident!("vocab.jwe.cbc", STR, r#"['"]A(?P<alg>128|192|256)CBC-HS(?:256|384|512)['"]"#, Algo::Template("aes-{alg}-cbc"), ENC, M),
    ident!("vocab.jwe.rsa", STR, r#"['"](?P<alg>RSA-OAEP(?:-256|-384|-512)?|RSA1_5)['"]"#, Algo::Capture, KEX, M),
    rule!("vocab.jwe.key.kw", JS, r"^\s*A(?P<alg>128|192|256)KW\s*:", Algo::Template("aes-{alg}-kw"), KEX, M),
    rule!("vocab.jwe.key.gcmkw", JS, r"^\s*A(?P<alg>128|192|256)GCMKW\s*:", Algo::Template("aes-{alg}-gcm"), KEX, M),
    rule!("vocab.jwe.key.gcm", JS, r"^\s*A(?P<alg>128|192|256)GCM\s*:", Algo::Template("aes-{alg}-gcm"), ENC, M),
    // ---------------- JOSE: JWK and OAuth ----------------
    ident!("vocab.jwk.rsa", STR, r#"(?:['"]|\b)kty(?:\[0\])?['"]?\)?\s*(?::|[!=]==?)\s*['"]RSA['"]"#, Algo::Fixed(rsa_unknown), AUTH, M),
    // RFC 7636 PKCE: S256 is SHA-256.
    ident!("vocab.pkce", STR, r#"(?:['"]|\b)code_challenge_method\w*\W.*['"]S256['"]"#, Algo::Template("sha-256"), INT, M),
    // ---------------- SSH (RFC 4253, 5656, 8332, 8709) ----------------
    // `ssh-rsa` names the key type; its SHA-1 signature is not implied here.
    ident!("vocab.ssh.rsa", STR, r#"['"]ssh-rsa['"]"#, Algo::Fixed(rsa_unknown), AUTH, M),
    ident!(
        "vocab.ssh.sig",
        STR,
        r#"['"](?P<alg>ssh-ed25519|rsa-sha2-(?:256|512)|ecdsa-sha2-nistp(?:256|384|521))['"]"#,
        Algo::Capture,
        AUTH,
        M
    ),
    ident!("vocab.ssh.ecdsa", STR, r#"['"]ecdsa-sha2-['"]"#, Algo::Fixed(ecdsa_unknown), AUTH, M),
    ident!("vocab.ssh.cipher", STR, r#"['"](?P<alg>aes(?:128|192|256)-(?:cbc|ctr))['"]"#, Algo::Capture, ENC, M),
    // ---------------- TLS cipher-suite names (IANA registry) ----------------
    // Java calls the oldest suites `SSL_…`, and some end in `_MD5`.
    rule!(
        "vocab.tls.suite",
        ALL,
        r"\b(?P<alg>TLS(?:13)?_[A-Z0-9_]+?_SHA(?:256|384)?|(?:TLS|SSL)_[A-Z0-9_]+?_WITH_[A-Z0-9_]+?_(?:SHA|MD5))\b",
        Algo::Capture,
        UNK,
        H
    ),
    ident!(
        "vocab.tls.suite.quoted",
        STR,
        r#"['"](?P<alg>TLS(?:13)?_[A-Z0-9_]+?_SHA(?:256|384)?|(?:TLS|SSL)_[A-Z0-9_]+?_WITH_[A-Z0-9_]+?_(?:SHA|MD5))['"]"#,
        Algo::Capture,
        UNK,
        M
    ),
    // ---------------- Rust signature-algorithm constants ----------------
    rule!(
        "vocab.rs.pkcs",
        RS,
        r"(?:&|::)(?P<alg>PKCS_(?:ECDSA_P(?:256|384|521)_SHA(?:256|384|512)|RSA_SHA(?:256|384|512)|RSA_PSS_SHA(?:256|384|512)|ED25519))\b",
        Algo::Capture,
        AUTH,
        H
    ),
    rule!("vocab.rs.sigconst", RS, r"::(?P<alg>ED25519|ED448|ECDSA_P(?:256|384|521)_SHA(?:256|384|512))\b", Algo::Capture, AUTH, M),
    // ---------------- Named algorithm constants ----------------
    rule!(
        "vocab.jvm.const",
        JVM,
        r#"\bfinal\s+String\s+\w+\s*=\s*"(?P<alg>SHA-(?:1|224|256|384|512)|SHA3-(?:256|384|512))"\s*;"#,
        Algo::Capture,
        UNK,
        M
    ),
    // The OAEP digest size is not the RSA key size.
    rule!("vocab.jvm.oaep", JVM, r#"\bfinal\s+String\s+\w+\s*=\s*"RSA/\w+/OAEPWith[\w-]+Padding"\s*;"#, Algo::Fixed(rsa_unknown), KEX, M),
    rule!("vocab.js.md", JS, r#"\bmd\s*={1,3}\s*['"](?P<alg>md5|sha1|sha256|sha384|sha512)['"]"#, Algo::Capture, INT, M),
];

#[cfg(test)]
mod tests {
    use super::super::{scan_source, Lang};

    fn names(lang: Lang, src: &str) -> Vec<String> {
        scan_source(lang, "x", src).into_iter().filter_map(|f| f.algorithm.map(|a| a.name)).collect()
    }

    #[cfg(feature = "ast")]
    fn names_ast(g: crate::ast::Grammar, lang: Lang, src: &str) -> Vec<String> {
        let a = crate::ast::analyze(g, src).expect("parses");
        super::super::scan_source_with(lang, "x", src, Some(&a)).into_iter().filter_map(|f| f.algorithm.map(|a| a.name)).collect()
    }

    #[test]
    fn jose_tokens_are_identified() {
        assert_eq!(names(Lang::Python, r#"    "RS256","#), ["RSA"]);
        assert_eq!(names(Lang::Python, r#"    "ES512": ECAlgorithm("#), ["ECDSA-P521"]);
        assert_eq!(names(Lang::Python, r#"    "ES521": ECAlgorithm("#), ["ECDSA-P521"]);
        assert_eq!(names(Lang::Js, r#"case "A256CBC-HS512":"#), ["AES-256-CBC"]);
        assert_eq!(names(Lang::Js, r#"  "ECDH-ES+A128KW": ecdh("x"),"#), ["AES-128-KW", "ECDH"]);
        assert_eq!(names(Lang::Js, r#"  "PBES2-HS256+A128KW": pbes2(),"#), ["AES-128-KW", "PBKDF2"]);
        assert_eq!(names(Lang::Js, "  A256GCMKW: aeskw(256, !0),"), ["AES-256-GCM"]);
        assert_eq!(names(Lang::Js, "  HS384: hmac(384),"), ["HMAC-SHA-384"]);
        assert_eq!(names(Lang::Js, r#"  "RSA-OAEP-384": rsaes(384),"#), ["RSA"]);
        assert_eq!(names(Lang::Jvm, "} else if (alg.equals(JWSAlgorithm.PS384)) {"), ["RSA"]);
        assert_eq!(names(Lang::Go, r#"SigningMethodES384 = &SigningMethodECDSA{"ES384", crypto.SHA384, 48, 384}"#)[0], "ECDSA-P384");
    }

    #[test]
    fn other_vocabularies_are_identified() {
        assert_eq!(names(Lang::Js, "var type = 'ssh-rsa';"), ["RSA"]);
        assert_eq!(names(Lang::Js, "var e = (p === '') ? 'none' : 'aes256-cbc';"), ["AES-256-CBC"]);
        assert_eq!(names(Lang::Rust, "    tls13::TLS13_AES_256_GCM_SHA384,"), ["AES-256-GCM"]);
        let mut v = names(Lang::Rust, "    tls12::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,");
        v.sort();
        assert_eq!(v, ["ChaCha20-Poly1305", "ECDH", "RSA"]);
        assert_eq!(names(Lang::Rust, "    &PKCS_ECDSA_P384_SHA384,"), ["ECDSA-P384"]);
        assert_eq!(names(Lang::Rust, "    webpki_algs::ED25519,"), ["Ed25519"]);
        assert_eq!(names(Lang::Python, r#"if obj.get("kty") != "RSA":"#), ["RSA"]);
        assert_eq!(names(Lang::Js, r#"authParams.set("code_challenge_method", "S256")"#), ["SHA-256"]);
        assert_eq!(names(Lang::Jvm, r#"private static final String SHA_384_JCA_ALG = "SHA-384";"#), ["SHA-384"]);
        assert_eq!(names(Lang::Jvm, r#"static final String A = "RSA/ECB/OAEPWithSHA-512AndMGF1Padding";"#), ["RSA"]);
    }

    #[test]
    fn identifiers_inside_longer_strings_or_names_are_not_uses() {
        for (lang, src) in [
            (Lang::Js, r#"throw new Error("HS256 is not allowed");"#),
            (Lang::Js, r#"const msg = "unsupported alg RS256";"#),
            (Lang::Python, r#"raise InvalidKeyError("Expecting ES256 or ES384 keys")"#),
            (Lang::Js, r#"const id = "A128KW-legacy";"#),
            (Lang::Js, "const HS256X = 1;"),
            (Lang::Js, "  HS256X: 1,"),
            (Lang::Rust, "    tls13::TLS13_AES_256_GCM_SHA384_INTERNAL,"),
            (Lang::Js, "const ssh = 'ssh-rsa-cert';"),
            (Lang::Js, r#"if (kty === "EC") {}"#),
            (Lang::Js, r#"const curve = "P-256";"#),
            // A key-descriptor table lists key types; it is not a comparison.
            (Lang::Js, r#"  kty: ["RSA"],"#),
        ] {
            assert!(names(lang, src).is_empty(), "{src}: {:?}", names(lang, src));
        }
    }

    #[test]
    fn comments_never_match() {
        for (lang, src) in [
            (Lang::Js, r#"// "HS256" is the default"#),
            (Lang::Python, r#"# "RS256" only"#),
            (Lang::Rust, "/// tls13::TLS13_AES_256_GCM_SHA384"),
        ] {
            assert!(names(lang, src).is_empty(), "{src}");
        }
    }

    #[cfg(feature = "ast")]
    #[test]
    fn with_syntax_literals_match_but_comments_and_docstrings_do_not() {
        use crate::ast::Grammar;
        let src =
            "const a = \"HS256\";\nconst b = 1; // \"RS256\"\n/* \"ES384\" */\nconst c = 'PS512';\nconst d = `see { alg: \"ES256\" }`;\n";
        assert_eq!(names_ast(Grammar::JavaScript, Lang::Js, src), ["HMAC-SHA-256", "RSA"]);
        let py = "def f():\n    \"\"\"Uses \"RS256\".\"\"\"\n    x = 1  # \"ES256\"\n    return \"HS512\"\n";
        assert_eq!(names_ast(Grammar::Python, Lang::Python, py), ["HMAC-SHA-512"]);
        let py = "if key.startswith(b\"ssh-rsa\"):\n    pass\nmsg = f\"use 'RS256' here\"\n";
        assert_eq!(names_ast(Grammar::Python, Lang::Python, py), ["RSA"]);
        let py = "jwk = {\n    \"kty\": \"RSA\",\n}\nif obj.get(\"kty\") != \"RSA\":\n    pass\n";
        assert_eq!(names_ast(Grammar::Python, Lang::Python, py), ["RSA", "RSA"]);
        let ts = "authParams.set(\"code_challenge_method\", \"S256\");\n";
        assert_eq!(names_ast(Grammar::TypeScript, Lang::Js, ts), ["SHA-256"]);
    }
}
