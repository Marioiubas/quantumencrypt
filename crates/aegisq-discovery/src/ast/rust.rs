//! Rust (tree-sitter-rust).
//!
//! Enabled for `.rs` files. Calls are call expressions: path calls
//! (`RsaPrivateKey::new(…)`), method calls (`ctx.set_groups_list(…)`) and
//! the receivers of method chains (`Rsa::generate(BITS)\n    .unwrap()` is
//! one logical line, with `BITS` resolved). Macro invocations
//! (`vec![…]`, `println!(…)`) are token trees to the grammar: their string
//! literals and comments are still inert, but calls inside them keep line
//! rules and their identifiers are not resolved.
//!
//! What is inert: string, byte-string and C-string literals (`"…"`, `b"…"`,
//! `c"…"`), raw strings (`r#"…"#`), character literals and comments,
//! including doc comments and nested block comments.
//!
//! Constants: `const` and `static` items and immutable `let` bindings whose
//! value is an integer or a plain (not raw) string literal. An argument cast
//! with `as` (`BITS as u32`) resolves like the bare name. A name is never
//! resolved if it is also a `static mut` or `let mut`, assigned (`=`, `+=`,
//! …), borrowed mutably (`&mut x`), destructured, imported or renamed by a
//! `use`, a function, closure or const-generic parameter, or bound by a
//! `for`, `if let`, `while let` or `match` pattern (including a struct
//! pattern's shorthand field) anywhere in the file.
//! `Self::BITS` and other paths are not resolved.
//!
//! What a macro of another crate or of the project does with a name it is given
//! (`my_log!("{}", BITS)`) cannot be read here: it could define it again. The
//! size of a call that uses the name is then not known, but a weak one is
//! reported as well, with low confidence and a note, because most macros only
//! read what they are given. A name that the macro's tokens bind is never
//! resolved.
//!
//! The rules below run before the shared Rust rules in [`crate::source`]
//! (`rs.rsa`, `rs.ecdsa`, `rs.mlkem`, …), which stay as they are. They add
//! the `openssl` crate (`Rsa::generate(bits)`, `Nid` curves, `PKey`
//! generators, `MessageDigest`, `Cipher`, `Dsa`, `Dh`, groups lists),
//! ring and aws-lc-rs constants (signature, agreement, AEAD, digest and HMAC
//! algorithms, `KeySize::Rsa*`, `ML_KEM_*`, `ML_DSA_*`), rustls
//! (`kx_group::*`, `NamedGroup::*`, `SignatureScheme::*`), RustCrypto use
//! lists (`use p256::{ecdh::…}`), `Hmac<Sha1>`, the `rsa` crate's
//! `new_with_exp`, PKCS #1 v1.5 encryption and signing keys, and the ml-kem
//! parameter-set types and pqcrypto crates.

use super::Syntax;
#[cfg(feature = "ast")]
use super::{engine::named_children, Bindings, Ctx, Scope};
use crate::source::{arg, closed, rule, Algo, Lang, Rule};
use aegisq_core::algorithm::{self as alg, Algorithm};
use aegisq_core::Confidence::{High as H, Medium as M};
use aegisq_core::Usage::{Authentication as AUTH, DataEncryption as ENC, Integrity as INT, KeyEstablishment as KEX, Unknown as UNK};
#[cfg(feature = "ast")]
use tree_sitter::{Language, Node};

pub(super) struct Rust;
pub(super) static RUST: Rust = Rust;

const RS: &[Lang] = &[Lang::Rust];

fn rsa_unknown() -> Algorithm {
    alg::rsa(None)
}
fn dh_unknown() -> Algorithm {
    alg::dh(None)
}
fn ecdsa_k1() -> Algorithm {
    alg::ecdsa(Some("secp256k1"))
}
fn ecdh_k1() -> Algorithm {
    alg::ecdh(Some("secp256k1"))
}

/// Rust rules that run before the shared ones in [`crate::source`]: on a
/// given line, the first rule to report an algorithm family wins, so these
/// are the more specific forms. In a rendered call a match must start in the
/// callee (or in a call it is chained on), so rules that read an argument
/// start at the function name.
static RULES: &[Rule] = &[
    // ---- rsa crate -----------------------------------------------------------
    rule!("rs.rsa.keygen.exp", RS, concat!(r"\bRsaPrivateKey::new_with_exp\(", arg!(), r"\s*(?P<bits>\d{3,5})\b"), Algo::RsaBits, UNK, H),
    rule!(
        "rs.rsa.pkcs1v15.encrypt",
        RS,
        r"\bPkcs1v15Encrypt\b",
        Algo::Fixed(rsa_unknown),
        KEX,
        H,
        "RSA encryption with PKCS #1 v1.5 padding"
    ),
    rule!("rs.rsa.signing", RS, r"\b(?:pkcs1v15|pss)::(?:Blinded)?(?:SigningKey|VerifyingKey)\b", Algo::Fixed(rsa_unknown), AUTH, H),
    // ---- openssl crate ---------------------------------------------------------
    rule!("rs.openssl.rsa.bits", RS, r"\bRsa::generate(?:_with_e)?\(\s*(?P<bits>\d{3,5})\b", Algo::RsaBits, UNK, H),
    rule!("rs.openssl.rsa", RS, r"\bRsa::generate(?:_with_e)?\(", Algo::Fixed(rsa_unknown), UNK, H),
    rule!("rs.openssl.dsa", RS, r"\bDsa::generate\(", Algo::Fixed(|| alg::dsa(None)), AUTH, H),
    rule!("rs.openssl.dh", RS, r"\bDh::(?:get_\d+_\d+|generate_params|from_pqg|params_from_pem)\(", Algo::Fixed(dh_unknown), KEX, H),
    rule!("rs.openssl.nid.curve", RS, r"\bNid::(?P<alg>X9_62_PRIME256V1|SECP224R1|SECP256K1|SECP384R1|SECP521R1)\b", Algo::EcCurve, UNK, H),
    rule!("rs.openssl.nid.pkey", RS, r"\bNid::(?P<alg>ED25519|ED448|X25519|X448)\b", Algo::Capture, UNK, H),
    rule!("rs.openssl.pkey", RS, r"\bPKey::generate_(?P<alg>ed25519|ed448|x25519|x448)\(", Algo::Capture, UNK, H),
    rule!(
        "rs.openssl.md",
        RS,
        r"\bMessageDigest::(?P<alg>md5|sha1|sha224|sha256|sha384|sha512|sha3_224|sha3_256|sha3_384|sha3_512)\(",
        Algo::Capture,
        INT,
        H
    ),
    rule!("rs.openssl.sha", RS, r"\bsha::(?P<alg>sha1|sha224|sha256|sha384|sha512)\(", Algo::Capture, INT, H),
    rule!(
        "rs.openssl.cipher",
        RS,
        r"\bCipher::(?P<alg>aes_(?:128|192|256)_(?:gcm|cbc|ecb|ctr|ccm|ofb|xts|cfb1|cfb8|cfb128)|des_ede3(?:_cbc|_ecb|_cfb64|_ofb)?|des_(?:cbc|ecb)|rc4|bf_(?:cbc|ecb)|chacha20_poly1305)\(\)",
        Algo::Capture,
        ENC,
        H
    ),
    rule!("rs.openssl.groups", RS, r#"\bset_(?:groups|curves)_list\(\s*"(?P<list>[^"]+)""#, Algo::GroupList, KEX, H),
    // ---- ring and aws-lc-rs ----------------------------------------------------
    // Signature algorithms (`signature::RSA_PKCS1_2048_8192_SHA256`), also as
    // rustls `SignatureScheme` variants (`RSA_PKCS1_SHA1`, `ECDSA_NISTP256_SHA256`).
    rule!(
        "rs.ring.rsa",
        RS,
        r"\bRSA_(?:PKCS1|PSS)_(?:\d+_\d+_)?(?P<alg>SHA1|SHA256|SHA384|SHA512)",
        Algo::Template("{alg}withRSA"),
        AUTH,
        H
    ),
    rule!("rs.ring.ecdsa", RS, r"\bECDSA_(?:NIST)?(?P<alg>P256|P384|P521)_SHA", Algo::Template("ecdsa-{alg}"), AUTH, H),
    rule!(
        "rs.ring.eddsa",
        RS,
        r"\b(?:signature|SignatureScheme)::(?P<alg>ED25519|ED448)\b|\b(?P<alg2>Ed25519)KeyPair\b",
        Algo::Capture,
        AUTH,
        H
    ),
    rule!("rs.ring.agreement", RS, r"\bagreement::(?P<alg>X25519|ECDH_P256|ECDH_P384|ECDH_P521)\b", Algo::Capture, KEX, H),
    rule!("rs.ring.aead", RS, r"\b(?P<alg>AES_(?:128|192|256)_GCM(?:_SIV)?|CHACHA20_POLY1305)\b", Algo::Capture, ENC, H),
    rule!(
        "rs.ring.digest",
        RS,
        r"\b(?P<alg>SHA1_FOR_LEGACY_USE_ONLY)\b|\bdigest::(?P<alg2>SHA224|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)\b",
        Algo::Capture,
        INT,
        H
    ),
    rule!(
        "rs.ring.hmac",
        RS,
        r"\b(?P<alg>HMAC_SHA1_FOR_LEGACY_USE_ONLY|HMAC_SHA224|HMAC_SHA256|HMAC_SHA384|HMAC_SHA512)\b",
        Algo::Capture,
        INT,
        H
    ),
    rule!("rs.awslc.rsa.keysize", RS, r"\bKeySize::Rsa(?P<bits>\d{4})\b", Algo::RsaBits, UNK, H),
    rule!("rs.awslc.mlkem", RS, r"\b(?P<alg>ML_KEM_(?:512|768|1024))\b", Algo::Capture, KEX, H),
    rule!("rs.awslc.mldsa", RS, r"\b(?P<alg>ML_?DSA_(?:44|65|87))(?:_SIGNING)?\b", Algo::Capture, AUTH, H),
    // ---- rustls -----------------------------------------------------------------
    rule!(
        "rs.rustls.kx_group",
        RS,
        r"\b(?:kx_group|rustls_post_quantum)::(?P<alg>X25519MLKEM768|SECP256R1MLKEM768|MLKEM768|MLKEM1024|X25519|SECP256R1|SECP384R1)\b",
        Algo::Capture,
        KEX,
        H
    ),
    rule!(
        "rs.rustls.named_group",
        RS,
        r"\bNamedGroup::(?P<alg>X25519MLKEM768|secp256r1MLKEM768|MLKEM512|MLKEM768|MLKEM1024|X25519|X448|secp256r1|secp384r1|secp521r1|FFDHE\d{4})\b",
        Algo::Capture,
        KEX,
        H
    ),
    // ---- RustCrypto -----------------------------------------------------------
    rule!("rs.ecdsa.use_list", RS, r"\b(?P<alg>p256|p384|p521)::\{[^;]*?\becdsa\b", Algo::Template("ecdsa-{alg}"), AUTH, H),
    rule!("rs.ecdh.use_list", RS, r"\b(?P<alg>p256|p384|p521)::\{[^;]*?\becdh\b", Algo::Template("ecdh-{alg}"), KEX, H),
    rule!("rs.k256.use_list", RS, r"\bk256::\{[^;]*?\becdsa\b", Algo::Fixed(ecdsa_k1), AUTH, H),
    rule!("rs.k256.ecdh", RS, r"\bk256::(?:ecdh\b|\{[^;]*?\becdh\b)", Algo::Fixed(ecdh_k1), KEX, H),
    rule!("rs.ec.key", RS, r"\b(?P<alg>p256|p384|p521|k256)::(?:SecretKey|PublicKey|NonZeroScalar)\b", Algo::EcCurve, UNK, M),
    rule!(
        "rs.hmac",
        RS,
        r"\bHmac(?:::)?<\s*(?:\w+::)*(?P<alg>Sha1|Sha224|Sha256|Sha384|Sha512|Md5)\s*>",
        Algo::Template("hmac-{alg}"),
        INT,
        H
    ),
    // ---- ml-kem, ml-dsa and pqcrypto -------------------------------------------
    rule!("rs.mlkem.params", RS, r"\b(?P<alg>MlKem(?:512|768|1024))Params\b", Algo::Capture, KEX, H),
    rule!(
        "rs.pqcrypto.kem",
        RS,
        r"\bpqcrypto_(?:mlkem|kyber)::(?P<alg>mlkem(?:512|768|1024)|kyber(?:512|768|1024))\b",
        Algo::Capture,
        KEX,
        H
    ),
    rule!("rs.pqcrypto.sig", RS, r"\bpqcrypto_(?:mldsa|dilithium)::(?P<alg>mldsa(?:44|65|87)|dilithium[235])\b", Algo::Capture, AUTH, H),
];

impl Syntax for Rust {
    fn enabled(&self) -> bool {
        true
    }

    #[cfg(feature = "ast")]
    fn language(&self) -> Language {
        tree_sitter_rust::LANGUAGE.into()
    }

    fn is_call(&self, kind: &str) -> bool {
        kind == "call_expression"
    }

    /// A module sees only what it takes in with `use super::*`.
    #[cfg(feature = "ast")]
    fn scope<'t>(&self, cx: &Ctx<'_>, n: Node<'t>) -> Option<(Node<'t>, Scope)> {
        match n.kind() {
            "function_item" => Some((n, Scope::Function)),
            "block" | "closure_expression" | "match_arm" => Some((n, Scope::Sequence)),
            "impl_item" | "trait_item" => Some((n, Scope::Members)),
            "mod_item" => {
                let body = n.child_by_field_name("body")?;
                let globs: Vec<&str> = named_children(body)
                    .into_iter()
                    .filter(|c| c.kind() == "use_declaration")
                    .map(|c| cx.text(c))
                    .filter(|u| u.contains('*'))
                    .collect();
                let outer = !globs.is_empty() && globs.iter().all(|u| u.trim_end_matches([';', ' ']).ends_with("use super::*"));
                Some((n, if outer { Scope::Block } else { Scope::Module }))
            }
            _ => None,
        }
    }

    fn plain_name<'a>(&self, text: &'a str) -> &'a str {
        text.strip_prefix("r#").unwrap_or(text)
    }

    fn is_argument_list(&self, kind: &str) -> bool {
        kind == "arguments"
    }

    fn is_string(&self, kind: &str) -> bool {
        matches!(kind, "string_literal" | "raw_string_literal" | "char_literal")
    }

    fn is_comment(&self, kind: &str) -> bool {
        matches!(kind, "line_comment" | "block_comment")
    }

    fn is_integer(&self, kind: &str) -> bool {
        kind == "integer_literal"
    }

    /// Plain, byte and C strings; raw strings are inert but never bound.
    fn is_bindable_string(&self, kind: &str) -> bool {
        kind == "string_literal"
    }

    /// `BITS as u32` passed as an argument resolves like `BITS`.
    #[cfg(feature = "ast")]
    fn named_argument_value<'t>(&self, arg: Node<'t>) -> Option<Node<'t>> {
        (arg.kind() == "type_cast_expression").then(|| arg.child_by_field_name("value")).flatten()
    }

    /// `seen[BITS] = 1` and `cfg.bits = 1` bind no name of the file.
    #[cfg(feature = "ast")]
    fn place<'t>(&self, n: Node<'t>) -> Option<Option<Node<'t>>> {
        matches!(n.kind(), "index_expression" | "field_expression" | "call_expression" | "macro_invocation").then_some(None)
    }

    #[cfg(feature = "ast")]
    fn collect_bindings(&self, cx: &Ctx<'_>, n: Node<'_>, b: &mut Bindings) {
        let field = |f: &str| n.child_by_field_name(f);
        match n.kind() {
            // An item is seen in all of its block, before it as well.
            "const_item" => {
                if let Some(name) = field("name") {
                    b.seen_early(name.start_byte());
                    cx.bind_or_poison(b, name, field("value"));
                }
            }
            "static_item" => {
                if let Some(name) = field("name") {
                    b.seen_early(name.start_byte());
                    let value = if has_mut(n) { None } else { field("value") };
                    cx.bind_or_poison(b, name, value);
                }
            }
            "let_declaration" => match field("pattern") {
                Some(p) if p.kind() == "identifier" => cx.bind_or_poison(b, p, if has_mut(n) { None } else { field("value") }),
                Some(p) => cx.poison_identifiers(p, b),
                None => {}
            },
            "parameter" | "for_expression" | "let_condition" => {
                if let Some(p) = field("pattern") {
                    cx.poison_identifiers(p, b);
                }
            }
            // `|bits| …`: bare patterns and typed parameters.
            "closure_parameters" => {
                for p in named_children(n) {
                    cx.poison_identifiers(if p.kind() == "parameter" { p.child_by_field_name("pattern").unwrap_or(p) } else { p }, b);
                }
            }
            "use_declaration" => cx.poison_identifiers(n, b),
            // What a macro does with a name it is given is not known. It is most
            // likely read (`my_log!("{}", BITS)`), unless its tokens bind it
            // (`cfg_if!`).
            "macro_invocation" if !field("macro").is_some_and(|m| only_reads(cx.text(m))) => {
                for tokens in named_children(n).into_iter().filter(|c| c.kind() == "token_tree") {
                    in_macro(cx, tokens, b);
                }
            }
            "function_item" => {
                if let Some(name) = field("name") {
                    b.define(cx.name(name));
                }
            }
            "const_parameter" => {
                if let Some(name) = field("name") {
                    b.poison(cx.name(name));
                }
            }
            // The pattern of a match arm, not its guard.
            "match_pattern" => {
                let guard = field("condition");
                for p in named_children(n).into_iter().filter(|c| Some(*c) != guard) {
                    cx.poison_identifiers(p, b);
                }
            }
            "assignment_expression" | "compound_assignment_expr" => {
                if let Some(left) = field("left") {
                    cx.poison_targets(left, b);
                }
            }
            // `Cfg { bits }` in a pattern binds `bits`.
            "field_pattern" => {
                if let Some(name) = named_children(n).into_iter().find(|c| c.kind() == "shorthand_field_identifier") {
                    b.poison(cx.name(name));
                }
            }
            "reference_expression" if has_mut(n) => {
                // Of `&mut &mut x`, the inner one is read on its own.
                if let Some(v) = field("value").filter(|v| v.kind() != "reference_expression") {
                    cx.poison_targets(v, b);
                }
            }
            _ => {}
        }
    }

    fn rules(&self) -> &'static [Rule] {
        RULES
    }
}

/// The names in the `tokens` of a macro that is not known: poisoned where they
/// are bound by the look of them (`const BITS`, `bits = 1`, `bits: u32`,
/// `|bits|`, `bits =>`), else in doubt.
#[cfg(feature = "ast")]
fn in_macro(cx: &Ctx<'_>, tokens: Node<'_>, b: &mut Bindings) {
    let whole = cx.text(tokens);
    let mut stack = vec![tokens];
    while let Some(n) = stack.pop() {
        if n.kind() != "identifier" {
            stack.extend(named_children(n));
            continue;
        }
        let (from, to) = (n.start_byte() - tokens.start_byte(), n.end_byte() - tokens.start_byte());
        let before = whole.get(..from).unwrap_or("").trim_end();
        let after = whole.get(to..).unwrap_or("").trim_start();
        let word = before.rfind(|c: char| !c.is_alphanumeric() && c != '_').map_or(before, |i| &before[i + 1..]);
        let keyword = matches!(word, "const" | "static" | "let" | "mut" | "ref" | "fn" | "for" | "type" | "struct" | "enum" | "mod" | "as");
        let bound = after.starts_with('=') && !after.starts_with("==")
            || after.starts_with(':') && !after.starts_with("::")
            || after.starts_with('|') && !after.starts_with("||")
            || ["+=", "-=", "*=", "/=", "%=", "&=", "^=", "<<=", ">>="].iter().any(|op| after.starts_with(op));
        if keyword || bound {
            b.poison(cx.name(n));
        } else {
            b.doubt(cx.name(n));
        }
    }
}

/// Whether macro `name` is one of the standard library, `log`, `tracing` or
/// `anyhow` that only read their arguments.
#[cfg(feature = "ast")]
fn only_reads(name: &str) -> bool {
    matches!(
        name.rsplit("::").next().unwrap_or(name).trim(),
        "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "format"
            | "format_args"
            | "write"
            | "writeln"
            | "panic"
            | "dbg"
            | "vec"
            | "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "matches"
            | "todo"
            | "unimplemented"
            | "unreachable"
            | "concat"
            | "stringify"
            | "trace"
            | "debug"
            | "info"
            | "warn"
            | "error"
            | "log"
            | "anyhow"
            | "bail"
            | "ensure"
            | "try"
            | "json"
    )
}

/// Whether `n` has a `mut` of its own (`static mut`, `let mut`, `&mut`).
#[cfg(feature = "ast")]
fn has_mut(n: Node<'_>) -> bool {
    let mut c = n.walk();
    let found = n.children(&mut c).any(|ch| ch.kind() == "mutable_specifier");
    found
}

#[cfg(all(test, feature = "ast"))]
mod tests {
    use super::super::{analyze, Grammar};

    fn calls(src: &str) -> Vec<(usize, String)> {
        analyze(Grammar::Rust, src).unwrap().calls.into_iter().flat_map(|(l, v)| v.into_iter().map(move |c| (l, c.text))).collect()
    }

    #[test]
    fn consts_statics_and_lets_resolve_in_calls() {
        let src = "const BITS: usize = 1024;\nstatic GROUPS: &str = \"X25519:P-256\";\nfn f() {\n    let size = 3072;\n    let k = RsaPrivateKey::new(&mut rng, BITS)?;\n    ctx.set_groups_list(\n        GROUPS,\n    );\n    let r = Rsa::generate(size as u32);\n}\n";
        assert_eq!(
            calls(src),
            vec![
                (4, "RsaPrivateKey::new(&mut rng, 1024)".to_string()),
                (5, "ctx.set_groups_list( \"X25519:P-256\", )".to_string()),
                (8, "Rsa::generate(3072 as u32)".to_string()),
            ]
        );
    }

    /// The receiver of a method chain split over lines is part of the
    /// chain's logical line, with its own arguments resolved.
    #[test]
    fn method_chains_resolve_the_receivers_arguments() {
        let src = "const BITS: u32 = 2048;\nfn f() {\n    let k = Rsa::generate(BITS)\n        .unwrap();\n}\n";
        assert_eq!(calls(src), vec![(2, "Rsa::generate(2048).unwrap()".to_string()), (2, "Rsa::generate(2048)".to_string())]);
    }

    #[test]
    fn names_that_change_are_not_resolved() {
        let cases = [
            // Bound twice to different values (shadowing counts).
            "const B: usize = 1024; fn f() { let B = 2048; RsaPrivateKey::new(r, B); }",
            // `static mut`, `let mut`, assignment, compound assignment, `&mut`.
            "static mut B: usize = 1024; fn f() { RsaPrivateKey::new(r, B); }",
            "fn f() { let mut b = 1024; RsaPrivateKey::new(r, b); }",
            "fn f() { let b; b = 1024; RsaPrivateKey::new(r, b); }",
            "const B: usize = 1024; fn f() { B += 1; RsaPrivateKey::new(r, B); }",
            "fn f() { let b = 1024; g(&mut b); RsaPrivateKey::new(r, b); }",
            // A function, closure or const-generic parameter.
            "const b: usize = 1024; fn f(b: usize) { RsaPrivateKey::new(r, b); }",
            "const b: usize = 1024; fn f() { let g = |b| RsaPrivateKey::new(r, b); }",
            "const b: usize = 1024; fn f() { let g = |b: usize| RsaPrivateKey::new(r, b); }",
            "const b: usize = 1024; fn f<const b: usize>() { RsaPrivateKey::new(r, b); }",
            // Loop, `if let`, `while let` and match-arm bindings.
            "const b: usize = 1024; fn f() { for b in xs { RsaPrivateKey::new(r, b); } }",
            "const b: usize = 1024; fn f() { if let Some(b) = x { RsaPrivateKey::new(r, b); } }",
            "const b: usize = 1024; fn f() { while let Some(b) = it.next() { RsaPrivateKey::new(r, b); } }",
            "const b: usize = 1024; fn f() { match x { Some(b) => RsaPrivateKey::new(r, b), _ => todo!() } }",
            // Destructured, imported, renamed.
            "fn f() { let (b, c) = (1024, 1); RsaPrivateKey::new(r, b); }",
            "const b: usize = 1024; fn f(c: Cfg) { let Cfg { b } = c; RsaPrivateKey::new(r, b); }",
            "const b: usize = 1024; fn f(Cfg { b, .. }: Cfg) { RsaPrivateKey::new(r, b); }",
            "const B: usize = 1024; use other::B; fn f() { RsaPrivateKey::new(r, B); }",
            "const B: usize = 1024; use other::C as B; fn f() { RsaPrivateKey::new(r, B); }",
            // Not a literal: an expression, a path, a raw string.
            "const B: usize = 512 * 2; fn f() { RsaPrivateKey::new(r, B); }",
            "const B: usize = consts::BITS; fn f() { RsaPrivateKey::new(r, B); }",
            "const G: &str = r\"X25519\"; fn f() { ctx.set_groups_list(G); }",
            // A path to a constant is not resolved.
            "impl K { const B: usize = 1024; fn f() { RsaPrivateKey::new(r, Self::B); } }",
        ];
        for src in cases {
            assert!(calls(src).is_empty(), "{src}: {:?}", calls(src));
        }
    }

    /// A match guard is not a pattern: names it uses stay resolvable.
    #[test]
    fn match_guards_do_not_poison() {
        let src = "const B: usize = 1024; fn f() { match x { n if n > B => {} _ => {} } RsaPrivateKey::new(r, B); }";
        assert_eq!(calls(src), vec![(0, "RsaPrivateKey::new(r, 1024)".to_string())]);
    }

    #[test]
    fn strings_raw_strings_chars_and_comments_are_inert() {
        let src = "const A: &str = \"Rsa::generate(512)\";\nconst B: &[u8] = b\"MessageDigest::md5()\";\nconst C: &str = r#\"\n  Dsa::generate(1024)\n\"#;\nconst D: char = 'x'; // Nid::SECP256K1\n/* outer /* Cipher::rc4() */ still a comment: PKey::generate_ed25519() */\n/// Doc: kx_group::X25519\nfn f() { println!(\"agreement::X25519 {}\", Rsa::generate(2048)); }\n";
        let a = analyze(Grammar::Rust, src).unwrap();
        for inert in [
            "Rsa::generate(512)",
            "MessageDigest::md5",
            "Dsa::generate",
            "'x'",
            "Nid::SECP256K1",
            "Cipher::rc4",
            "PKey::generate_ed25519",
            "kx_group::X25519",
            "agreement::X25519",
        ] {
            assert!(a.is_inert(src.find(inert).unwrap()), "{inert}");
        }
        assert!(!a.is_inert(src.find("Rsa::generate(2048)").unwrap()));
    }

    /// A resolved string in a chained call's receiver is a string range of
    /// the rendered line, whatever its prefix, so no match starts in it.
    #[test]
    fn resolved_strings_stay_strings_in_the_rendered_line() {
        let src = "const S: &[u8] = b\"Rsa::generate(512)\";\nfn f() {\n    wrap(S)\n        .finish();\n}\n";
        let a = analyze(Grammar::Rust, src).unwrap();
        let c = &a.calls[&2][0];
        assert_eq!(c.text, "wrap(b\"Rsa::generate(512)\").finish()");
        let at = c.text.find("Rsa::").unwrap();
        assert!(at < c.callee_end);
        assert!(!c.accepts(at), "{c:?}");
        assert!(names("const S: &[u8] = b\"Rsa::generate(512)\";\nfn f() {\n    wrap(S)\n        .finish();\n}\n", true).is_empty());
    }

    fn names(src: &str, syntax: bool) -> Vec<(usize, String)> {
        let mut stats = crate::ScanStats::default();
        let f = crate::scan_bytes_with("a.rs", src.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, syntax, &mut stats);
        if syntax {
            assert_eq!((stats.syntax_analysed, stats.syntax_fallbacks), (1, 0), "{src}");
        }
        f.into_iter().map(|f| (f.location.line.unwrap_or(0), f.algorithm.map(|a| a.name).unwrap_or_default())).collect()
    }

    #[test]
    fn rules_positive_cases() {
        let cases: &[(&str, &[&str])] = &[
            ("let k = RsaPrivateKey::new_with_exp(&mut rng, 4096, &e)?;", &["RSA-4096"]),
            ("let p = Pkcs1v15Encrypt;", &["RSA"]),
            ("let s = pkcs1v15::SigningKey::<Sha256>::new(k);", &["RSA"]),
            ("let k = Rsa::generate(1024)?;", &["RSA-1024"]),
            ("let k = Rsa::generate_with_e(2048, &e)?;", &["RSA-2048"]),
            ("let k = openssl::rsa::Rsa::generate(bits)?;", &["RSA"]),
            ("let d = Dsa::generate(2048)?;", &["DSA"]),
            ("let d = Dh::get_2048_256()?;", &["FFDH"]),
            ("let g = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;", &["ECDSA-P256"]),
            ("let g = EcGroup::from_curve_name(Nid::SECP384R1)?;", &["ECDSA-P384"]),
            ("let k = PKey::generate_ed25519()?;", &["Ed25519"]),
            ("let k = PKey::generate_x448()?;", &["X448"]),
            ("let id = Nid::ED25519;", &["Ed25519"]),
            ("let d = hash(MessageDigest::md5(), b)?;", &["MD5"]),
            ("let d = openssl::sha::sha1(b);", &["SHA-1"]),
            ("let c = Cipher::des_ede3_cbc();", &["3DES"]),
            ("let c = Cipher::aes_128_ecb();", &["AES-128-ECB"]),
            ("let c = Cipher::rc4();", &["RC4"]),
            ("ctx.set_groups_list(\"X25519MLKEM768:X25519\")?;", &["X25519MLKEM768", "X25519"]),
            ("let a = &signature::RSA_PKCS1_2048_8192_SHA256;", &["RSA"]),
            ("let a = &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY;", &["RSA", "SHA-1"]),
            ("let a = &signature::RSA_PSS_SHA512;", &["RSA"]),
            ("let a = &signature::ECDSA_P384_SHA384_FIXED_SIGNING;", &["ECDSA-P384"]),
            ("let s = SignatureScheme::ED25519;", &["Ed25519"]),
            ("let s = SignatureScheme::ED448;", &["Ed448"]),
            ("let k = Ed25519KeyPair::generate_pkcs8(&rng)?;", &["Ed25519"]),
            ("let a = &agreement::ECDH_P521;", &["ECDH-P521"]),
            ("let a = &aead::AES_256_GCM;", &["AES-256-GCM"]),
            ("let d = digest::digest(&digest::SHA256, b);", &["SHA-256"]),
            ("let k = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, s);", &["HMAC-SHA-1"]),
            ("let k = RsaKeyPair::generate(KeySize::Rsa3072)?;", &["RSA-3072"]),
            ("let k = DecapsulationKey::generate(&kem::ML_KEM_1024)?;", &["ML-KEM-1024"]),
            ("let k = PqdsaKeyPair::generate(&unstable::signature::ML_DSA_87_SIGNING)?;", &["ML-DSA-87"]),
            ("let s = SignatureScheme::ML_DSA_44;", &["ML-DSA-44"]),
            ("let g = rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768;", &["SecP256r1MLKEM768"]),
            ("let g = kx_group::MLKEM1024;", &["ML-KEM-1024"]),
            ("let g = rustls_post_quantum::X25519MLKEM768;", &["X25519MLKEM768"]),
            ("let g = NamedGroup::FFDHE2048;", &["FFDH-2048"]),
            ("let g = NamedGroup::secp521r1;", &["ECDH-P521"]),
            ("use p384::{ecdsa::{SigningKey, Signature}, SecretKey};", &["ECDSA-P384"]),
            ("use k256::{ecdsa::SigningKey, elliptic_curve};", &["ECDSA-secp256k1"]),
            ("use k256::ecdh::EphemeralSecret;", &["ECDH-secp256k1"]),
            ("let k = p521::SecretKey::random(&mut rng);", &["ECDSA-P521"]),
            ("type Mac = Hmac<sha2::Sha256>;", &["HMAC-SHA-256"]),
            ("let d = md5::compute(b);", &["MD5"]),
            ("type P = MlKem512Params;", &["ML-KEM-512"]),
            ("let (pk, sk) = pqcrypto_kyber::kyber1024::keypair();", &["Kyber1024"]),
            ("let (pk, sk) = pqcrypto_dilithium::dilithium2::keypair();", &["Dilithium2"]),
            ("let (pk, sk) = pqcrypto_mldsa::mldsa87::keypair();", &["ML-DSA-87"]),
        ];
        for (src, want) in cases {
            for syntax in [true, false] {
                let got: Vec<String> = names(src, syntax).into_iter().map(|(_, n)| n).collect();
                assert_eq!(got, *want, "{src} (syntax {syntax})");
            }
        }
    }

    #[test]
    fn rules_negative_cases() {
        // Names in strings, byte strings, raw strings, macro string arguments
        // and comments: line rules report them, syntax analysis does not.
        let cases = [
            "let s = \"Rsa::generate(1024)\";",
            "let s = b\"MessageDigest::sha1()\";",
            "let s = r##\"kx_group::X25519MLKEM768\"##;",
            "assert_eq!(names(\"let k = RsaPrivateKey::new(&mut rng, 2048)?;\"), [\"RSA-2048\"]);",
            "let x = 1; // EcGroup::from_curve_name(Nid::SECP256K1)",
            "let x = 1; /* agreement::X25519 */",
        ];
        for src in cases {
            assert!(names(src, true).is_empty(), "{src}: {:?}", names(src, true));
            assert!(!names(src, false).is_empty(), "{src}: line rules should report it");
        }
        // Lookalikes that are not the API.
        for src in
            ["let r = MyRsa::generated(1024);", "let n = Nid::SECP256K1ISH;", "let k = KeySize::Rsa20480;", "let h = Hmac<Sha1Like>;"]
        {
            assert!(names(src, true).is_empty(), "{src}: {:?}", names(src, true));
        }
    }

    /// The 2 MB adversarial inputs of the T5b threat-model row: deep nesting,
    /// random bytes, unclosed brackets, nested block comments and a raw
    /// string with many hashes. Each finishes in under 2 s; when the parse
    /// budget runs out, the file falls back to line rules and is counted.
    #[test]
    fn adversarial_two_megabyte_inputs_finish_in_time() {
        let limit = 2 * 1024 * 1024;
        let depth = 400_000;
        let nested = format!("fn f() {{ RsaPrivateKey::new(r, {}1024{}); }}\n", "g(".repeat(depth), ")".repeat(depth));
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        let random: Vec<u8> = (0..limit)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                // Printable ASCII and newlines, so the file is not skipped as binary.
                match (seed % 97) as u8 {
                    0..=2 => b'\n',
                    b => b' ' + b % 95,
                }
            })
            .collect();
        let brackets = "{(".repeat(limit / 2);
        let comments = "/*".repeat(limit / 2);
        let raw = format!("const S: &str = r{}\"x\";\n", "#".repeat(limit - 64));
        for (what, bytes) in [
            ("nested calls", nested.as_bytes()),
            ("random bytes", &random[..]),
            ("open brackets", brackets.as_bytes()),
            ("nested block comments", comments.as_bytes()),
            ("raw-string hashes", raw.as_bytes()),
        ] {
            assert!(bytes.len() <= limit && bytes.len() > limit / 2, "{what}: {} bytes", bytes.len());
            let mut stats = crate::ScanStats::default();
            let started = std::time::Instant::now();
            let _ = crate::scan_bytes_with("a.rs", bytes, time::OffsetDateTime::UNIX_EPOCH, true, &mut stats);
            let took = started.elapsed();
            assert!(took < std::time::Duration::from_secs(2), "{what}: {took:?}");
            assert_eq!(stats.syntax_analysed + stats.syntax_fallbacks, 1, "{what}");
        }
    }
}
