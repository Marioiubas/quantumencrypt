//! C# (tree-sitter-c-sharp).
//!
//! Calls are invocations (`RSA.Create(…)`) and object creations
//! (`new RSACryptoServiceProvider(…)`). A target-typed `new(…)` is rendered with
//! the type of the variable, field or property it initialises, or that the
//! member around it returns, also as an operand of `?:`, `??` or `switch` and as
//! an element of an array; one that is assigned later, passed as an argument or
//! returned by a lambda has no type here and is not matched. Inert: regular,
//! verbatim (`@"…"`), raw (`"""…"""`) and character literals, comments, and the
//! text of interpolated strings (`$"…"`, `$@"…"`). The holes of an interpolated
//! string (`{SHA1.Create()}`) are code and are scanned.
//!
//! Every argument is wrapped in an `argument` node, named (`keySizeInBits:
//! bits`) or not; its value is what constant propagation may replace, except
//! for `out`, `ref` and `in` arguments, which are never replaced and whose
//! identifiers are never resolved anywhere in the file. A name is bound by a
//! variable declarator (`const` and `static readonly` fields, locals) whose
//! value is an integer or string literal, and poisoned by any assignment,
//! `++`/`--`, parameter (`params` included), `out`/`ref` argument, `ref`
//! expression, address-of, pattern or `foreach` variable, catch variable,
//! query range variable or property of the same name.
//!
//! **Preprocessor.** The text of `#region`, `#error`, `#warning`, `#pragma`,
//! `#nullable` and `#line` is a comment. Code in every branch of an `#if` is
//! scanned, `#if false` included: which branch is compiled is not known here, and
//! the other way round it would be hidden. The compiler does not
//! look for strings and comments in a branch it skips, but the grammar does, so
//! `/*` or `@"` in one can swallow the live code after its `#endif`: a comment
//! or string with an `#endif`, `#else` or `#elif` line in it is not taken for
//! text.
//!
//! The rule table covers System.Security.Cryptography (constructor and
//! named-argument key sizes, named curves, padding modes, legacy
//! implementation classes, HMACs), BouncyCastle's `*Utilities` factories,
//! RSA key-generation parameters and named-curve tables, and the .NET 10
//! ML-KEM and ML-DSA classes (`MLKem`/`MLKemAlgorithm`, `MLDsa`/
//! `MLDsaAlgorithm`, names as in the .NET API reference). The older C# rules
//! (`cs.rsa`, `cs.hash`, …) stay in [`crate::source`].

use super::Syntax;
#[cfg(feature = "ast")]
use super::{engine::named_children, Bindings, Class, Ctx, Scope};
use crate::source::{arg, closed, rule, Algo, Lang, Rule};
use aegisq_core::algorithm::{self as alg, Algorithm};
use aegisq_core::Confidence::{High as H, Medium as M};
use aegisq_core::Usage::{Authentication as AUTH, DataEncryption as ENC, Integrity as INT, KeyEstablishment as KEX, Unknown as UNK};
#[cfg(feature = "ast")]
use tree_sitter::{Language, Node};

/// The class in `type`: not `var`, and `RSACng` of `RSACng?`.
#[cfg(feature = "ast")]
fn plain_type(t: Node<'_>) -> Option<Node<'_>> {
    match t.kind() {
        "implicit_type" => None,
        "nullable_type" => t.child_by_field_name("type").or_else(|| t.named_child(0)),
        _ => Some(t),
    }
}

pub(super) struct CSharp;
pub(super) static CSHARP: CSharp = CSharp;

const CS: &[Lang] = &[Lang::CSharp];

fn rsa_unknown() -> Algorithm {
    alg::rsa(None)
}
fn aes_unknown() -> Algorithm {
    alg::aes(None, None)
}

/// C# rules that run before the shared ones in [`crate::source`]: on a given
/// line, the first rule to report an algorithm family wins, so these are
/// the more specific forms. In a rendered call a match must start in the
/// callee, so rules that read an argument start at the method or type name.
static RULES: &[Rule] = &[
    // ---- System.Security.Cryptography: RSA ----------------------------------
    rule!(
        "cs.rsa.bits.named",
        CS,
        r"\b(?:RSA\.Create|new\s+(?:RSACryptoServiceProvider|RSACng|RSAOpenSsl))\(\s*(?:keySizeInBits|dwKeySize|keySize)\s*:\s*(?P<bits>\d{3,5})\b",
        Algo::RsaBits,
        UNK,
        H
    ),
    rule!("cs.rsa.ctor.bits", CS, r"\bnew\s+(?:RSACng|RSAOpenSsl)\(\s*(?P<bits>\d{3,5})\s*\)", Algo::RsaBits, UNK, H),
    rule!("cs.rsa.csp.bits", CS, r"\bnew\s+RSACryptoServiceProvider\(\s*(?P<bits>\d{3,5})\s*,", Algo::RsaBits, UNK, H),
    rule!("cs.rsa.ctor", CS, r"\bnew\s+(?:RSACng|RSAOpenSsl)\(", Algo::Fixed(rsa_unknown), UNK, H),
    rule!(
        "cs.rsa.padding.pkcs1",
        CS,
        r"\bRSAEncryptionPadding\.Pkcs1\b",
        Algo::Fixed(rsa_unknown),
        KEX,
        H,
        "RSA encryption with PKCS #1 v1.5 padding"
    ),
    rule!("cs.rsa.padding.oaep", CS, r"\bRSAEncryptionPadding\.(?:Oaep\w*|CreateOaep\()", Algo::Fixed(rsa_unknown), KEX, M),
    rule!("cs.rsa.padding.signature", CS, r"\bRSASignaturePadding\.(?:Pkcs1|Pss)\b", Algo::Fixed(rsa_unknown), AUTH, M),
    // ---- Elliptic curves -------------------------------------------------------
    rule!(
        "cs.ecdsa.curve",
        CS,
        r#"\b(?:ECDsa\.Create|new\s+ECDsa(?:Cng|OpenSsl))\(\s*(?:curve\s*:\s*)?ECCurve\.(?:NamedCurves\.(?P<alg>\w+)|CreateFromFriendlyName\(\s*"(?P<alg2>[^"]+)")"#,
        Algo::Template("ecdsa-{alg}"),
        AUTH,
        H
    ),
    rule!(
        "cs.ecdh.curve",
        CS,
        r#"\b(?:ECDiffieHellman\.Create|new\s+ECDiffieHellman(?:Cng|OpenSsl))\(\s*(?:curve\s*:\s*)?ECCurve\.(?:NamedCurves\.(?P<alg>\w+)|CreateFromFriendlyName\(\s*"(?P<alg2>[^"]+)")"#,
        Algo::Template("ecdh-{alg}"),
        KEX,
        H
    ),
    rule!("cs.curve.name", CS, r#"\bECCurve\.CreateFromFriendlyName\(\s*"(?P<alg>[^"]+)""#, Algo::EcCurve, UNK, M),
    rule!("cs.dsa", CS, r"\bDSA\.Create\(|\bnew\s+DSA(?:CryptoServiceProvider|Cng|OpenSsl)\(", Algo::Fixed(|| alg::dsa(None)), AUTH, H),
    // ---- Hashes, MACs and symmetric ciphers ------------------------------------
    rule!("cs.hash.impl", CS, r"\bnew\s+(?P<alg>MD5|SHA1|SHA256|SHA384|SHA512)(?:Managed|Cng)\(", Algo::Capture, INT, H),
    rule!(
        "cs.hmac",
        CS,
        r"\bnew\s+HMAC(?P<alg>MD5|SHA1|SHA256|SHA384|SHA512)\(|\bHMAC(?P<alg2>MD5|SHA1|SHA256|SHA384|SHA512)\.HashData\(",
        Algo::Template("hmac-{alg}"),
        INT,
        H
    ),
    rule!("cs.hash.name", CS, r"\bHashAlgorithmName\.(?P<alg>MD5|SHA1|SHA256|SHA384|SHA512)\b", Algo::Capture, INT, M),
    rule!("cs.symmetric.csp", CS, r"\bnew\s+(?P<alg>TripleDES|DES|RC2)CryptoServiceProvider\(", Algo::Capture, ENC, H),
    rule!(
        "cs.aes.impl",
        CS,
        r"\bnew\s+(?:AesManaged|AesCryptoServiceProvider|AesCng|AesCcm|RijndaelManaged)\(|\bRijndael\.Create\(",
        Algo::Fixed(aes_unknown),
        ENC,
        M
    ),
    rule!("cs.chacha20poly1305", CS, r"\bnew\s+ChaCha20Poly1305\(", Algo::Fixed(alg::chacha20_poly1305), ENC, H),
    // ---- .NET 10 ML-KEM (FIPS 203) and ML-DSA (FIPS 204) -----------------------
    rule!(
        "cs.mlkem.generate",
        CS,
        r"\bMLKem\.(?:GenerateKey|ImportDecapsulationKey|ImportEncapsulationKey|ImportPrivateSeed)\(\s*(?:algorithm\s*:\s*)?MLKemAlgorithm\.(?P<alg>MLKem(?:512|768|1024))\b",
        Algo::Capture,
        KEX,
        H
    ),
    rule!("cs.mlkem.param", CS, r"\bMLKemAlgorithm\.(?P<alg>MLKem(?:512|768|1024))\b", Algo::Capture, KEX, H),
    rule!(
        "cs.mldsa.generate",
        CS,
        r"\bMLDsa\.(?:GenerateKey|ImportMLDsaPrivateKey|ImportMLDsaPublicKey|ImportMLDsaPrivateSeed)\(\s*(?:algorithm\s*:\s*)?MLDsaAlgorithm\.(?P<alg>MLDsa(?:44|65|87))\b",
        Algo::Capture,
        AUTH,
        H
    ),
    rule!("cs.mldsa.param", CS, r"\bMLDsaAlgorithm\.(?P<alg>MLDsa(?:44|65|87))\b", Algo::Capture, AUTH, H),
    // ---- BouncyCastle (Org.BouncyCastle) ----------------------------------------
    rule!(
        "cs.bc.rsa.params",
        CS,
        concat!(r"\bnew\s+RsaKeyGenerationParameters\(", arg!(), arg!(), r"\s*(?P<bits>\d{3,5})\b"),
        Algo::RsaBits,
        UNK,
        H
    ),
    rule!("cs.bc.rsa.params.unsized", CS, r"\bnew\s+RsaKeyGenerationParameters\(", Algo::Fixed(rsa_unknown), UNK, H),
    rule!("cs.bc.rsa.keygen", CS, r"\bnew\s+RsaKeyPairGenerator\(", Algo::Fixed(rsa_unknown), UNK, H),
    rule!("cs.bc.keypairgen", CS, r#"\bGeneratorUtilities\.GetKeyPairGenerator\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, UNK, H),
    rule!("cs.bc.keygen", CS, r#"\bGeneratorUtilities\.GetKeyGenerator\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, ENC, M),
    rule!("cs.bc.cipher", CS, r#"\bCipherUtilities\.GetCipher\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, ENC, H),
    rule!("cs.bc.signer", CS, r#"\bSignerUtilities\.GetSigner\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, AUTH, H),
    rule!("cs.bc.digest", CS, r#"\bDigestUtilities\.GetDigest\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, INT, H),
    rule!("cs.bc.agreement", CS, r#"\bAgreementUtilities\.GetBasicAgreement\(\s*"(?P<alg>[^"]+)""#, Algo::Capture, KEX, H),
    rule!(
        "cs.bc.curve",
        CS,
        r#"\b(?:ECNamedCurveTable|SecNamedCurves|NistNamedCurves|CustomNamedCurves|TeleTrusTNamedCurves)\.GetByName\(\s*"(?P<alg>[^"]+)""#,
        Algo::EcCurve,
        UNK,
        H
    ),
    rule!("cs.bc.ed25519", CS, r"\bnew\s+Ed25519(?:KeyPairGenerator|Signer|ctxSigner|phSigner)\(", Algo::Fixed(alg::ed25519), AUTH, H),
    rule!("cs.bc.x25519", CS, r"\bnew\s+X25519(?:KeyPairGenerator|Agreement)\(", Algo::Fixed(alg::x25519), KEX, H),
];

impl Syntax for CSharp {
    fn enabled(&self) -> bool {
        true
    }

    #[cfg(feature = "ast")]
    fn language(&self) -> Language {
        tree_sitter_c_sharp::LANGUAGE.into()
    }

    fn is_call(&self, kind: &str) -> bool {
        matches!(kind, "invocation_expression" | "object_creation_expression" | "implicit_object_creation_expression")
    }

    /// `new(1024)` has its list without a field name.
    #[cfg(feature = "ast")]
    fn arguments<'t>(&self, n: Node<'t>) -> Option<Node<'t>> {
        let list = || named_children(n).into_iter().find(|c| c.kind() == "argument_list");
        n.child_by_field_name("arguments").or_else(|| (n.kind() == "implicit_object_creation_expression").then(list).flatten())
    }

    #[cfg(feature = "ast")]
    fn created_type<'t>(&self, n: Node<'t>) -> Option<Node<'t>> {
        if n.kind() != "implicit_object_creation_expression" {
            return None;
        }
        // An operand has the type of the expression: `c ? new(1024) : key`.
        let (mut child, mut from) = (n, n.parent()?);
        let mut element = false;
        for _ in 0..super::MAX_SCOPES {
            match from.kind() {
                "conditional_expression" | "parenthesized_expression" | "switch_expression_arm" | "switch_expression" => {}
                "binary_expression" if named_children(from).len() == 2 => {}
                "initializer_expression" => element = true,
                "cast_expression" => return from.child_by_field_name("type").and_then(plain_type),
                _ => break,
            }
            (child, from) = (from, from.parent()?);
        }
        // `=> new(…)`, `return new(…);`: the member around it.
        let returned = matches!(from.kind(), "arrow_expression_clause" | "return_statement");
        let mut declared = None;
        for _ in 0..if returned { super::MAX_SCOPES } else { 2 } {
            match from.kind() {
                "variable_declaration" | "property_declaration" | "local_function_statement" => {
                    declared = from.child_by_field_name("type");
                    break;
                }
                "method_declaration" => {
                    declared = from.child_by_field_name("returns");
                    break;
                }
                "array_creation_expression" if element => {
                    declared = from.child_by_field_name("type");
                    break;
                }
                "lambda_expression" | "anonymous_method_expression" => return None,
                _ => (child, from) = (from, from.parent()?),
            }
        }
        // The size of an array is no part of what it is initialised with.
        let declared = declared.filter(|t| *t != child)?;
        // The elements of an array have its type without the brackets.
        let array = declared.kind() == "array_type";
        if element != array {
            return None;
        }
        plain_type(if array { declared.child_by_field_name("type")? } else { declared })
    }

    #[cfg(feature = "ast")]
    fn class<'a>(&self, cx: &Ctx<'a>, n: Node<'_>) -> Option<Class<'a>> {
        let children = || named_children(n).into_iter();
        let mut open = true;
        let mut bases = Vec::new();
        let name = match n.kind() {
            "class_declaration" | "struct_declaration" | "record_declaration" | "interface_declaration" => {
                open = children().any(|c| c.kind() == "modifier" && cx.text(c) == "partial");
                bases.extend(children().filter(|c| c.kind() == "base_list").flat_map(named_children).map(|t| cx.text(t)));
                n.child_by_field_name("name")
            }
            // `using IDisposable = My.Base;`
            "using_directive" => Some(n.child_by_field_name("name")?),
            _ => return None,
        };
        Some(Class { name: name.map(|x| cx.name(x)), range: n.byte_range(), bases, open })
    }

    /// Interfaces and classes of .NET without constants.
    fn is_plain_base(&self, name: &str) -> bool {
        let name = match name.rsplit_once('.') {
            Some((space, name)) if space == "System" || space.starts_with("System.") => name,
            Some(_) => return false,
            None => name,
        };
        matches!(
            name,
            "object"
                | "Object"
                | "IDisposable"
                | "IAsyncDisposable"
                | "IEquatable"
                | "IComparable"
                | "IComparer"
                | "IEqualityComparer"
                | "IEnumerable"
                | "IEnumerator"
                | "ICloneable"
                | "IFormattable"
                | "ISerializable"
                | "Exception"
                | "Attribute"
        )
    }

    #[cfg(feature = "ast")]
    fn scope<'t>(&self, cx: &Ctx<'_>, n: Node<'t>) -> Option<(Node<'t>, Scope)> {
        match n.kind() {
            // Another part of a partial class can hold the name.
            "class_declaration" | "struct_declaration" | "record_declaration" | "interface_declaration" => {
                let based = |c: Node<'_>| c.kind() == "base_list" || (c.kind() == "modifier" && cx.text(c) == "partial");
                Some((n, Scope::Class { inherits: named_children(n).into_iter().any(based) }))
            }
            "block"
            | "method_declaration"
            | "constructor_declaration"
            | "local_function_statement"
            | "accessor_declaration"
            | "lambda_expression"
            | "anonymous_method_expression"
            | "for_statement"
            | "foreach_statement"
            | "using_statement"
            | "fixed_statement"
            | "switch_section" => Some((n, Scope::Sequence)),
            _ => None,
        }
    }

    fn plain_name<'a>(&self, text: &'a str) -> &'a str {
        text.strip_prefix('@').unwrap_or(text)
    }

    /// A name can hold `\u0041` escapes.
    fn has_escaped_names(&self) -> bool {
        true
    }

    fn is_argument_list(&self, kind: &str) -> bool {
        kind == "argument_list"
    }

    /// Whole literals, and the literal parts of an interpolated string (its
    /// text, escapes, quotes and format clauses), but not the
    /// interpolated string itself: its holes are code.
    fn is_string(&self, kind: &str) -> bool {
        matches!(
            kind,
            "string_literal"
                | "verbatim_string_literal"
                | "raw_string_literal"
                | "character_literal"
                | "string_content"
                | "escape_sequence"
                | "interpolation_start"
                | "interpolation_quote"
                | "interpolation_format_clause"
                | "\""
        )
    }

    /// Comments, and what follows `#region`, `#error` and the like.
    fn is_comment(&self, kind: &str) -> bool {
        matches!(kind, "comment" | "preproc_arg" | "preproc_pragma" | "preproc_nullable" | "preproc_line")
    }

    #[cfg(feature = "ast")]
    fn trusts(&self, cx: &Ctx<'_>, n: Node<'_>) -> bool {
        n.start_position().row == n.end_position().row
            || !n.has_error()
                && !cx.text(n).lines().skip(1).any(|l| {
                    let d = l.trim_start().strip_prefix('#').map(str::trim_start).unwrap_or("");
                    ["endif", "else", "elif"].iter().any(|k| d.starts_with(k))
                })
    }

    /// `m[Bits] = 1` binds nothing; `this.bits = 1` sets a field or property,
    /// which may be bound to a constant.
    #[cfg(feature = "ast")]
    fn place<'t>(&self, n: Node<'t>) -> Option<Option<Node<'t>>> {
        match n.kind() {
            "element_access_expression" | "invocation_expression" => Some(None),
            "member_access_expression" => Some(n.child_by_field_name("name")),
            _ => None,
        }
    }

    fn is_integer(&self, kind: &str) -> bool {
        kind == "integer_literal"
    }

    fn is_bindable_string(&self, kind: &str) -> bool {
        matches!(kind, "string_literal" | "verbatim_string_literal" | "raw_string_literal")
    }

    /// The value of an `argument` node, named or not; `None` for `out`,
    /// `ref` and `in` arguments.
    #[cfg(feature = "ast")]
    fn named_argument_value<'t>(&self, arg: Node<'t>) -> Option<Node<'t>> {
        if arg.kind() != "argument" || has_reference_modifier(arg) {
            return None;
        }
        let name = arg.child_by_field_name("name");
        named_children(arg).into_iter().rev().find(|c| Some(*c) != name)
    }

    #[cfg(feature = "ast")]
    fn collect_bindings(&self, cx: &Ctx<'_>, n: Node<'_>, b: &mut Bindings) {
        let field = |f: &str| n.child_by_field_name(f);
        match n.kind() {
            "variable_declarator" => match field("name") {
                Some(name) => cx.bind_or_poison(b, name, declarator_value(n)),
                // `var (a, b) = …`
                None => cx.poison_identifiers(n, b),
            },
            "assignment_expression" => {
                if let Some(left) = field("left") {
                    cx.poison_targets(left, b);
                }
            }
            // `&b` too: whoever gets the address can assign to it.
            "prefix_unary_expression" | "postfix_unary_expression" => {
                let mut c = n.walk();
                if n.children(&mut c).any(|ch| matches!(ch.kind(), "++" | "--" | "&")) {
                    cx.poison_targets(n, b);
                }
            }
            "argument" if has_reference_modifier(n) => cx.poison_targets(n, b),
            // `ref int r = ref b`
            "ref_expression" => cx.poison_targets(n, b),
            "foreach_statement" => {
                if let Some(left) = field("left") {
                    cx.poison_targets(left, b);
                }
            }
            // `x => …`: the parameter is a leaf of its own kind.
            "implicit_parameter" => b.poison(cx.name(n)),
            // `is { } bits`, `is [1, ..] b`; the name of a `params` parameter
            // is the list's own.
            "parameter"
            | "parameter_list"
            | "bracketed_parameter_list"
            | "catch_declaration"
            | "declaration_expression"
            | "property_declaration"
            | "from_clause"
            | "recursive_pattern"
            | "list_pattern" => {
                if let Some(name) = field("name") {
                    b.poison(cx.name(name));
                }
            }
            // `is int x`, `is var (x, y)`: the designations may be nested.
            "declaration_pattern" | "var_pattern" => cx.poison_identifiers(n, b),
            // `let x = …`, `join x in …`, `into x`: the first identifier.
            "let_clause" | "join_clause" | "join_into_clause" => {
                if let Some(name) = named_children(n).into_iter().find(|c| c.kind() == "identifier") {
                    b.poison(cx.name(name));
                }
            }
            _ => {}
        }
    }

    fn rules(&self) -> &'static [Rule] {
        RULES
    }
}

/// Whether an `argument` is passed by reference (`out`, `ref` or `in`).
#[cfg(feature = "ast")]
fn has_reference_modifier(arg: Node<'_>) -> bool {
    let mut c = arg.walk();
    let found = arg.children(&mut c).any(|ch| !ch.is_named() && matches!(ch.kind(), "out" | "ref" | "in"));
    found
}

/// The initialiser of a variable declarator: the named node after its `=`.
#[cfg(feature = "ast")]
fn declarator_value(n: Node<'_>) -> Option<Node<'_>> {
    let mut c = n.walk();
    let mut seen_eq = false;
    for ch in n.children(&mut c) {
        if seen_eq && ch.is_named() {
            return Some(ch);
        }
        seen_eq |= ch.kind() == "=";
    }
    None
}

#[cfg(all(test, feature = "ast"))]
mod tests {
    use super::super::{analyze, Grammar};

    fn calls(src: &str) -> Vec<(usize, String)> {
        analyze(Grammar::CSharp, src).unwrap().calls.into_iter().flat_map(|(l, v)| v.into_iter().map(move |c| (l, c.text))).collect()
    }

    #[test]
    fn const_fields_and_multiline_calls() {
        let src = "class A {\n  const int Bits = 1024;\n  static readonly string T = \"DESede/CBC/PKCS7Padding\";\n  void F() {\n    var r = RSA.Create(Bits);\n    var c = CipherUtilities.GetCipher(\n      T);\n    var n = RSA.Create(keySizeInBits: Bits);\n  }\n}\n";
        assert_eq!(
            calls(src),
            vec![
                (4, "RSA.Create(1024)".to_string()),
                (5, "CipherUtilities.GetCipher( \"DESede/CBC/PKCS7Padding\")".to_string()),
                (7, "RSA.Create(keySizeInBits: 1024)".to_string()),
            ]
        );
    }

    #[test]
    fn names_that_change_are_not_resolved() {
        let cases = [
            // Bound twice to different values.
            "class A { const int B = 1024; void F() { int B = 2048; RSA.Create(B); } }",
            // Assigned, incremented, passed by reference.
            "class A { int b = 1024; void F() { b = 4096; RSA.Create(b); } }",
            "class A { int b = 1024; void F() { b++; RSA.Create(b); } }",
            "class A { int b = 1024; void F() { --b; RSA.Create(b); } }",
            "class A { int b = 1024; void F() { G(out b); RSA.Create(b); } }",
            "class A { int b = 1024; void F() { G(ref b); RSA.Create(b); } }",
            // A parameter, lambda, foreach, pattern, out or catch variable.
            "class A { const int b = 1024; void F(int b) { RSA.Create(b); } }",
            "class A { const int b = 1024; void F() { Func<int, RSA> f = b => RSA.Create(b); } }",
            "class A { const int b = 1024; void F() { foreach (var b in xs) RSA.Create(b); } }",
            "class A { const int b = 1024; void F(object o) { if (o is int b) RSA.Create(b); } }",
            "class A { const int b = 1024; void F() { G(out var b); RSA.Create(b); } }",
            "class A { const int b = 1024; void F() { try {} catch (Exception b) { RSA.Create(b); } } }",
            "class A { const int b = 1024; int b { get; } void F() { RSA.Create(b); } }",
            "class A { const int b = 1024; void F() { var q = from b in xs select RSA.Create(b); } }",
            // Not a literal: an expression, or an interpolated string.
            "class A { const int b = 512 * 2; void F() { RSA.Create(b); } }",
            "class A { const string t = $\"{x}\"; void F() { CipherUtilities.GetCipher(t); } }",
            // Deconstruction.
            "class A { void F() { var (b, c) = (1024, 1); RSA.Create(b); } }",
        ];
        for src in cases {
            assert!(calls(src).is_empty(), "{src}: {:?}", calls(src));
        }
    }

    #[test]
    fn by_reference_arguments_are_not_replaced() {
        // `in` arguments are read-only, but are left alone all the same.
        let src = "class A { const int b = 1024; void F() { G(in b); RSA.Create(b); } }";
        assert!(calls(src).is_empty(), "{:?}", calls(src));
    }

    #[test]
    fn literals_and_comments_are_inert_but_interpolation_holes_are_code() {
        let src = "class A {\n  string a = \"MD5.Create()\";\n  string b = @\"SHA1.Create()\";\n  string c = \"\"\"DES.Create()\"\"\";\n  char d = 'x'; // RC2.Create()\n  /* TripleDES.Create() */\n  string e = $\"MD5.HashData({SHA256.Create()})\";\n  string f = $@\"{x:RSA.Create(}\";\n}\n";
        let a = analyze(Grammar::CSharp, src).unwrap();
        for inert in ["MD5.Create", "SHA1.Create", "DES.Create", "'x'", "RC2.Create", "TripleDES.Create", "MD5.HashData", "RSA.Create"] {
            assert!(a.is_inert(src.find(inert).unwrap()), "{inert}");
        }
        assert!(!a.is_inert(src.find("SHA256.Create").unwrap()));
    }

    #[test]
    fn a_match_must_start_in_the_callee() {
        let src = "class A { void F() {\n  Wrap(\n    MD5.Create(), \"SHA1.Create(\");\n} }\n";
        let a = analyze(Grammar::CSharp, src).unwrap();
        let c = &a.calls[&1][0];
        assert_eq!(c.text, "Wrap( MD5.Create(), \"SHA1.Create(\")");
        assert!(c.accepts(0));
        assert!(!c.accepts(c.text.find("MD5").unwrap()));
        assert!(!c.accepts(c.text.find("SHA1").unwrap()));
    }

    fn names(src: &str, syntax: bool) -> Vec<(usize, String)> {
        let mut stats = crate::ScanStats::default();
        let f = crate::scan_bytes_with("A.cs", src.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, syntax, &mut stats);
        f.into_iter().map(|f| (f.location.line.unwrap_or(0), f.algorithm.map(|a| a.name).unwrap_or_default())).collect()
    }

    #[test]
    fn rules_positive_cases() {
        let cases: &[(&str, &[&str])] = &[
            ("var r = RSA.Create(keySizeInBits: 3072);", &["RSA-3072"]),
            ("var r = new RSACng(1024);", &["RSA-1024"]),
            ("var r = new RSACryptoServiceProvider(2048, cspParams);", &["RSA-2048"]),
            ("var e = ECDsa.Create(ECCurve.NamedCurves.nistP521);", &["ECDSA-P521"]),
            ("var e = ECDsa.Create(ECCurve.CreateFromFriendlyName(\"secp256k1\"));", &["ECDSA-secp256k1"]),
            ("var e = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);", &["ECDH-P384"]),
            ("var d = DSA.Create();", &["DSA"]),
            ("var h = new SHA1Managed();", &["SHA-1"]),
            ("var m = new HMACMD5(key);", &["HMAC-MD5"]),
            ("var s = rsa.SignData(d, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);", &["RSA", "SHA-1"]),
            ("var t = new TripleDESCryptoServiceProvider();", &["3DES"]),
            ("var a = new RijndaelManaged();", &["AES"]),
            ("var c = new ChaCha20Poly1305(key);", &["ChaCha20-Poly1305"]),
            ("using MLKem k = MLKem.GenerateKey(MLKemAlgorithm.MLKem512);", &["ML-KEM-512"]),
            ("using MLDsa k = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);", &["ML-DSA-87"]),
            ("var p = MLDsaAlgorithm.MLDsa44;", &["ML-DSA-44"]),
            ("var p = new RsaKeyGenerationParameters(BigInteger.ValueOf(3), new SecureRandom(), 1024, 80);", &["RSA-1024"]),
            ("var g = GeneratorUtilities.GetKeyGenerator(\"DESede\");", &["3DES"]),
            ("var a = AgreementUtilities.GetBasicAgreement(\"ECDH\");", &["ECDH"]),
            ("var g = new Ed25519KeyPairGenerator();", &["Ed25519"]),
            ("var g = new X25519KeyPairGenerator();", &["X25519"]),
        ];
        for (src, want) in cases {
            for syntax in [true, false] {
                let got: Vec<String> = names(src, syntax).into_iter().map(|(_, n)| n).collect();
                assert_eq!(got, *want, "{src} (syntax {syntax})");
            }
        }
    }

    #[test]
    fn ecdh_with_a_named_curve_is_not_also_an_ecdsa_key() {
        for syntax in [true, false] {
            assert_eq!(names("var e = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);", syntax), [(1, "ECDH-P256".to_string())]);
            assert_eq!(names("var e = new ECDiffieHellmanCng(ECCurve.NamedCurves.nistP256);", syntax), [(1, "ECDH-P256".to_string())]);
            // A curve on its own is still an EC key of unknown use.
            assert_eq!(names("var c = ECCurve.NamedCurves.nistP256;", syntax), [(1, "ECDSA-P256".to_string())]);
        }
    }

    #[test]
    fn rules_negative_cases() {
        // Names in strings, verbatim and raw strings, interpolated text and
        // comments: line rules report them, syntax analysis does not.
        let cases = [
            "var s = \"RSA.Create(1024)\";",
            "var s = @\"MLKem.GenerateKey(MLKemAlgorithm.MLKem512)\";",
            "var s = \"\"\"new RSACng(1024)\"\"\";",
            "var s = $\"use ECDsa.Create(ECCurve.NamedCurves.nistP256) {n}\";",
            "var x = 1; // HashAlgorithmName.MD5",
            "var x = 1; /* DigestUtilities.GetDigest(\"MD5\") */",
        ];
        for src in cases {
            assert!(names(src, true).is_empty(), "{src}: {:?}", names(src, true));
            assert!(!names(src, false).is_empty(), "{src}: line rules should report it");
        }
        // Lookalikes that are not the API.
        for src in ["var r = MyRSA.CreateLike(1024);", "var p = RSAEncryptionPaddingMode.Pkcs1Ish;", "var k = MLKemAlgorithmX.MLKem768;"] {
            assert!(names(src, true).is_empty(), "{src}: {:?}", names(src, true));
        }
    }

    /// The 2 MB adversarial inputs of the T5b threat-model row: deep nesting
    /// and random bytes. Each finishes in under 2 s; when the parse budget
    /// runs out, the file falls back to line rules and is counted.
    #[test]
    fn adversarial_two_megabyte_inputs_finish_in_time() {
        let limit = 2 * 1024 * 1024;
        let depth = 400_000;
        let nested = format!("class A {{ int F() => RSA.Create({}1024{}); }}\n", "G(".repeat(depth), ")".repeat(depth));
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
        let braces = "{(".repeat(limit / 2);
        for (what, bytes) in [("nested calls", nested.as_bytes()), ("random bytes", &random[..]), ("open brackets", braces.as_bytes())] {
            assert!(bytes.len() <= limit && bytes.len() > limit / 2, "{what}: {} bytes", bytes.len());
            let mut stats = crate::ScanStats::default();
            let started = std::time::Instant::now();
            let _ = crate::scan_bytes_with("A.cs", bytes, time::OffsetDateTime::UNIX_EPOCH, true, &mut stats);
            let took = started.elapsed();
            assert!(took < std::time::Duration::from_secs(2), "{what}: {took:?}");
            assert_eq!(stats.syntax_analysed + stats.syntax_fallbacks, 1, "{what}");
        }
    }
}
