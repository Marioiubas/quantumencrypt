//! TypeScript, TSX and JavaScript (tree-sitter-typescript and
//! tree-sitter-javascript, which also parses JSX).
//!
//! Enabled for `.ts`, `.mts`, `.cts`, `.tsx`, `.js`, `.jsx`, `.mjs` and
//! `.cjs` files. On top of the shared analysis (multi-line calls, constants,
//! inert strings and comments) this grammar uses object literals as option
//! bags (see `Syntax::is_option_bag`): WebCrypto algorithm objects
//! (`{ name: "RSA-PSS", modulusLength: BITS }`), Node's
//! `generateKeyPairSync("rsa", { modulusLength })` options and jose headers
//! (`{ alg: ALG }`) are matched as one logical line, their property values
//! and shorthand properties are resolved like call arguments, and each
//! property is reported once.
//!
//! What is inert: string literals, the text of template literals (but not
//! the code in their `${…}` substitutions), regular-expression literals, JSX
//! text, comments and `#!` lines. JSX text counts only in an element without a
//! syntax error: these grammars read a Flow generic (`<T>(x: T) => …`) as an
//! opening tag, and the code after it as its text.
//!
//! Constants: `const`, `let` and `var` declarators bound to a number, a
//! plain string literal or a template literal without a substitution, also through `as const`, `satisfies` and
//! parentheses. A name is never resolved if it is also assigned, updated,
//! destructured, imported, a function or catch parameter or a loop variable
//! anywhere in the file.
//!
//! The rules below run before the shared JavaScript rules in
//! [`crate::source`]; they cover what those get wrong or miss: an RSA or EC
//! key size given in Node's options, the WebCrypto `name` that says which
//! RSA or EC scheme a `modulusLength` or `namedCurve` belongs to, WebCrypto
//! calls with a string algorithm, `hash` members, jose key generation and
//! import, and node-forge message digests.

use super::Syntax;
#[cfg(feature = "ast")]
use super::{Bindings, Ctx, Scope};
use crate::source::{rule, Algo, Lang, Rule};
use aegisq_core::{Confidence, Usage};
#[cfg(feature = "ast")]
use tree_sitter::{Language, Node};

#[derive(Clone, Copy)]
enum Dialect {
    TypeScript,
    Tsx,
    JavaScript,
}

#[cfg_attr(not(feature = "ast"), allow(dead_code))]
pub(super) struct TsJs(Dialect);
pub(super) static TYPESCRIPT: TsJs = TsJs(Dialect::TypeScript);
pub(super) static TSX: TsJs = TsJs(Dialect::Tsx);
pub(super) static JAVASCRIPT: TsJs = TsJs(Dialect::JavaScript);

const JS: &[Lang] = &[Lang::Js];
use Confidence::{High as H, Medium as M};
use Usage::{Authentication as AUTH, Integrity as INT, KeyEstablishment as KEX, Unknown as UNK};

/// The shortest text between two properties of one object literal, with whole
/// objects in it up to two levels deep.
macro_rules! gap {
    () => {
        r"(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*?"
    };
}

/// WebCrypto algorithm names, as `RsaHashedKeyGenParams.name` and friends spell them.
macro_rules! webcrypto_names {
    () => {
        "RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|Ed25519|X25519|AES-GCM|AES-CBC|AES-CTR|AES-KW|HMAC"
    };
}

/// One table for all three dialects (they share `source::Lang::Js`).
/// Patterns that span an object literal use `gap!()`, so they pass over the
/// objects nested in it (`privateKeyEncoding: { … }`), and never reach into
/// one of them or into a neighbouring object.
static RULES: &[Rule] = &[
    // ---------------- Node crypto: key size and curve in the options -------
    rule!(
        "js.node.keypair.rsa.bits",
        JS,
        concat!(r#"generateKeyPair(?:Sync)?\(\s*['"]rsa(?:-pss)?['"]\s*,\s*\{"#, gap!(), r"\bmodulusLength\s*:\s*(?P<bits>\d{3,5})"),
        Algo::RsaBits,
        UNK,
        H
    ),
    rule!(
        "js.node.keypair.ec.curve",
        JS,
        concat!(r#"generateKeyPair(?:Sync)?\(\s*['"]ec['"]\s*,\s*\{"#, gap!(), r#"\bnamedCurve\s*:\s*['"](?P<alg>[\w-]+)['"]"#),
        Algo::EcCurve,
        UNK,
        H
    ),
    // ---------------- WebCrypto: the scheme name with its key size or curve --
    rule!(
        "js.webcrypto.rsa-oaep.bits",
        JS,
        concat!(
            r#"\bname\s*:\s*['"]RSA-OAEP['"]"#,
            gap!(),
            r"\bmodulusLength\s*:\s*(?P<bits>\d{3,5})|\bmodulusLength\s*:\s*(?P<bits2>\d{3,5})",
            gap!(),
            r#"\bname\s*:\s*['"]RSA-OAEP['"]"#
        ),
        Algo::RsaBits,
        KEX,
        H
    ),
    rule!(
        "js.webcrypto.rsa-sig.bits",
        JS,
        concat!(
            r#"\bname\s*:\s*['"](?:RSA-PSS|RSASSA-PKCS1-v1_5)['"]"#,
            gap!(),
            r"\bmodulusLength\s*:\s*(?P<bits>\d{3,5})|\bmodulusLength\s*:\s*(?P<bits2>\d{3,5})",
            gap!(),
            r#"\bname\s*:\s*['"](?:RSA-PSS|RSASSA-PKCS1-v1_5)['"]"#
        ),
        Algo::RsaBits,
        AUTH,
        H
    ),
    rule!(
        "js.webcrypto.ecdh.curve",
        JS,
        concat!(
            r#"\bname\s*:\s*['"]ECDH['"]"#,
            gap!(),
            r#"\bnamedCurve\s*:\s*['"](?P<alg>[\w-]+)['"]|\bnamedCurve\s*:\s*['"](?P<alg2>[\w-]+)['"]"#,
            gap!(),
            r#"\bname\s*:\s*['"]ECDH['"]"#
        ),
        Algo::Template("ecdh-{alg}"),
        KEX,
        H
    ),
    // ---------------- WebCrypto: calls with a string algorithm --------------
    rule!(
        "js.webcrypto.sign",
        JS,
        concat!(r#"\bsubtle\.(?:sign|verify)\(\s*['"](?P<alg>"#, webcrypto_names!(), r#")['"]"#),
        Algo::Capture,
        AUTH,
        H
    ),
    rule!(
        "js.webcrypto.derive",
        JS,
        concat!(r#"\bsubtle\.(?:deriveKey|deriveBits)\(\s*['"](?P<alg>"#, webcrypto_names!(), r#")['"]"#),
        Algo::Capture,
        KEX,
        H
    ),
    rule!(
        "js.webcrypto.op",
        JS,
        concat!(r#"\bsubtle\.(?:generateKey|encrypt|decrypt|wrapKey|unwrapKey)\(\s*['"](?P<alg>"#, webcrypto_names!(), r#")['"]"#),
        Algo::Capture,
        UNK,
        H
    ),
    rule!(
        "js.webcrypto.import",
        JS,
        concat!(r#"\bsubtle\.importKey\(\s*['"]\w+['"]\s*,[^,]+,\s*['"](?P<alg>"#, webcrypto_names!(), r#")['"]"#),
        Algo::Capture,
        UNK,
        H
    ),
    rule!("js.webcrypto.digest", JS, r#"\bsubtle\.digest\(\s*['"](?P<alg>SHA-(?:1|256|384|512))['"]"#, Algo::Capture, INT, H),
    rule!("js.webcrypto.hash", JS, r#"\bhash\s*:\s*(?:\{\s*name\s*:\s*)?['"](?P<alg>SHA-(?:1|256|384|512))['"]"#, Algo::Capture, INT, M),
    // ---------------- jose and node-forge ------------------------------------
    rule!(
        "js.jose.keypair",
        JS,
        r#"\bgenerateKeyPair\(\s*['"](?P<alg>(?:RS|PS|ES)\d{3}K?|EdDSA|RSA-OAEP(?:-\d{3})?)['"]"#,
        Algo::Capture,
        AUTH,
        H
    ),
    rule!(
        "js.jose.import",
        JS,
        r#"\bimport(?:PKCS8|SPKI|X509|JWK)\([^,]+,\s*['"](?P<alg>(?:RS|PS|ES)\d{3}K?|EdDSA)['"]"#,
        Algo::Capture,
        AUTH,
        H
    ),
    rule!("js.forge.md", JS, r"\bmd\.(?P<alg>md5|sha1|sha256|sha384|sha512)\.create\(", Algo::Capture, INT, H),
];

impl Syntax for TsJs {
    fn enabled(&self) -> bool {
        true
    }

    #[cfg(feature = "ast")]
    fn language(&self) -> Language {
        match self.0 {
            Dialect::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Dialect::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Dialect::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        }
    }

    fn is_call(&self, kind: &str) -> bool {
        matches!(kind, "call_expression" | "new_expression")
    }

    #[cfg(feature = "ast")]
    fn scope<'t>(&self, _cx: &Ctx<'_>, n: Node<'t>) -> Option<(Node<'t>, Scope)> {
        match n.kind() {
            "function_declaration"
            | "generator_function_declaration"
            | "function_expression"
            | "generator_function"
            | "arrow_function"
            | "method_definition"
            | "class_static_block"
            // TypeScript's `namespace N { … }`.
            | "internal_module"
            | "module" => Some((n, Scope::Function)),
            // `const` is seen in all of its block: a function above it can
            // use it.
            "statement_block" | "for_statement" | "for_in_statement" | "switch_body" => Some((n, Scope::Block)),
            _ => None,
        }
    }

    /// A name can hold `\u0041` and `\u{41}` escapes.
    fn has_escaped_names(&self) -> bool {
        true
    }

    fn is_argument_list(&self, kind: &str) -> bool {
        kind == "arguments"
    }

    /// Template literals are not inert as a whole: their text
    /// (`string_fragment` and `escape_sequence`) is, the code in `${…}` is not.
    fn is_string(&self, kind: &str) -> bool {
        matches!(kind, "string" | "string_fragment" | "escape_sequence" | "regex" | "jsx_text")
    }

    #[cfg(feature = "ast")]
    fn trusts(&self, _cx: &Ctx<'_>, n: Node<'_>) -> bool {
        let whole = |p: Node<'_>| !p.has_error();
        match n.kind() {
            "jsx_text" => n.parent().is_some_and(|p| p.kind() == "jsx_element" && whole(p)),
            // Text of a template that spans lines.
            "string_fragment" if n.start_position().row != n.end_position().row => n.parent().is_some_and(whole),
            _ => true,
        }
    }

    /// `seen[BITS] = 1` and `cfg.bits = 1` bind no name of the file.
    #[cfg(feature = "ast")]
    fn place<'t>(&self, n: Node<'t>) -> Option<Option<Node<'t>>> {
        match n.kind() {
            "subscript_expression" | "member_expression" | "computed_property_name" => Some(None),
            // `[bits = BITS]`, `{ bits = BITS }`: the default is read.
            "assignment_pattern" | "object_assignment_pattern" => Some(n.child_by_field_name("left")),
            _ => None,
        }
    }

    /// Regular-expression literals and JSX text are inert, but they are
    /// not string literals.
    fn is_string_literal(&self, kind: &str) -> bool {
        matches!(kind, "string" | "string_fragment" | "escape_sequence")
    }

    fn is_comment(&self, kind: &str) -> bool {
        matches!(kind, "comment" | "html_comment" | "hash_bang_line")
    }

    fn is_integer(&self, kind: &str) -> bool {
        kind == "number"
    }

    fn is_bindable_string(&self, kind: &str) -> bool {
        matches!(kind, "string" | "template_string")
    }

    fn is_interpolation(&self, kind: &str) -> bool {
        kind == "template_substitution"
    }

    fn is_option_bag(&self, kind: &str) -> bool {
        kind == "object"
    }

    #[cfg(feature = "ast")]
    fn property<'t>(&self, n: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
        match n.kind() {
            "pair" => Some((n.child_by_field_name("key")?, n.child_by_field_name("value")?)),
            "shorthand_property_identifier" => Some((n, n)),
            _ => None,
        }
    }

    #[cfg(feature = "ast")]
    fn collect_bindings(&self, cx: &Ctx<'_>, n: Node<'_>, b: &mut Bindings) {
        let field = |f: &str| n.child_by_field_name(f);
        match n.kind() {
            "variable_declarator" => match field("name") {
                Some(name) if name.kind() == "identifier" => cx.bind_or_poison(b, name, field("value").map(unwrap_value)),
                Some(pattern) => cx.poison_targets(pattern, b),
                None => {}
            },
            // `var` belongs to the function, not to the block.
            "variable_declaration" => {
                let mut c = n.walk();
                for name in n.named_children(&mut c).filter_map(|d| d.child_by_field_name("name")) {
                    b.hoist(name.start_byte());
                }
            }
            "assignment_expression" | "augmented_assignment_expression" | "for_in_statement" => {
                if let Some(left) = field("left") {
                    cx.poison_targets(left, b);
                }
            }
            "update_expression" => {
                if let Some(arg) = field("argument") {
                    cx.poison_targets(arg, b);
                }
            }
            "catch_clause" => {
                if let Some(param) = field("parameter") {
                    cx.poison_targets(param, b);
                }
            }
            "arrow_function" => {
                if let Some(param) = field("parameter") {
                    cx.poison_targets(param, b);
                }
            }
            "formal_parameters" => {
                let mut c = n.walk();
                for p in n.named_children(&mut c) {
                    // The pattern only: a default value is an expression, not a binding.
                    let pattern = match p.kind() {
                        "required_parameter" | "optional_parameter" => p.child_by_field_name("pattern"),
                        "assignment_pattern" => p.child_by_field_name("left"),
                        _ => Some(p),
                    };
                    if let Some(pattern) = pattern {
                        cx.poison_targets(pattern, b);
                    }
                }
            }
            "import_clause" | "import_require_clause" => cx.poison_identifiers(n, b),
            // `import B = Q.B`: the first name is bound.
            "import_alias" => {
                if let Some(name) = n.named_child(0) {
                    b.poison(cx.name(name));
                }
            }
            "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "abstract_class_declaration"
            | "enum_declaration" => {
                if let Some(name) = field("name") {
                    b.define(cx.name(name));
                }
            }
            _ => {}
        }
    }

    fn rules(&self) -> &'static [Rule] {
        RULES
    }
}

/// The expression under `as const`, `satisfies T` and parentheses.
#[cfg(feature = "ast")]
fn unwrap_value(mut v: Node<'_>) -> Node<'_> {
    while matches!(v.kind(), "as_expression" | "satisfies_expression" | "parenthesized_expression") {
        match v.named_child(0) {
            Some(inner) => v = inner,
            None => break,
        }
    }
    v
}

#[cfg(all(test, feature = "ast"))]
mod tests {
    use crate::ast::{analyze, Grammar};

    fn calls(g: Grammar, src: &str) -> Vec<(usize, String)> {
        analyze(g, src).unwrap().calls.into_iter().flat_map(|(l, v)| v.into_iter().map(move |c| (l, c.text))).collect()
    }

    #[test]
    fn constants_resolve_in_arguments_option_bags_and_shorthand_properties() {
        let src = "const BITS = 1024;\nconst C = 'P-256' as const;\ngenerateKeyPairSync('rsa', { modulusLength: BITS });\nsubtle.importKey('raw', k, { name: 'ECDH', namedCurve: C }, true, []);\nconst modulusLength = 2048;\nf({ modulusLength });\ncreateECDH(C);\n";
        for g in [Grammar::TypeScript, Grammar::Tsx, Grammar::JavaScript] {
            assert_eq!(
                calls(g, src),
                vec![
                    (2, "generateKeyPairSync('rsa', { modulusLength: 1024 })".to_string()),
                    (3, "subtle.importKey('raw', k, { name: 'ECDH', namedCurve: 'P-256' }, true, [])".to_string()),
                    (5, "f({ modulusLength: 2048 })".to_string()),
                    (6, "createECDH('P-256')".to_string()),
                ],
                "{g:?}"
            );
        }
    }

    #[test]
    fn names_that_are_rebound_or_parameters_are_not_resolved() {
        let src = "let a = 1024;\na = 2048;\nf(a);\nlet b = 1024; b++;\nf(b);\nconst c = 1024;\nfunction g(c) { f(c); }\nconst d = 'md5';\nconst e = (d) => createHash(d);\nconst { x } = o; const x2 = 1;\nf(x);\nconst t = `md${n}`;\ncreateHash(t);\nfor (const i of xs) f(i);\nconst i = 1;\ntry {} catch (z) { f(z) } const z = 1;\nimport y from 'y'; const y = 1; f(y);\nconst u = n + 1; f(u);\nfunction h({ w = 1 }, [v], ...r) { f(w, v, r); }\nconst w = 1, v = 2, r = 3;\n";
        for g in [Grammar::TypeScript, Grammar::JavaScript] {
            assert!(calls(g, src).is_empty(), "{g:?}: {:?}", calls(g, src));
        }
    }

    #[test]
    fn multiline_object_literals_outside_calls_are_logical_lines_matched_at_their_keys() {
        let src = "const BITS = 1024;\nconst p = {\n  name: 'RSA-PSS',\n  modulusLength: BITS,\n  label: 'createHash(\"md5\")',\n  nested: { modulusLength: 4096 },\n};\n";
        let a = analyze(Grammar::TypeScript, src).unwrap();
        let c = &a.calls[&1][0];
        assert_eq!(c.text, "{ name: 'RSA-PSS', modulusLength: 1024, label: 'createHash(\"md5\")', nested: { modulusLength: 4096 }, }");
        assert_eq!(c.callee_end, 0);
        let at = |s: &str| c.text.find(s).unwrap();
        assert!(c.accepts(at("name")) && c.accepts(at("modulusLength: 1024")) && c.accepts(at("label")));
        // Not in a value, a string, or the nested object's keys.
        assert!(!c.accepts(at("'RSA-PSS'")) && !c.accepts(at("createHash")) && !c.accepts(at("modulusLength: 4096")));
        // The keys are left out of physical-line matching; values and the nested object are not.
        assert!(a.is_inert(src.find("modulusLength: BITS").unwrap()));
        assert!(a.is_inert(src.find("name:").unwrap()));
        assert!(!a.is_inert(src.find("modulusLength: 4096").unwrap()));
        assert!(!a.is_inert(src.find("BITS,").unwrap()));
    }

    #[test]
    fn template_text_regexes_jsx_text_and_comments_are_inert_but_substitutions_are_not() {
        let src = "const a = `createHash('md5') ${createHash('sha1')}`;\nconst r = /createHash('md5')/;\n// createHash('md5')\nconst e = <p title=\"createHash('md5')\">createHash('md5')</p>;\n";
        let a = analyze(Grammar::Tsx, src).unwrap();
        let first = src.find("createHash('md5')").unwrap();
        assert!(a.is_inert(first));
        assert!(!a.is_inert(src.find("createHash('sha1')").unwrap()));
        for (i, _) in src.match_indices("createHash('md5')").skip(1) {
            assert!(a.is_inert(i), "offset {i}");
        }
    }

    #[test]
    fn multiline_calls_accept_matches_at_their_option_bag_keys() {
        let src = "jwt.sign(p, k, {\n  algorithm: 'RS256',\n  expiresIn: '1h',\n});\n";
        let a = analyze(Grammar::JavaScript, src).unwrap();
        let c = &a.calls[&0][0];
        assert_eq!(c.text, "jwt.sign(p, k, { algorithm: 'RS256', expiresIn: '1h', })");
        assert!(c.accepts(0) && c.accepts(c.text.find("algorithm").unwrap()));
        assert!(!c.accepts(c.text.find("p,").unwrap()) && !c.accepts(c.text.find("'RS256'").unwrap()));
        assert!(a.is_inert(src.find("algorithm").unwrap()));
    }

    /// Error recovery can produce a property whose key is missing (zero
    /// width). It is not a key a match may start at: every recorded key is
    /// non-empty and accepted. Found by the `ast_ts` fuzz target.
    #[test]
    fn missing_property_keys_are_not_recorded() {
        let src = "subtle.generateKey(\n  {\n    : new Uint8Array([1]), name: 'ECDSA' },\n  true, []);\n";
        let a = analyze(Grammar::TypeScript, src).unwrap();
        let rendered: Vec<_> = a.calls.values().flatten().collect();
        assert!(!rendered.is_empty());
        for c in rendered {
            assert!(c.keys.iter().all(|k| !k.is_empty() && c.accepts(k.start)), "{:?} in {:?}", c.keys, c.text);
        }
    }

    /// The same source, scanned with and without syntax analysis, through
    /// the rule tables: a WebCrypto ECDH key is reported as ECDH on its
    /// curve, not as an ECDSA key, in both modes.
    #[test]
    fn webcrypto_ecdh_curve_is_not_reported_as_ecdsa() {
        let src = "subtle.generateKey({ namedCurve: 'P-384', name: 'ECDH' }, true, ['deriveBits']);\n";
        for syntax in [true, false] {
            let mut stats = crate::ScanStats::default();
            let f = crate::scan_bytes_with("a.ts", src.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, syntax, &mut stats);
            let names: Vec<String> = f.into_iter().filter_map(|f| f.algorithm.map(|a| a.name)).collect();
            assert_eq!(names, ["ECDH-P384"], "syntax: {syntax}");
        }
    }
}
