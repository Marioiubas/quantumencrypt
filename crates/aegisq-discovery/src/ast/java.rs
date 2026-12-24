//! Java (tree-sitter-java). Kotlin, Scala and Groovy share the JVM pattern
//! rules but have no grammar here, so they stay line-based.

use super::Syntax;
#[cfg(feature = "ast")]
use super::{Bindings, Ctx, Scope};
use crate::source::Rule;
#[cfg(feature = "ast")]
use tree_sitter::{Language, Node};

pub(super) struct Java;
pub(super) static JAVA: Java = Java;

/// The longest parenthesised target that is read.
#[cfg(feature = "ast")]
const MAX_TARGET: usize = 256;

/// Poison the names in every pair of parentheses that something is assigned
/// to: `(bits) = 1`, `((this.bits)) >>= 1`, `(bits)++`, `--(bits)`. A pair that is
/// too long to read could hold any name.
#[cfg(feature = "ast")]
fn parenthesised_targets(text: &str, b: &mut Bindings) {
    let t = text.as_bytes();
    let space = |i: usize| i + t[i..].iter().take_while(|c| c.is_ascii_whitespace()).count();
    for (i, c) in t.iter().enumerate() {
        let target = match c {
            b')' => {
                let rest = &t[space(i + 1)..];
                let step = rest.starts_with(b"++") || rest.starts_with(b"--");
                let op = [&b">>>"[..], b"<<", b">>", b"+", b"-", b"*", b"/", b"%", b"&", b"|", b"^", b""];
                let assigned = op.iter().filter_map(|o| rest.strip_prefix(*o)).any(|r| r.starts_with(b"=") && r.get(1) != Some(&b'='));
                if !step && !assigned {
                    continue;
                }
                let mut depth = 0usize;
                let open = t[i.saturating_sub(MAX_TARGET)..=i].iter().rposition(|c| {
                    match c {
                        b')' => depth += 1,
                        b'(' => depth -= 1,
                        _ => {}
                    }
                    depth == 0
                });
                open.map(|o| i.saturating_sub(MAX_TARGET) + o..i)
            }
            b'+' | b'-' if t.get(i + 1) == Some(c) && t.get(space(i + 2)) == Some(&b'(') => {
                let open = space(i + 2);
                let line = &t[open..(open + MAX_TARGET).min(t.len())];
                line.iter().position(|c| *c == b';').map(|end| open..open + end)
            }
            _ => continue,
        };
        let Some(names) = target.and_then(|r| text.get(r)) else {
            b.unreadable();
            return;
        };
        for name in names.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '$').filter(|n| !n.is_empty()) {
            b.poison(name);
        }
    }
}

/// JVM rules live in [`crate::source`].
static RULES: &[Rule] = &[];

impl Syntax for Java {
    fn enabled(&self) -> bool {
        true
    }

    #[cfg(feature = "ast")]
    fn language(&self) -> Language {
        tree_sitter_java::LANGUAGE.into()
    }

    fn is_call(&self, kind: &str) -> bool {
        matches!(kind, "method_invocation" | "object_creation_expression")
    }

    #[cfg(feature = "ast")]
    fn scope<'t>(&self, _cx: &Ctx<'_>, n: Node<'t>) -> Option<(Node<'t>, Scope)> {
        let based = |fields: &[&str]| fields.iter().any(|f| n.child_by_field_name(f).is_some());
        match n.kind() {
            "class_declaration" | "enum_declaration" | "record_declaration" => {
                Some((n, Scope::Class { inherits: based(&["superclass", "interfaces"]) }))
            }
            "interface_declaration" => {
                let mut c = n.walk();
                let inherits = n.named_children(&mut c).any(|x| x.kind() == "extends_interfaces");
                Some((n, Scope::Class { inherits }))
            }
            "annotation_type_declaration" => Some((n, Scope::Class { inherits: false })),
            // `new Base() { … }`
            "object_creation_expression" => {
                let mut c = n.walk();
                let body = n.named_children(&mut c).find(|x| x.kind() == "class_body")?;
                Some((body, Scope::Class { inherits: true }))
            }
            "block"
            | "constructor_body"
            | "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "lambda_expression"
            | "for_statement"
            | "enhanced_for_statement"
            | "try_with_resources_statement"
            | "switch_block" => Some((n, Scope::Sequence)),
            _ => None,
        }
    }

    /// A name can hold `\u0041` escapes (JLS 3.3).
    fn has_escaped_names(&self) -> bool {
        true
    }

    /// `(bits) = 1024;`, which the grammar does not read.
    #[cfg(feature = "ast")]
    fn collect_from_text(&self, text: &str, b: &mut Bindings) {
        parenthesised_targets(text, b);
    }

    fn is_argument_list(&self, kind: &str) -> bool {
        kind == "argument_list"
    }

    fn is_string(&self, kind: &str) -> bool {
        matches!(kind, "string_literal" | "text_block" | "character_literal")
    }

    fn is_comment(&self, kind: &str) -> bool {
        matches!(kind, "line_comment" | "block_comment")
    }

    fn is_integer(&self, kind: &str) -> bool {
        matches!(kind, "decimal_integer_literal" | "hex_integer_literal")
    }

    /// `m[BITS] = 1` binds nothing; `this.bits = 1` sets a field, which may
    /// be bound to a constant.
    #[cfg(feature = "ast")]
    fn place<'t>(&self, n: Node<'t>) -> Option<Option<Node<'t>>> {
        match n.kind() {
            "array_access" | "method_invocation" => Some(None),
            "field_access" => Some(n.child_by_field_name("field")),
            _ => None,
        }
    }

    #[cfg(feature = "ast")]
    fn collect_bindings(&self, cx: &Ctx<'_>, n: Node<'_>, b: &mut Bindings) {
        let field = |f: &str| n.child_by_field_name(f);
        match n.kind() {
            "variable_declarator" => {
                if let Some(name) = field("name") {
                    cx.bind_or_poison(b, name, field("value"));
                }
            }
            "assignment_expression" => {
                if let Some(left) = field("left") {
                    cx.poison_targets(left, b);
                }
            }
            // `bits++`, `--bits`.
            "update_expression" => cx.poison_targets(n, b),
            // `o instanceof String alg` has a name; every other expression
            // of that kind has none.
            "formal_parameter"
            | "catch_formal_parameter"
            | "enhanced_for_statement"
            | "resource"
            | "enum_constant"
            | "instanceof_expression" => {
                if let Some(name) = field("name") {
                    b.poison(cx.name(name));
                }
            }
            // `alg -> …` and `(alg, q) -> …`; `(String alg) -> …` has formal
            // parameters.
            "lambda_expression" => {
                if let Some(p) = field("parameters").filter(|p| p.kind() != "formal_parameters") {
                    cx.poison_identifiers(p, b);
                }
            }
            // `case String alg`, `P(int bits, var q)`.
            "type_pattern" | "record_pattern_component" => cx.poison_identifiers(n, b),
            _ => {}
        }
    }

    fn rules(&self) -> &'static [Rule] {
        RULES
    }
}
