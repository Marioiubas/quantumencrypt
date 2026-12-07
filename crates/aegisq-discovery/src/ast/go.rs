//! Go (tree-sitter-go).

use super::Syntax;
#[cfg(feature = "ast")]
use super::{engine::named_children, Bindings, Ctx};
use crate::source::Rule;
#[cfg(feature = "ast")]
use tree_sitter::{Language, Node};

pub(super) struct Go;
pub(super) static GO: Go = Go;

/// Go rules live in [`crate::source`].
static RULES: &[Rule] = &[];

impl Syntax for Go {
    fn enabled(&self) -> bool {
        true
    }

    #[cfg(feature = "ast")]
    fn language(&self) -> Language {
        tree_sitter_go::LANGUAGE.into()
    }

    fn is_call(&self, kind: &str) -> bool {
        kind == "call_expression"
    }

    fn is_argument_list(&self, kind: &str) -> bool {
        kind == "argument_list"
    }

    fn is_string(&self, kind: &str) -> bool {
        matches!(kind, "interpreted_string_literal" | "raw_string_literal" | "rune_literal")
    }

    fn is_comment(&self, kind: &str) -> bool {
        kind == "comment"
    }

    fn is_integer(&self, kind: &str) -> bool {
        kind == "int_literal"
    }

    #[cfg(feature = "ast")]
    fn collect_bindings(&self, cx: &Ctx<'_>, n: Node<'_>, b: &mut Bindings) {
        let field = |f: &str| n.child_by_field_name(f);
        match n.kind() {
            "const_spec" | "var_spec" => {
                let mut c = n.walk();
                let names: Vec<Node> = n.children_by_field_name("name", &mut c).collect();
                let values: Vec<Node> = field("value").map(named_children).unwrap_or_default();
                for (i, name) in names.iter().enumerate() {
                    let v = if names.len() == values.len() { values.get(i).copied() } else { None };
                    cx.bind_or_poison(b, *name, v);
                }
            }
            "short_var_declaration" => {
                let names = field("left").map(named_children).unwrap_or_default();
                let values = field("right").map(named_children).unwrap_or_default();
                for (i, name) in names.iter().enumerate() {
                    let v = if names.len() == values.len() { values.get(i).copied() } else { None };
                    cx.bind_or_poison(b, *name, v);
                }
            }
            "assignment_statement" | "inc_statement" | "dec_statement" | "range_clause" => {
                if let Some(left) = field("left") {
                    cx.poison_identifiers(left, b);
                } else {
                    cx.poison_identifiers(n, b);
                }
            }
            "parameter_declaration" | "variadic_parameter_declaration" => {
                let mut c = n.walk();
                for name in n.children_by_field_name("name", &mut c) {
                    b.poison(cx.text(name));
                }
            }
            _ => {}
        }
    }

    fn rules(&self) -> &'static [Rule] {
        RULES
    }
}
