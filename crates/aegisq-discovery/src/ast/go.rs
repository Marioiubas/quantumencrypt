//! Go (tree-sitter-go).

use super::Syntax;
#[cfg(feature = "ast")]
use super::{engine::named_children, Bindings, Ctx, Scope};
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

    #[cfg(feature = "ast")]
    fn scope<'t>(&self, _cx: &Ctx<'_>, n: Node<'t>) -> Option<(Node<'t>, Scope)> {
        matches!(
            n.kind(),
            "block"
                | "function_declaration"
                | "method_declaration"
                | "func_literal"
                | "if_statement"
                | "for_statement"
                | "expression_switch_statement"
                | "type_switch_statement"
                | "expression_case"
                | "default_case"
                | "type_case"
                | "communication_case"
        )
        .then_some((n, Scope::Sequence))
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

    /// `m[Bits] = 1` and `cfg.bits = 1` bind no name of the file.
    #[cfg(feature = "ast")]
    fn place<'t>(&self, n: Node<'t>) -> Option<Option<Node<'t>>> {
        matches!(n.kind(), "index_expression" | "slice_expression" | "selector_expression" | "call_expression" | "composite_literal")
            .then_some(None)
    }

    #[cfg(feature = "ast")]
    fn collect_bindings(&self, cx: &Ctx<'_>, n: Node<'_>, b: &mut Bindings) {
        let field = |f: &str| n.child_by_field_name(f);
        match n.kind() {
            "const_spec" | "var_spec" => {
                let mut c = n.walk();
                // The field holds the commas between the names as well.
                let names: Vec<Node> = n.children_by_field_name("name", &mut c).filter(|x| x.is_named()).collect();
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
            "assignment_statement" | "inc_statement" | "dec_statement" => cx.poison_targets(field("left").unwrap_or(n), b),
            // `for i := range xs`, `case bits := <-ch`: a range or receive
            // without a left side binds nothing.
            "range_clause" | "receive_statement" => {
                if let Some(left) = field("left") {
                    cx.poison_targets(left, b);
                }
            }
            // `switch bits := x.(type)`
            "type_switch_statement" => {
                if let Some(alias) = field("alias") {
                    cx.poison_targets(alias, b);
                }
            }
            // `&bits`: whoever gets the address can assign to it.
            "unary_expression" if field("operator").is_some_and(|o| o.kind() == "&") => {
                if let Some(v) = field("operand") {
                    cx.poison_targets(v, b);
                }
            }
            "function_declaration" => {
                if let Some(name) = field("name") {
                    b.define(cx.name(name));
                }
            }
            "parameter_declaration" | "variadic_parameter_declaration" => {
                let mut c = n.walk();
                for name in n.children_by_field_name("name", &mut c) {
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
