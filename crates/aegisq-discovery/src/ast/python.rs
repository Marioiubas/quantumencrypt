//! Python (tree-sitter-python).

use super::Syntax;
#[cfg(feature = "ast")]
use super::{Bindings, Ctx};
use crate::source::Rule;
#[cfg(feature = "ast")]
use tree_sitter::{Language, Node};

pub(super) struct Python;
pub(super) static PYTHON: Python = Python;

/// Python rules live in [`crate::source`].
static RULES: &[Rule] = &[];

impl Syntax for Python {
    fn enabled(&self) -> bool {
        true
    }

    #[cfg(feature = "ast")]
    fn language(&self) -> Language {
        tree_sitter_python::LANGUAGE.into()
    }

    fn is_call(&self, kind: &str) -> bool {
        kind == "call"
    }

    fn is_argument_list(&self, kind: &str) -> bool {
        kind == "argument_list"
    }

    fn is_string(&self, kind: &str) -> bool {
        matches!(kind, "string" | "concatenated_string")
    }

    fn is_comment(&self, kind: &str) -> bool {
        kind == "comment"
    }

    fn is_integer(&self, kind: &str) -> bool {
        kind == "integer"
    }

    fn is_bindable_string(&self, kind: &str) -> bool {
        kind == "string"
    }

    /// A string that is a statement on its own: a docstring of a module,
    /// class or function, or a bare string used as a comment.
    #[cfg(feature = "ast")]
    fn is_docstring(&self, n: Node<'_>) -> bool {
        n.parent().is_some_and(|p| p.kind() == "expression_statement" && p.named_child_count() == 1)
    }

    #[cfg(feature = "ast")]
    fn named_argument_value<'t>(&self, arg: Node<'t>) -> Option<Node<'t>> {
        if arg.kind() == "keyword_argument" {
            arg.child_by_field_name("value")
        } else {
            None
        }
    }

    #[cfg(feature = "ast")]
    fn collect_bindings(&self, cx: &Ctx<'_>, n: Node<'_>, b: &mut Bindings) {
        let field = |f: &str| n.child_by_field_name(f);
        match n.kind() {
            "assignment" => {
                if let Some(left) = field("left") {
                    if left.kind() == "identifier" {
                        cx.bind_or_poison(b, left, field("right"));
                    } else {
                        cx.poison_identifiers(left, b);
                    }
                }
            }
            "augmented_assignment" | "for_statement" => {
                if let Some(left) = field("left") {
                    cx.poison_identifiers(left, b);
                }
            }
            "parameters" | "lambda_parameters" => cx.poison_identifiers(n, b),
            _ => {}
        }
    }

    fn rules(&self) -> &'static [Rule] {
        RULES
    }
}
