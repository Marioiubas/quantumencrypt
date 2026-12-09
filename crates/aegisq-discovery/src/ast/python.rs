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

    /// `string` only: an implicitly concatenated string
    /// (`concatenated_string`) is walked into, so each part is a string of
    /// its own and a comment between parts is a comment (PR-ast-1).
    fn is_string(&self, kind: &str) -> bool {
        kind == "string"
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
    /// class or function, or a bare string used as a comment; also each part
    /// of an implicitly concatenated string that is one.
    #[cfg(feature = "ast")]
    fn is_docstring(&self, n: Node<'_>) -> bool {
        let n = match n.parent() {
            Some(p) if p.kind() == "concatenated_string" => p,
            _ => n,
        };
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

#[cfg(all(test, feature = "ast"))]
mod tests {
    use crate::ast::{analyze, Grammar};

    /// PR-ast-1: a comment between the parts of an implicitly concatenated
    /// string is a comment, not part of a string literal; the parts stay
    /// string literals.
    #[test]
    fn comments_inside_implicit_concatenation_are_comments() {
        let src = "u = (\"https://a.example\"  # see https://api.openai.com/v1\n     \"/path\")\nv = \"x\" \"y\"\n";
        let a = analyze(Grammar::Python, src).expect("analysis");
        let comment = src.find("# see").unwrap();
        assert!(a.in_comment(comment + 8));
        assert!(!a.in_string_literal(comment + 8));
        assert!(a.is_inert(comment + 8));
        for part in ["https://a.example", "/path", "x\" \"y"] {
            let at = src.find(part).unwrap();
            assert!(a.in_string_literal(at), "{part}");
        }
        let any = regex::Regex::new(r"(?s).+").unwrap();
        let literals: Vec<&str> = a.string_literal_matches(src, &any).into_iter().map(|r| &src[r]).collect();
        assert_eq!(literals, ["\"https://a.example\"", "\"/path\"", "\"x\"", "\"y\""]);
    }

    /// A concatenated docstring stays documentation.
    #[test]
    fn concatenated_docstrings_are_not_literals() {
        let src = "def f():\n    \"gpt-4o \" \"docs\"\n    return 1\n";
        let a = analyze(Grammar::Python, src).expect("analysis");
        assert!(!a.in_string_literal(src.find("gpt").unwrap()));
        assert!(a.is_inert(src.find("gpt").unwrap()));
    }
}
