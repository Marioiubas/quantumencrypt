//! Python (tree-sitter-python).

use super::Syntax;
#[cfg(feature = "ast")]
use super::{engine::named_children, Bindings, Ctx, Scope};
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

    /// A class attribute is seen in the class body, not in the methods.
    #[cfg(feature = "ast")]
    fn scope<'t>(&self, _cx: &Ctx<'_>, n: Node<'t>) -> Option<(Node<'t>, Scope)> {
        match n.kind() {
            "function_definition" | "lambda" => Some((n, Scope::Function)),
            "class_definition" => Some((n, Scope::Body)),
            _ => None,
        }
    }

    /// Python reads a name in its NFKC form (language reference, 2.3), in
    /// which full-width, mathematical, superscript and other variants of a
    /// letter are that letter.
    fn is_respelled(&self, c: char) -> bool {
        matches!(c,
            '\u{aa}' | '\u{b2}' | '\u{b3}' | '\u{b9}' | '\u{ba}' | '\u{132}'..='\u{133}' | '\u{17f}' | '\u{1c7}'..='\u{1cc}'
            | '\u{1f1}'..='\u{1f3}' | '\u{2b0}'..='\u{2b8}' | '\u{2e1}'..='\u{2e3}' | '\u{1d2c}'..='\u{1d9c}' | '\u{2070}'..='\u{209c}'
            | '\u{2100}'..='\u{218b}' | '\u{2460}'..='\u{24ff}' | '\u{2c7c}'..='\u{2c7d}' | '\u{fb00}'..='\u{fb06}'
            | '\u{ff01}'..='\u{ff5e}' | '\u{1d400}'..='\u{1d7ff}' | '\u{1f100}'..='\u{1f1ff}' | '\u{1fbf0}'..='\u{1fbf9}')
    }

    fn is_argument_list(&self, kind: &str) -> bool {
        kind == "argument_list"
    }

    /// `string` only: an implicitly concatenated string
    /// (`concatenated_string`) is walked into, so each part is a string of
    /// its own and a comment between parts is a comment (PR-ast-1). An
    /// f-string or t-string with interpolated code is walked into too, and
    /// its quotes and text are the strings.
    fn is_string(&self, kind: &str) -> bool {
        matches!(kind, "string" | "string_start" | "string_content" | "string_end")
    }

    /// The parts of a string are text only in one: the grammar can leave
    /// them on their own in a damaged file.
    #[cfg(feature = "ast")]
    fn is_text(&self, n: Node<'_>) -> bool {
        if n.kind() != "string" {
            return n.parent().is_some_and(|p| p.kind() == "string");
        }
        let mut c = n.walk();
        let interpolated = n.children(&mut c).any(|ch| self.is_interpolation(ch.kind()));
        !interpolated
    }

    /// `seen[BITS] = 1` binds nothing; `self.bits = 1` sets an attribute,
    /// which the class may have bound to a constant.
    #[cfg(feature = "ast")]
    fn place<'t>(&self, n: Node<'t>) -> Option<Option<Node<'t>>> {
        match n.kind() {
            "subscript" | "call" => Some(None),
            "attribute" => Some(n.child_by_field_name("attribute")),
            _ => None,
        }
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
        let within = |n: Node<'_>, kind: &str| n.parent().is_some_and(|p| p.kind() == kind);
        let n = if within(n, "string") { n.parent().unwrap_or(n) } else { n };
        let n = if within(n, "concatenated_string") { n.parent().unwrap_or(n) } else { n };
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
                        cx.poison_targets(left, b);
                    }
                }
            }
            // Loops, comprehensions and `type X = …`.
            "augmented_assignment" | "for_statement" | "for_in_clause" | "type_alias_statement" => {
                if let Some(left) = field("left") {
                    cx.poison_targets(left, b);
                }
            }
            // `(X := …)`
            "named_expression" => {
                if let Some(name) = field("name") {
                    cx.poison_targets(name, b);
                }
            }
            // `with … as X`, `except … as X`.
            "as_pattern_target" | "delete_statement" => cx.poison_targets(n, b),
            // Python 2's `except E, X:` binds `X`.
            "except_clause" => {
                let mut c = n.walk();
                for bound in n.children_by_field_name("value", &mut c).skip(1) {
                    cx.poison_targets(bound, b);
                }
            }
            // What a `case` captures, and the names it only compares with:
            // the grammar does not tell `case X` from `case P(…)`.
            "case_pattern" => cx.poison_identifiers(n, b),
            "import_statement" | "import_from_statement" => {
                let mut c = n.walk();
                for name in n.children_by_field_name("name", &mut c) {
                    let bound = match name.child_by_field_name("alias") {
                        Some(alias) => Some(alias),
                        // `import a.b` binds `a`.
                        None => name.named_child(0),
                    };
                    if let Some(bound) = bound {
                        b.poison(cx.name(bound));
                    }
                }
            }
            "wildcard_import" => b.import_all(n.start_position().row + 1),
            "function_definition" | "class_definition" => {
                if let Some(name) = field("name") {
                    b.define(cx.name(name));
                }
                if let Some(types) = field("type_parameters") {
                    cx.poison_identifiers(types, b);
                }
            }
            // The names only: a default value or an annotation is read.
            "parameters" | "lambda_parameters" => {
                for p in named_children(n) {
                    let name = match p.kind() {
                        "default_parameter" | "typed_default_parameter" => p.child_by_field_name("name"),
                        "typed_parameter" => p.named_child(0),
                        _ => Some(p),
                    };
                    if let Some(name) = name {
                        cx.poison_targets(name, b);
                    }
                }
            }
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
