//! Java (tree-sitter-java). Kotlin, Scala and Groovy share the JVM pattern
//! rules but have no grammar here, so they stay line-based.

use super::Syntax;
#[cfg(feature = "ast")]
use super::{Bindings, Ctx};
use crate::source::Rule;
#[cfg(feature = "ast")]
use tree_sitter::{Language, Node};

pub(super) struct Java;
pub(super) static JAVA: Java = Java;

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
                    cx.poison_identifiers(left, b);
                }
            }
            "formal_parameter" | "catch_formal_parameter" | "enhanced_for_statement" => {
                if let Some(name) = field("name") {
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
