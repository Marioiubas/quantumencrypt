//! TypeScript, TSX and JavaScript (tree-sitter-typescript and
//! tree-sitter-javascript, which also parses JSX).
//!
//! Registered but not enabled: `.ts`, `.mts`, `.cts`, `.tsx`, `.js`, `.jsx`,
//! `.mjs` and `.cjs` files keep line rules only. Workstream 06-01-ast-tsjs
//! fills in the node kinds, the constant-assignment matcher and the rule
//! table, and turns `enabled` on together with its syntax cases and fuzz
//! target, and adds this file to the G-SEC gated paths (docs/REVIEW_GATES.md,
//! scripts/check_review_gates.py) and a T5b note in docs/THREAT_MODEL.md.

use super::Syntax;
#[cfg(feature = "ast")]
use super::{Bindings, Ctx};
use crate::source::Rule;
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

/// One table for all three dialects (they share `source::Lang::Js`).
static RULES: &[Rule] = &[];

impl Syntax for TsJs {
    fn enabled(&self) -> bool {
        false
    }

    #[cfg(feature = "ast")]
    fn language(&self) -> Language {
        match self.0 {
            Dialect::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Dialect::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Dialect::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        }
    }

    fn is_call(&self, _kind: &str) -> bool {
        false
    }

    fn is_argument_list(&self, _kind: &str) -> bool {
        false
    }

    fn is_string(&self, _kind: &str) -> bool {
        false
    }

    fn is_comment(&self, _kind: &str) -> bool {
        false
    }

    fn is_integer(&self, _kind: &str) -> bool {
        false
    }

    #[cfg(feature = "ast")]
    fn collect_bindings(&self, _cx: &Ctx<'_>, _n: Node<'_>, _b: &mut Bindings) {}

    fn rules(&self) -> &'static [Rule] {
        RULES
    }
}
