//! Rust (tree-sitter-rust).
//!
//! Registered but not enabled: `.rs` files keep line rules only. Workstream
//! 06-03-ast-rust fills in the node kinds, the constant-assignment matcher
//! (consts and statics) and the rule table, and turns `enabled` on together
//! with its syntax cases and fuzz target, and adds this file to the G-SEC
//! gated paths (docs/REVIEW_GATES.md, scripts/check_review_gates.py) and a
//! T5b note in docs/THREAT_MODEL.md.

use super::Syntax;
#[cfg(feature = "ast")]
use super::{Bindings, Ctx};
use crate::source::Rule;
#[cfg(feature = "ast")]
use tree_sitter::{Language, Node};

pub(super) struct Rust;
pub(super) static RUST: Rust = Rust;

static RULES: &[Rule] = &[];

impl Syntax for Rust {
    fn enabled(&self) -> bool {
        false
    }

    #[cfg(feature = "ast")]
    fn language(&self) -> Language {
        tree_sitter_rust::LANGUAGE.into()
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
