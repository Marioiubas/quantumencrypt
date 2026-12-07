//! C# (tree-sitter-c-sharp).
//!
//! Registered but not enabled: `.cs` files keep line rules only. Workstream
//! 06-02-ast-csharp fills in the node kinds, the constant-assignment matcher
//! and the rule table, and turns `enabled` on together with its syntax cases
//! and fuzz target, and adds this file to the G-SEC gated paths
//! (docs/REVIEW_GATES.md, scripts/check_review_gates.py) and a T5b note in
//! docs/THREAT_MODEL.md.

use super::Syntax;
#[cfg(feature = "ast")]
use super::{Bindings, Ctx};
use crate::source::Rule;
#[cfg(feature = "ast")]
use tree_sitter::{Language, Node};

pub(super) struct CSharp;
pub(super) static CSHARP: CSharp = CSharp;

static RULES: &[Rule] = &[];

impl Syntax for CSharp {
    fn enabled(&self) -> bool {
        false
    }

    #[cfg(feature = "ast")]
    fn language(&self) -> Language {
        tree_sitter_c_sharp::LANGUAGE.into()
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
