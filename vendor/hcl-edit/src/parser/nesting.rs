//! Nesting depth tracking which prevents the recursive parser from overflowing the stack on deeply
//! nested input.

use super::prelude::*;

use crate::expr::{Expression, Object, ObjectKey};
use crate::template::ForTemplateExpr;
use crate::visit::{visit_for_template_expr, Visit};

use winnow::combinator::{cut_err, fail};

/// The maximum nesting depth of expressions, templates and blocks.
///
/// Root expressions like attribute values do not count towards the nesting depth, only the
/// expressions, templates and blocks nested within them do.
///
/// Input exceeding this limit is rejected with a parse error instead of overflowing the stack.
pub(super) const MAX_NESTING_DEPTH: usize = 64;

/// The maximum number of binary operations on any path through an expression tree.
///
/// Chained binary operators are parsed iteratively, but produce a left-deep expression tree with
/// one level per operator which is traversed recursively after parsing (e.g. when converting,
/// formatting or dropping it). Since operands may contain binary operations themselves, the
/// operators of nested chains add up.
///
/// Input exceeding this limit is rejected with a parse error instead of producing an expression
/// tree that overflows the stack when traversed.
pub(super) const MAX_OPERATOR_DEPTH: usize = 128;

/// AegisQ patch: the maximum work spent on comparing object keys in one input.
///
/// The keys of an object are kept in a list and each new key is compared with all of them, so the
/// time grows with the square of their number. An object with 5,000 short keys stays below the
/// limit. Input exceeding it is rejected with a parse error.
pub(super) const MAX_KEY_COMPARISONS: usize = 1 << 25;

/// Nesting state of the parser, tracked as part of the parser input state.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct NestingState {
    /// The number of nested levels the parser is currently in.
    depth: usize,
    /// The maximum operator depth of the expressions parsed within the current operator depth
    /// scope.
    operator_depth: usize,
    /// AegisQ patch: the work spent on comparing object keys so far, in the whole input.
    key_comparisons: usize,
}

/// Runs `parser` one nesting level deeper within its own operator depth scope (see
/// [`operator_scope`]).
///
/// The nesting depth is restored afterwards, regardless of whether parsing succeeded or not.
///
/// # Errors
///
/// Returns a cut error if the maximum nesting depth would be exceeded.
pub(super) fn nested<'i, P, O>(parser: P) -> impl ModalParser<Input<'i>, O, ContextError>
where
    P: ModalParser<Input<'i>, O, ContextError>,
{
    let mut parser = operator_scope(parser);

    move |input: &mut Input<'i>| {
        let depth = input.state.depth;

        if depth >= MAX_NESTING_DEPTH {
            // Keep the description in sync with `MAX_NESTING_DEPTH`.
            return cut_err(fail)
                .context(StrContext::Label("nesting depth"))
                .context(StrContext::Expected(StrContextValue::Description(
                    "at most 64 nested levels",
                )))
                .parse_next(input);
        }

        input.state.depth = depth + 1;
        let result = parser.parse_next(input);
        // The nesting state is not part of the input checkpoint and is thus not restored when the
        // parser backtracks, so it must always be restored explicitly.
        input.state.depth = depth;
        result
    }
}

/// Runs `parser` within its own operator depth scope without increasing the nesting depth.
///
/// The operator depth starts at zero within the scope and the operator depth of everything parsed
/// by `parser` is propagated to the enclosing scope afterwards, so that the operators of sibling
/// expressions do not add up.
pub(super) fn operator_scope<'i, P, O>(
    mut parser: P,
) -> impl ModalParser<Input<'i>, O, ContextError>
where
    P: ModalParser<Input<'i>, O, ContextError>,
{
    move |input: &mut Input<'i>| {
        let operator_depth = input.state.operator_depth;
        input.state.operator_depth = 0;
        let result = parser.parse_next(input);
        input.state.operator_depth = operator_depth.max(input.state.operator_depth);
        result
    }
}

/// Checks that a chain of `operators` binary operators on top of the operands parsed within the
/// current operator depth scope does not exceed the maximum operator depth.
///
/// # Errors
///
/// Returns a cut error at `operator_start` if the maximum operator depth is exceeded.
pub(super) fn check_operator_depth<'i>(
    input: &mut Input<'i>,
    operators: usize,
    operator_start: &<Input<'i> as Stream>::Checkpoint,
) -> ModalResult<()> {
    if input.state.operator_depth + operators > MAX_OPERATOR_DEPTH {
        input.reset(operator_start);

        // Keep the description in sync with `MAX_OPERATOR_DEPTH`.
        return cut_err(fail)
            .context(StrContext::Label("binary operation"))
            .context(StrContext::Expected(StrContextValue::Description(
                "at most 128 chained binary operators",
            )))
            .parse_next(input);
    }

    Ok(())
}

/// Records that a chain of `operators` binary operators was built on top of the operands parsed
/// within the current operator depth scope.
pub(super) fn add_operator_depth(input: &mut Input, operators: usize) {
    input.state.operator_depth += operators;
}

/// AegisQ patch: whether there is an object anywhere in `expr`.
fn has_object(expr: &Expression) -> bool {
    struct Finder(bool);

    impl Visit for Finder {
        fn visit_object(&mut self, _: &Object) {
            self.0 = true;
        }

        // The function that this stands for leaves the collection out.
        fn visit_for_template_expr(&mut self, node: &ForTemplateExpr) {
            self.visit_expr(&node.collection_expr);
            visit_for_template_expr(self, node);
        }
    }

    let mut finder = Finder(false);
    finder.visit_expr(expr);
    finder.0
}

/// AegisQ patch: charges the comparison of an object `key` of `key_len` bytes with the `keys`
/// before it, once to look for a duplicate and once to insert it.
///
/// # Errors
///
/// Returns a cut error at `key_start` if the maximum is exceeded, or if a key after the first one
/// has an object in it.
pub(super) fn check_object_key<'i>(
    input: &mut Input<'i>,
    keys: usize,
    key: &ObjectKey,
    key_len: usize,
    key_start: &<Input<'i> as Stream>::Checkpoint,
) -> ModalResult<()> {
    // Long keys take longer to compare when they are alike: a name or a text as one piece, and any
    // other expression node by node. That of two objects has no useful bound, and Terraform takes
    // only a text, a number or a boolean for a key. So there is at most one with an object in it, the
    // first, and what it is compared with has none.
    let steps = match key {
        ObjectKey::Ident(_) | ObjectKey::Expression(Expression::String(_)) => key_len / 32,
        ObjectKey::Expression(expr) if has_object(expr) => usize::MAX,
        ObjectKey::Expression(_) => key_len / 2,
    };
    let work = keys.saturating_mul(2).saturating_mul(steps.saturating_add(1));
    input.state.key_comparisons = input.state.key_comparisons.saturating_add(work);

    if input.state.key_comparisons > MAX_KEY_COMPARISONS {
        input.reset(key_start);

        return cut_err(fail)
            .context(StrContext::Label("object item"))
            .context(StrContext::Expected(StrContextValue::Description(
                "fewer object keys",
            )))
            .parse_next(input);
    }

    Ok(())
}
