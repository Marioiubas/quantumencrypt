//! When one decision is looser than another: the relation the org floor is
//! tested with (docs/FORMAL_POLICY_SPEC.md S-11.6), shared by `data_floor.rs`
//! and `data_bounded.rs`. It is written here and not taken from the engine,
//! so that a mistake in the engine's own comparison does not hide itself.

use aegisq_policy::data::engine::{Decision, Effects, Obligation};
use aegisq_policy::data::format::Outcome;

/// Whether every obligation of `before` is asked for by `after` (part, kind
/// and categories; which flow asks is no protection).
pub fn held(after: &[Obligation], before: &[Obligation]) -> bool {
    before.iter().all(|o| {
        after.iter().any(|h| {
            h.part == o.part
                && h.kind == o.kind
                && match (&h.categories, &o.categories) {
                    (None, _) => true,
                    (Some(_), None) => false,
                    (Some(h), Some(c)) => c.iter().all(|c| h.contains(c)),
                }
        })
    })
}

/// How `e`, a decision with the project's policy, loosens `o`, the org's
/// own for the same facts. `direct` is the org's decision of the same
/// request sent straight to a destination.
pub fn broken(o: &Decision, e: &Decision, direct: &dyn Fn(&str) -> Decision) -> Option<&'static str> {
    let rank = |o: Outcome| o.restrictiveness();
    let none = Effects::default();
    if rank(e.outcome) < rank(o.outcome) {
        return Some("outcome");
    }
    if rank(e.would_be) < rank(o.would_be) {
        return Some("would-be");
    }
    if e.outcome == Outcome::Deny {
        return None;
    }
    if !held(&e.obligations, &o.obligations) {
        return Some("obligation");
    }
    let (we, wo) = (e.would_be_effects.as_ref().unwrap_or(&none), o.would_be_effects.as_ref().unwrap_or(&none));
    if e.would_be == o.would_be
        && e.outcome == o.outcome
        && (!held(&we.obligations, &wo.obligations) || !wo.reroute_to.iter().all(|t| we.reroute_to.contains(t)))
    {
        return Some("would-be-effect");
    }
    if let Some(t) = e.reroute_to.as_deref() {
        if o.outcome == Outcome::Reroute {
            return (o.reroute_to.as_deref() != Some(t)).then_some("target");
        }
        let d = direct(t);
        if matches!(d.outcome, Outcome::Deny | Outcome::Reroute) {
            return Some("target-refuses");
        }
        if !held(&e.obligations, &d.obligations) {
            return Some("target-obligation");
        }
    }
    None
}
