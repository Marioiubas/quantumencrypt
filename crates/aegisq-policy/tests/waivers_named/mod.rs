//! What `Decision::waivers` promises (U10b-2): a decision names the waivers
//! without which it would be another, and no waiver that it does not name
//! changes it.

use aegisq_policy::data::engine::{self, Decision, Facts};
use aegisq_policy::data::format::DataPolicy;

/// Check the waivers that `d`, the decision of `p` for `f`, names. `model`
/// are the waivers that the resolver's reference model names: those of the
/// cells whose decision stands. The engine names those, and more only where
/// the decision is another without them. Returns whether it named more.
pub fn check(p: &mut DataPolicy, f: &Facts, d: &Decision, model: &[String]) -> bool {
    // Without the lists of what took part or was not lowered, which a rule of another class or
    // policy may join when a waiver no longer lowers it.
    let bare = |d: Decision| Decision { rules: Vec::new(), not_lowered: Vec::new(), exercised: Default::default(), ..d };
    let of = |d: &Decision| bare(d.clone());
    assert!(model.iter().all(|w| d.waivers.contains(w)), "the model names {model:?}: {d:?}\n{f:?}");
    let more = d.waivers.len() > model.len();
    if more {
        let (kept, rest): (Vec<_>, Vec<_>) =
            std::mem::take(&mut p.file.waiver).into_iter().enumerate().partition(|(_, w)| model.contains(&w.id));
        let (at, kept): (Vec<usize>, Vec<_>) = kept.into_iter().unzip();
        p.file.waiver = kept;
        let e = engine::evaluate(p, f);
        let differs = (e.outcome, e.would_be, e.effective_class, &e.reroute_to, &e.obligations, &e.would_be_effects)
            != (d.outcome, d.would_be, d.effective_class, &d.reroute_to, &d.obligations, &d.would_be_effects);
        assert!(differs, "named beyond {model:?} and changes nothing: {d:?}\nwithout {e:?}\n{f:?}");
        let mut all: Vec<_> = at.into_iter().zip(std::mem::take(&mut p.file.waiver)).chain(rest).collect();
        all.sort_by_key(|(n, _)| *n);
        p.file.waiver = all.into_iter().map(|(_, w)| w).collect();
    }
    for n in 0..p.file.waiver.len() {
        if !d.waivers.contains(&p.file.waiver[n].id) {
            let w = p.file.waiver.remove(n);
            assert_eq!(bare(engine::evaluate(p, f)), of(d), "{} is not named and changes the decision\n{f:?}", w.id);
            p.file.waiver.insert(n, w);
        }
    }
    more
}
