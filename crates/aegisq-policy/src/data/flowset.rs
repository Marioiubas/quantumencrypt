//! Sets of flows, for the decision engine (`super::engine`): which flows of
//! a policy name a value, as one bit a flow.
//!
//! A request is decided from two questions asked of many flows, parts and
//! categories at a time: which flows match a view, and whether one of them
//! covers a value. Asked flow by flow, value by value, a policy and a
//! fixture of a few hundred kilobytes each took minutes (U10b-1). Turned
//! round once per policy ([`Index`]), each question is a few operations on
//! whole sets.
//!
//! What it means for one flow to match or to cover is said, and tested, in
//! `super::engine` (`flow_covers` and its siblings) and in the resolver's
//! reference model, which uses nothing of this file.

use super::format::{Flow, Outcome, TransformKind, UNCATEGORISED_CATEGORY};
use std::collections::HashMap;

/// Flows of one policy, by their position in its file. Sets that are
/// combined are of the same policy. (The engine also numbers categories
/// with it.)
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FlowSet(Vec<u64>);

impl FlowSet {
    pub fn none(flows: usize) -> FlowSet {
        FlowSet(vec![0; flows.div_ceil(64)])
    }

    pub fn insert(&mut self, i: usize) {
        self.0[i / 64] |= 1 << (i % 64);
    }

    pub fn contains(&self, i: usize) -> bool {
        self.0[i / 64] & (1 << (i % 64)) != 0
    }

    pub fn or(mut self, other: &FlowSet) -> FlowSet {
        self.add(other);
        self
    }

    pub fn and(mut self, other: &FlowSet) -> FlowSet {
        self.0.iter_mut().zip(&other.0).for_each(|(a, b)| *a &= b);
        self
    }

    pub fn add(&mut self, other: &FlowSet) {
        self.0.iter_mut().zip(&other.0).for_each(|(a, b)| *a |= b);
    }

    pub fn remove(&mut self, flows: &[usize]) {
        flows.iter().for_each(|i| self.0[i / 64] &= !(1 << (i % 64)));
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|w| *w == 0)
    }

    pub fn meets(&self, other: &FlowSet) -> bool {
        self.0.iter().zip(&other.0).any(|(a, b)| a & b != 0)
    }

    pub fn within(&self, other: &FlowSet) -> bool {
        self.0.iter().zip(&other.0).all(|(a, b)| a & !b == 0)
    }

    /// The positions, in file order.
    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().enumerate().flat_map(|(n, w)| {
            let mut left = *w;
            std::iter::from_fn(move || {
                let bit = left.checked_ilog2().map(|_| left.trailing_zeros() as usize)?;
                left &= left - 1;
                Some(n * 64 + bit)
            })
        })
    }
}

/// One list that a flow may give, turned round.
#[derive(Debug)]
pub(super) struct Lists<'a> {
    flows: usize,
    /// For each value, the flows whose list names it.
    named: HashMap<&'a str, Vec<usize>>,
    /// The flows that leave the list out.
    absent: FlowSet,
}

impl<'a> Lists<'a> {
    fn new(flows: usize, lists: impl Iterator<Item = Option<&'a Vec<String>>>) -> Lists<'a> {
        let mut out = Lists { flows, named: HashMap::new(), absent: FlowSet::none(flows) };
        for (i, l) in lists.enumerate() {
            match l {
                Some(l) => l.iter().for_each(|v| out.named.entry(v).or_default().push(i)),
                None => out.absent.insert(i),
            }
        }
        out
    }

    pub fn absent(&self) -> &FlowSet {
        &self.absent
    }

    /// The flows that name `v`.
    pub fn naming(&self, v: &str) -> FlowSet {
        let mut out = FlowSet::none(self.flows);
        self.named.get(v).into_iter().flatten().for_each(|i| out.insert(*i));
        out
    }

    /// The flows that name one of `values` or leave the list out.
    pub fn any_of<'v>(&self, values: impl IntoIterator<Item = &'v String>) -> FlowSet {
        let mut out = self.absent.clone();
        values.into_iter().flat_map(|v| self.named.get(v.as_str()).into_iter().flatten()).for_each(|i| out.insert(*i));
        out
    }

    /// The values that some flow of `flows` names.
    pub fn named_by<'s>(&'s self, flows: &'s FlowSet) -> impl Iterator<Item = &'a str> + 's {
        self.named.iter().filter(|(_, l)| l.iter().any(|i| flows.contains(*i))).map(|(v, _)| *v)
    }
}

/// The flows of a policy by what they name.
#[derive(Debug)]
pub(super) struct Index<'a> {
    pub flows: &'a [Flow],
    pub categories: Lists<'a>,
    pub sources: Lists<'a>,
    pub detected: Lists<'a>,
    /// `transform.categories`; absent for a flow without a transform too.
    pub transformed: Lists<'a>,
    /// The flows whose outcome is `allow-with-transform`.
    pub transforms: FlowSet,
    /// The flows whose outcome is `reroute`.
    pub reroutes: FlowSet,
    /// The flows with a transform of each kind.
    pub drops: FlowSet,
    pub redacts: FlowSet,
}

impl<'a> Index<'a> {
    pub fn new(flows: &'a [Flow]) -> Index<'a> {
        let n = flows.len();
        let set = |keep: &dyn Fn(&Flow) -> bool| {
            let mut s = FlowSet::none(n);
            flows.iter().enumerate().filter(|(_, f)| keep(f)).for_each(|(i, _)| s.insert(i));
            s
        };
        let kind = |k: TransformKind| set(&|f| f.transform.as_ref().is_some_and(|t| t.kind.0 == k));
        Index {
            flows,
            categories: Lists::new(n, flows.iter().map(|f| f.matcher.categories.as_ref())),
            sources: Lists::new(n, flows.iter().map(|f| f.matcher.source.as_ref())),
            detected: Lists::new(n, flows.iter().map(|f| f.matcher.detected.as_ref())),
            transformed: Lists::new(n, flows.iter().map(|f| f.transform.as_ref().and_then(|t| t.categories.as_ref()))),
            transforms: set(&|f| f.outcome == Outcome::AllowWithTransform),
            reroutes: set(&|f| f.outcome == Outcome::Reroute),
            drops: kind(TransformKind::DropField),
            redacts: kind(TransformKind::Redact),
        }
    }

    /// The flows whose match covers category `c` (`super::engine::flow_covers`
    /// without the transform): `uncategorised` only by name (W1-19c).
    pub fn addressing(&self, c: &str) -> FlowSet {
        let named = self.categories.naming(c);
        if c == UNCATEGORISED_CATEGORY {
            named
        } else {
            named.or(self.categories.absent())
        }
    }

    /// The flows that cover category `c` with their own outcome: a transform
    /// flow only where its transform reaches `c`.
    pub fn covering(&self, c: &str) -> FlowSet {
        let mut reaching = self.reaching(c);
        (0..self.flows.len()).filter(|i| self.flows[*i].outcome != Outcome::AllowWithTransform).for_each(|i| reaching.insert(i));
        self.addressing(c).and(&reaching)
    }

    /// The flows whose transform reaches category `c`: `transform.categories`
    /// names it or is absent.
    pub fn reaching(&self, c: &str) -> FlowSet {
        self.transformed.naming(c).or(self.transformed.absent())
    }
}

#[cfg(test)]
mod tests {
    use super::super::engine;
    use super::super::format::{self, Document};
    use super::*;

    #[test]
    fn sets_hold_what_was_put_in() {
        let mut s = FlowSet::none(130);
        for i in [129, 0, 63, 64, 5] {
            s.insert(i);
        }
        assert_eq!(s.iter().collect::<Vec<_>>(), [0, 5, 63, 64, 129]);
        let mut t = FlowSet::none(130);
        t.insert(64);
        assert!(t.within(&s) && !s.within(&t) && s.meets(&t) && !t.is_empty() && FlowSet::none(130).is_empty());
        assert_eq!(s.clone().and(&t), t);
        assert_eq!(t.or(&s), s);
        assert!(!FlowSet::none(0).meets(&FlowSet::none(0)));
    }

    /// The index answers as the rules for one flow do.
    #[test]
    fn the_index_and_the_rule_for_one_flow_agree() {
        let lists = |key: &str, values: [&str; 2]| {
            [String::new(), format!("{key} = [\"{}\"]", values[0]), format!("{key} = [\"{}\", \"{}\"]", values[0], values[1])]
        };
        let outcomes = [
            "outcome = \"allow\"",
            "outcome = \"deny\"",
            "outcome = \"reroute\"\nreroute_to = \"m\"",
            "transform = { kind = \"redact\" }\noutcome = \"allow-with-transform\"",
            "transform = { kind = \"drop-field\", categories = [\"pii\"] }\noutcome = \"allow-with-transform\"",
        ];
        let mut text = String::from(
            "schema_version = 2\nkind = \"aegisq-policy\"\nlevel = \"org\"\nname = \"Index\"\ndefault_class = \"internal\"\n[categories]\nnames = [\"pii\", \"pci\"]\n",
        );
        for (id, categories) in [("a", "[\"pii\"]"), ("b", "[\"pci\"]")] {
            text +=
                &format!("[[source]]\nid = \"{id}\"\nmatch = {{ tool = [\"{id}\"] }}\nclass = \"internal\"\ncategories = {categories}\n");
        }
        text += "[[destination]]\nid = \"m\"\nkind = \"internal-model\"\nprovider = \"self-hosted\"\napi = \"openai-chat\"\nendpoints = [\"m.invalid:443\"]\nregion = \"eu\"\nretention = \"unknown\"\ntraining_use = \"excluded-by-contract\"\njurisdictions = [\"eu\"]\n\
                 declared_by = \"T\"\ndeclared_on = 2026-01-01\nreview_by = 2027-01-01\ntls = { server_names = [\"m.invalid\"] }\n";
        let mut n = 0;
        for c in lists("categories", ["pii", "uncategorised"]) {
            for s in lists("source", ["a", "b"]) {
                for d in lists("detected", ["email", "iban"]) {
                    for o in outcomes {
                        let m: Vec<&str> = [&c, &s, &d].into_iter().filter(|x| !x.is_empty()).map(String::as_str).collect();
                        text += &format!("[[flow]]\nid = \"f{n}\"\nmatch = {{ {} }}\n{o}\n", m.join(", "));
                        n += 1;
                    }
                }
            }
        }
        let Ok(Document::Policy(p)) = format::parse(text.as_bytes()) else { panic!("{:?}", format::parse(text.as_bytes()).err()) };
        let index = Index::new(&p.file.flow);
        assert_eq!(p.file.flow.len(), n);
        for c in ["pii", "pci", "uncategorised", "credentials", "none-such"] {
            let (addressing, covering, naming) = (index.addressing(c), index.covering(c), index.categories.any_of([&c.to_string()]));
            for (i, fl) in p.file.flow.iter().enumerate() {
                let has = |s: &FlowSet| s.iter().any(|x| x == i);
                assert_eq!(has(&addressing), engine::flow_covers(fl, Outcome::Allow, c), "{c} {i}");
                assert_eq!(has(&covering), engine::flow_covers(fl, fl.outcome, c), "{c} {i}");
                assert_eq!(has(&naming), fl.matcher.categories.as_ref().is_none_or(|l| l.iter().any(|x| x == c)), "{c} {i}");
            }
        }
        for v in ["a", "b", "(unbound)"] {
            let covering = index.sources.any_of([&v.to_string()]);
            for (i, fl) in p.file.flow.iter().enumerate() {
                assert_eq!(covering.iter().any(|x| x == i), engine::flow_covers_source(fl, v), "{v} {i}");
            }
        }
        for v in ["email", "iban", "(session taint)"] {
            let covering = index.detected.any_of([&v.to_string()]);
            for (i, fl) in p.file.flow.iter().enumerate() {
                assert_eq!(covering.iter().any(|x| x == i), engine::flow_covers_detected(fl, v), "{v} {i}");
            }
        }
    }
}
