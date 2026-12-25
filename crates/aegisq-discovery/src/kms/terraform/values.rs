//! What an expression in a Terraform file can stand for, as far as the file
//! itself says.
//!
//! Nothing here is evaluated: which branch of a condition holds, what a
//! variable is given and what a function returns is known to Terraform only.
//! Two questions are answered instead. [`Names::possible`]: which key specs
//! are written in the expression of an attribute, or in the `locals` and
//! variable defaults of the same file that it names. [`Names::sets_spec`]:
//! whether the argument of a module call can set the spec of a key. The first
//! names a value only when a provider has it, so no other text of the file
//! gets out; the second answers yes when it cannot tell.
//!
//! Strings in Terraform's JSON syntax hold the same expressions. They are not
//! parsed but read word by word ([`words`]).

use super::{module_spec, name_value, Json, Value, MAX_SIZE, MODULE_SHARED, MODULE_SPECS};
use aegisq_core::kms_names::{self, KmsProvider};
use hcl::edit::expr::{BinaryOperator, Expression, ObjectKey, TraversalOperator};
use hcl::edit::structure::Body;
use hcl::edit::template::{Directive, Element, Template};
use hcl::edit::Decorated;
use std::cell::Cell;
use std::collections::HashMap;

/// How deep expressions, and the names in them, are followed. The parsers
/// stop at 64 and 128 levels; a chain of locals can be longer.
const MAX_DEPTH: usize = 140;
/// How many values are looked at behind names, in a whole file: a name can be
/// used by every key of the file, and locals can name each other in a way that
/// doubles the work at each step.
const MAX_FOLLOWED: usize = 200_000;
/// The most values one attribute is said to have.
const MAX_POSSIBLE: usize = 64;

/// A value in one of the two syntaxes.
#[derive(Clone, Copy)]
pub(super) enum Node<'a> {
    Expr(&'a Expression),
    Json(&'a Json),
}

/// `each` or the label of a `dynamic` block, and what it goes through.
pub(super) type Scope<'a> = (&'a str, Node<'a>);

/// The `locals` and the variable defaults of one file.
pub(super) struct Names<'a> {
    locals: HashMap<&'a str, Vec<Node<'a>>>,
    variables: HashMap<&'a str, Vec<Node<'a>>>,
    left: Cell<usize>,
}

/// Functions that make one text, number or boolean of what they are given, or
/// read a file: a local in them is no key.
const PLAIN_FUNCTIONS: &[&str] = &[
    "abs",
    "basename",
    "base64encode",
    "can",
    "ceil",
    "cidrhost",
    "cidrsubnet",
    "contains",
    "dirname",
    "endswith",
    "file",
    "filebase64",
    "fileexists",
    "floor",
    "format",
    "formatdate",
    "index",
    "join",
    "jsonencode",
    "length",
    "max",
    "md5",
    "min",
    "parseint",
    "regex",
    "replace",
    "sha1",
    "sha256",
    "startswith",
    "strcontains",
    "substr",
    "sum",
    "templatefile",
    "timeadd",
    "tobool",
    "trimprefix",
    "trimspace",
    "trimsuffix",
    "yamlencode",
];

/// Functions that make values of a text.
const DECODERS: &[&str] = &["csvdecode", "jsondecode", "yamldecode"];

/// Ends of argument names that hold no key, so a local of another file under
/// one of them is not missed.
const NOT_A_KEY: &[&str] = &[
    "name",
    "names",
    "tags",
    "labels",
    "annotations",
    "description",
    "region",
    "regions",
    "location",
    "zone",
    "zones",
    "environment",
    "namespace",
    "project",
    "prefix",
    "suffix",
    "version",
    "source",
    "providers",
    "depends_on",
    "count",
    "enabled",
    "_id",
    "_ids",
    "_arn",
    "_arns",
    "cidr",
    "cidrs",
    "domain",
    "url",
    "path",
];

fn holds_no_key(argument: &str) -> bool {
    let lower = argument.to_ascii_lowercase();
    NOT_A_KEY.iter().any(|end| lower.ends_with(end))
}

/// Whether a provider takes `v` for `attr` of a resource of type `rtype`.
fn known(rtype: &str, attr: &str, v: &Value) -> bool {
    match (attr, v) {
        ("key_spec" | "customer_master_key_spec", Value::Name(n)) => {
            kms_names::identify(KmsProvider::Aws, n).is_some() || n.eq_ignore_ascii_case("SM2")
        }
        ("algorithm", Value::Name(n)) => {
            let provider = if rtype == "tls_private_key" { KmsProvider::TerraformTls } else { KmsProvider::Gcp };
            kms_names::identify(provider, n).is_some()
        }
        ("key_type", Value::Name(n)) => kms_names::identify(KmsProvider::Azure, n).is_some(),
        ("curve", Value::Name(n)) => kms_names::azure_key("EC", None, Some(n)).is_some(),
        ("ecdsa_curve", Value::Name(n)) => kms_names::tls_private_key("ECDSA", None, Some(n)).is_some(),
        // Any other number of the expression is an index or a count.
        ("key_size" | "rsa_bits", Value::Int(n)) => (128..=MAX_SIZE).contains(n) && n % 8 == 0,
        _ => false,
    }
}

impl<'a> Names<'a> {
    fn new() -> Self {
        Names { locals: HashMap::new(), variables: HashMap::new(), left: Cell::new(MAX_FOLLOWED) }
    }

    pub(super) fn of_body(body: &'a Body) -> Self {
        let mut names = Self::new();
        for a in body.get_blocks("locals").flat_map(|b| b.body.attributes()) {
            names.locals.entry(a.key.as_str()).or_default().push(Node::Expr(&a.value));
        }
        for b in body.get_blocks("variable") {
            let Some(name) = b.labels.first().map(super::label) else { continue };
            let defaults = b.body.attributes().filter(|a| a.key.as_str() == "default").map(|a| Node::Expr(&a.value));
            names.variables.entry(name).or_default().extend(defaults);
        }
        names
    }

    pub(super) fn of_json(top: &'a Json) -> Self {
        let mut names = Self::new();
        for (kind, held) in top.objects().into_iter().flatten() {
            for (name, value) in held.objects().into_iter().flatten() {
                match kind.as_str() {
                    "locals" => names.locals.entry(name.as_str()).or_default().push(Node::Json(value)),
                    "variable" => {
                        let defaults = value.objects().into_iter().flatten().filter(|(k, _)| k == "default");
                        names.variables.entry(name.as_str()).or_default().extend(defaults.map(|(_, v)| Node::Json(v)));
                    }
                    _ => {}
                }
            }
        }
        names
    }

    /// Whether one more value may be looked at behind a name.
    fn follow(&self) -> bool {
        let left = self.left.get();
        self.left.set(left.saturating_sub(1));
        left > 0
    }

    // -- Which specs an attribute can have ----------------------------------

    /// The values that a provider takes for `attr`, of those written in
    /// `node` and behind the names in it.
    pub(super) fn possible(&self, rtype: &str, attr: &str, node: Node<'a>, scopes: &[Scope<'a>]) -> Vec<Value> {
        let mut found = Vec::new();
        let mut take = |v: Value| {
            let v = super::conform(attr, v);
            if found.len() < MAX_POSSIBLE && known(rtype, attr, &v) && !found.contains(&v) {
                found.push(v);
            }
        };
        self.collect(node, &[], scopes, 0, &mut take);
        found
    }

    /// Every name and number at a place in `node` that can be its value.
    /// `wanted`: the attributes asked for after the name that led here, so an
    /// object that has one of them gives that alone.
    fn collect(&self, node: Node<'a>, wanted: &[&str], scopes: &[Scope<'a>], depth: usize, take: &mut dyn FnMut(Value)) {
        if depth > MAX_DEPTH || !self.follow() {
            return;
        }
        let depth = depth + 1;
        let mut into = |n: Node<'a>, wanted: &[&str]| self.collect(n, wanted, scopes, depth, take);
        match node {
            Node::Expr(e) => match e {
                Expression::String(s) => take(name_value(s.as_str())),
                Expression::Number(n) => take(n.as_u64().map_or(Value::Dropped, Value::Int)),
                Expression::Array(a) => a.iter().for_each(|e| into(Node::Expr(e), wanted)),
                Expression::Object(o) => {
                    let has = |k: &ObjectKey| wanted.contains(&key_name(k));
                    let named = o.iter().any(|(k, _)| has(k));
                    for (k, v) in o.iter() {
                        let v = v.expr();
                        if if named { has(k) } else { wanted.is_empty() || !scalar(v) } {
                            into(Node::Expr(v), wanted);
                        }
                    }
                }
                Expression::Parenthesis(p) => into(Node::Expr(p.inner()), wanted),
                Expression::Conditional(c) => {
                    into(Node::Expr(&c.true_expr), wanted);
                    into(Node::Expr(&c.false_expr), wanted);
                }
                Expression::FuncCall(f) => {
                    let decodes = DECODERS.contains(&f.name.name.as_str());
                    for arg in f.args.iter() {
                        match arg {
                            Expression::String(s) if decodes => {
                                words(s).into_iter().for_each(|w| w.value().into_iter().for_each(&mut *take))
                            }
                            _ => self.collect(Node::Expr(arg), wanted, scopes, depth, take),
                        }
                    }
                }
                Expression::ForExpr(f) => {
                    into(Node::Expr(&f.value_expr), wanted);
                    into(Node::Expr(&f.intro.collection_expr), wanted);
                }
                Expression::Traversal(t) => {
                    let mut path = operators(&t.operators);
                    let Expression::Variable(root) = &t.expr else {
                        path.extend(wanted);
                        return into(Node::Expr(&t.expr), &path);
                    };
                    path.insert(0, root.as_str());
                    path.extend(wanted);
                    self.behind(&path, scopes, depth, take);
                }
                Expression::StringTemplate(t) => t.iter().for_each(|e| self.collect_element(e, scopes, depth, take)),
                Expression::HeredocTemplate(h) => h.template.iter().for_each(|e| self.collect_element(e, scopes, depth, take)),
                _ => {}
            },
            Node::Json(j) => match j {
                Json::Str(s) if template(s) => {
                    for w in words(s) {
                        if let Some(path) = w.path() {
                            self.behind(&path, scopes, depth, take);
                        }
                        w.value().into_iter().for_each(&mut *take);
                    }
                }
                Json::Str(s) => take(name_value(s)),
                Json::Int(n) => take(Value::Int(*n)),
                Json::List(l) => l.iter().for_each(|j| into(Node::Json(j), wanted)),
                Json::Map(m) => {
                    let named = m.iter().any(|(k, _)| wanted.contains(&k.as_str()));
                    for (k, v) in m {
                        if if named { wanted.contains(&k.as_str()) } else { wanted.is_empty() || matches!(v, Json::List(_) | Json::Map(_)) }
                        {
                            into(Node::Json(v), wanted);
                        }
                    }
                }
                _ => {}
            },
        }
    }

    fn collect_element(&self, e: &'a Element, scopes: &[Scope<'a>], depth: usize, take: &mut dyn FnMut(Value)) {
        if depth > MAX_DEPTH || !self.follow() {
            return;
        }
        let mut all = |t: &'a Template| t.iter().for_each(|e| self.collect_element(e, scopes, depth + 1, take));
        match e {
            Element::Literal(s) => take(name_value(s.trim())),
            Element::Interpolation(i) => self.collect(Node::Expr(&i.expr), &[], scopes, depth, take),
            Element::Directive(d) => match &**d {
                Directive::If(d) => {
                    all(&d.if_expr.template);
                    d.else_expr.iter().for_each(|e| all(&e.template));
                }
                Directive::For(d) => all(&d.for_expr.template),
            },
        }
    }

    /// [`Self::collect`] for what `local.x`, `var.x`, `each.value` or
    /// `<dynamic block>.value` stands for, with the attributes after it.
    fn behind(&self, path: &[&str], scopes: &[Scope<'a>], depth: usize, take: &mut dyn FnMut(Value)) {
        let &[root, name, ref rest @ ..] = path else { return };
        if let Some((_, through)) = scopes.iter().find(|(label, _)| *label == root) {
            if name == "key" {
                self.collect_keys(*through, take);
            }
            return self.collect(*through, rest, &[], depth, take);
        }
        for node in self.held(root, name) {
            self.collect(*node, rest, &[], depth, take);
        }
    }

    fn collect_keys(&self, node: Node<'a>, take: &mut dyn FnMut(Value)) {
        match node {
            Node::Expr(Expression::Object(o)) => o.iter().filter(|_| self.follow()).for_each(|(k, _)| take(name_value(key_name(k)))),
            Node::Json(Json::Map(m)) => m.iter().filter(|_| self.follow()).for_each(|(k, _)| take(name_value(k))),
            _ => {}
        }
    }

    fn held(&self, root: &str, name: &str) -> &[Node<'a>] {
        let map = match root {
            "local" => &self.locals,
            "var" => &self.variables,
            _ => return &[],
        };
        map.get(name).map_or(&[], Vec::as_slice)
    }

    // -- Whether a module call sets a spec -----------------------------------

    /// Whether the argument `name` of a module call, given `node`, sets the
    /// spec of a key or can do so: also when that is behind a local of another
    /// file, or in a text that a function decodes.
    pub(super) fn sets_spec(&self, name: &str, node: Node) -> bool {
        self.sets(name, node, true, false, 0)
    }

    /// `strict`: a local that this file does not have counts. `behind`: this
    /// is the value of a name, which can be looked at again and again.
    fn sets(&self, name: &str, node: Node, strict: bool, behind: bool, depth: usize) -> bool {
        if depth > MAX_DEPTH || (behind && !self.follow()) {
            return true;
        }
        let depth = depth + 1;
        let into = |e: &Expression| self.sets(name, Node::Expr(e), strict, behind, depth);
        let expression = || module_spec(name, Some(&Value::Expression));
        match node {
            Node::Expr(e) => match e {
                Expression::Array(a) => module_spec(name, None) || a.iter().any(into),
                Expression::Object(o) => {
                    let member = |(k, v): (&ObjectKey, &hcl::edit::expr::ObjectValue)| {
                        self.sets(key_name(k), Node::Expr(v.expr()), strict, behind, depth)
                    };
                    module_spec(name, None) || o.iter().any(member)
                }
                Expression::Parenthesis(p) => into(p.inner()),
                Expression::Conditional(c) => expression() || into(&c.true_expr) || into(&c.false_expr),
                Expression::FuncCall(f) => {
                    let function = f.name.name.as_str();
                    if DECODERS.contains(&function) {
                        return expression() || f.args.iter().any(|a| self.decodes_spec(a, depth));
                    }
                    let strict = strict && !PLAIN_FUNCTIONS.contains(&function);
                    expression() || f.args.iter().any(|a| self.sets(name, Node::Expr(a), strict, behind, depth))
                }
                Expression::ForExpr(f) => expression() || into(&f.value_expr) || into(&f.intro.collection_expr),
                Expression::BinaryOp(b) => {
                    let compares = matches!(
                        b.operator.value(),
                        BinaryOperator::Eq
                            | BinaryOperator::NotEq
                            | BinaryOperator::Less
                            | BinaryOperator::LessEq
                            | BinaryOperator::Greater
                            | BinaryOperator::GreaterEq
                    );
                    expression() || (!compares && (into(&b.lhs_expr) || into(&b.rhs_expr)))
                }
                Expression::Traversal(t) => {
                    let Expression::Variable(root) = &t.expr else { return expression() || into(&t.expr) };
                    let mut path = operators(&t.operators);
                    path.insert(0, root.as_str());
                    expression() || self.sets_behind(name, &path, strict, depth)
                }
                Expression::StringTemplate(t) => self.sets_in_text(name, t.iter(), strict, behind, depth),
                Expression::HeredocTemplate(h) => self.sets_in_text(name, h.template.iter(), strict, behind, depth),
                _ => module_spec(name, super::expression_value(e).as_ref()),
            },
            Node::Json(j) => match j {
                Json::List(l) => module_spec(name, None) || l.iter().any(|j| self.sets(name, Node::Json(j), strict, behind, depth)),
                Json::Map(m) => module_spec(name, None) || m.iter().any(|(k, v)| self.sets(k, Node::Json(v), strict, behind, depth)),
                Json::Str(s) if template(s) => expression() || self.sets_in_json_text(name, s, strict, depth),
                _ => module_spec(name, j.value(true).as_ref()),
            },
        }
    }

    /// [`Self::sets`] for `local.x.y` and `var.x.y`.
    fn sets_behind(&self, name: &str, path: &[&str], strict: bool, depth: usize) -> bool {
        let &[root, first, ref rest @ ..] = path else { return false };
        let held = self.held(root, first);
        if held.is_empty() {
            return root == "local" && strict && !holds_no_key(name);
        }
        held.iter().any(|node| {
            let mut node = *node;
            for wanted in rest {
                let member = match node {
                    Node::Expr(Expression::Object(o)) => {
                        o.iter().filter(|_| self.follow()).find(|(k, _)| key_name(k) == *wanted).map(|(_, v)| Node::Expr(v.expr()))
                    }
                    Node::Json(Json::Map(m)) => m.iter().filter(|_| self.follow()).find(|(k, _)| k == wanted).map(|(_, v)| Node::Json(v)),
                    _ => None,
                };
                match member {
                    Some(m) => node = m,
                    None => break,
                }
            }
            self.sets(name, node, strict, true, depth)
        })
    }

    /// A template: one constant or expression, or a text put together, which
    /// can be a spec only when it starts as one.
    fn sets_in_text<'e>(&self, name: &str, parts: impl Iterator<Item = &'e Element>, strict: bool, behind: bool, depth: usize) -> bool {
        if depth > MAX_DEPTH {
            return true;
        }
        let parts: Vec<&Element> = parts.collect();
        if let [Element::Interpolation(i)] = parts.as_slice() {
            return self.sets(name, Node::Expr(&i.expr), strict, behind, depth);
        }
        let all = |t: &Template| self.sets_in_text(name, t.iter(), false, behind, depth + 1);
        module_spec(name, Some(&Value::Expression))
            || parts.iter().any(|part| match part {
                Element::Literal(s) => module_spec(name, Some(&name_value(s.trim()))) || (parts.len() > 1 && starts_a_spec(s)),
                Element::Interpolation(i) => self.sets(name, Node::Expr(&i.expr), false, behind, depth),
                Element::Directive(d) => match &**d {
                    Directive::If(d) => all(&d.if_expr.template) || d.else_expr.as_ref().is_some_and(|e| all(&e.template)),
                    Directive::For(d) => all(&d.for_expr.template),
                },
            })
    }

    fn sets_in_json_text(&self, name: &str, text: &str, strict: bool, depth: usize) -> bool {
        if name.to_ascii_lowercase().ends_with("description") {
            return false;
        }
        let words = words(text);
        let called = |functions: &[&str]| words.iter().any(|w| w.called && functions.contains(&w.text));
        let one = text.trim().starts_with("${") && text.matches("${").count() == 1 && text.trim().ends_with('}');
        let strict = strict && one && !called(PLAIN_FUNCTIONS);
        called(DECODERS)
            || text.split("${").next().is_some_and(|start| !start.is_empty() && starts_a_spec(start))
            || words.iter().any(|w| {
                w.sets_spec()
                    || w.value().is_some_and(|v| module_spec(name, Some(&v)))
                    || w.path().is_some_and(|p| self.sets_behind(name, &p, strict, depth))
            })
    }

    /// Whether the text that a function decodes sets the spec of a key. One
    /// that is not in the file is not known, so it counts.
    fn decodes_spec(&self, e: &Expression, depth: usize) -> bool {
        if depth > MAX_DEPTH || !self.follow() {
            return true;
        }
        let depth = depth + 1;
        let in_text = |s: &str| words(s).iter().any(Word::sets_spec);
        let in_parts = |mut parts: hcl::edit::template::Iter| {
            parts.any(|p| match p {
                Element::Literal(s) => in_text(s),
                Element::Interpolation(i) => self.decodes_spec(&i.expr, depth),
                Element::Directive(_) => true,
            })
        };
        match e {
            Expression::String(s) => in_text(s),
            Expression::Number(_) | Expression::Bool(_) | Expression::Null(_) => false,
            Expression::StringTemplate(t) => in_parts(t.iter()),
            Expression::HeredocTemplate(h) => in_parts(h.template.iter()),
            Expression::Parenthesis(p) => self.decodes_spec(p.inner(), depth),
            Expression::FuncCall(f) if f.name.name.as_str().ends_with("encode") => {
                f.args.iter().any(|a| self.sets("", Node::Expr(a), true, true, depth))
            }
            Expression::Traversal(t) => {
                let path = operators(&t.operators);
                let (Expression::Variable(root), &[name]) = (&t.expr, path.as_slice()) else { return true };
                let held = self.held(root.as_str(), name);
                held.is_empty()
                    || held.iter().any(|n| match n {
                        Node::Expr(e) => self.decodes_spec(e, depth),
                        Node::Json(Json::Str(s)) => in_text(s),
                        Node::Json(_) => true,
                    })
            }
            _ => true,
        }
    }
}

/// Whether a text is the beginning of a key spec that something is put after:
/// `RSA_${local.bits}`.
fn starts_a_spec(text: &str) -> bool {
    let text = text.trim_start().to_ascii_uppercase();
    text.len() >= 4 && text.contains('_') && kms_names::known_names().iter().any(|(_, n)| n.len() > text.len() && n.starts_with(&text))
}

fn scalar(e: &Expression) -> bool {
    matches!(e, Expression::String(_) | Expression::Number(_) | Expression::Bool(_) | Expression::Null(_))
}

/// The name of an object's member; empty when it is an expression.
fn key_name(k: &ObjectKey) -> &str {
    match k {
        ObjectKey::Ident(i) => i.as_str(),
        ObjectKey::Expression(Expression::String(s)) => s.as_str(),
        ObjectKey::Expression(Expression::Variable(v)) => v.as_str(),
        ObjectKey::Expression(_) => "",
    }
}

/// The names in `.a["b"][0]`.
fn operators(operators: &[Decorated<TraversalOperator>]) -> Vec<&str> {
    fn name(o: &Decorated<TraversalOperator>) -> Option<&str> {
        match o.value() {
            TraversalOperator::GetAttr(i) => Some(i.as_str()),
            TraversalOperator::Index(Expression::String(s)) => Some(s.as_str()),
            _ => None,
        }
    }
    operators.iter().filter_map(name).collect()
}

/// Whether a string in Terraform's JSON syntax is more than its text.
pub(super) fn template(s: &str) -> bool {
    s.contains("${") || s.contains("%{")
}

/// A word of a template or of a text that is decoded.
struct Word<'t> {
    /// Letters, digits and `_-`, with dots when it is not in quotation marks.
    text: &'t str,
    /// `==`, `<` or the like is beside it: what is compared is no value.
    compared: bool,
    /// `(` comes after it.
    called: bool,
    /// `:` or `=` comes after it.
    set: bool,
}

/// The words of a text, in one pass.
fn words(text: &str) -> Vec<Word<'_>> {
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    let blank = |c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'' | '\\');
    // `=>` of a `for` expression compares nothing.
    let compares = |s: &str| {
        let bytes = s.as_bytes();
        let at = |i: usize| bytes.get(i).copied();
        (0..bytes.len()).any(|i| match bytes[i] {
            b'=' | b'!' => at(i + 1) == Some(b'='),
            b'<' => true,
            b'>' => i.checked_sub(1).and_then(at) != Some(b'='),
            _ => false,
        })
    };
    let mut out: Vec<Word> = Vec::new();
    let mut rest = text;
    let mut before = "";
    while let Some(start) = rest.find(part) {
        let gap = &rest[..start];
        let word = &rest[start..];
        let end = word.find(|c| !part(c)).unwrap_or(word.len());
        rest = &word[end..];
        before = if out.is_empty() { gap } else { before };
        // What stands between two words belongs to both.
        let after = &rest[..rest.find(part).unwrap_or(rest.len())];
        let next = after.trim_start_matches(blank);
        out.push(Word {
            text: &word[..end],
            compared: compares(before) || compares(after),
            called: next.starts_with('('),
            set: next.starts_with(':') || (next.starts_with('=') && !next.starts_with("==")),
        });
        before = after;
    }
    out
}

impl Word<'_> {
    /// `local.x.y`.
    fn path(&self) -> Option<Vec<&str>> {
        self.text.contains('.').then(|| self.text.split('.').filter(|p| !p.is_empty()).collect())
    }

    fn value(&self) -> Option<Value> {
        let number = || self.text.parse().ok().map(Value::Int);
        (!self.compared && !self.called).then(|| number().unwrap_or_else(|| name_value(self.text)))
    }

    /// Whether the word is the name of a spec, or of a member that holds one.
    fn sets_spec(&self) -> bool {
        let lower = self.text.to_ascii_lowercase();
        let member = MODULE_SPECS.iter().chain(&MODULE_SHARED).any(|s| lower.ends_with(s));
        (self.set && member) || self.value().is_some_and(|v| module_spec("", Some(&v)))
    }
}
