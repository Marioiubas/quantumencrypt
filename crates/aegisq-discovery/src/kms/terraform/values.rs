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

use super::{name_value, Json, Value, MAX_SIZE, MODULE_SHARED, MODULE_SPECS};
use aegisq_core::kms_names::{self, KmsProvider};
use hcl::edit::expr::{BinaryOperator, Expression, ObjectKey, TraversalOperator};
use hcl::edit::structure::Body;
use hcl::edit::template::{Directive, Element, Template};
use hcl::edit::Decorated;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::LazyLock;

/// How deep expressions, and the names in them, are followed. The parsers
/// stop at 64 and 128 levels; a chain of locals can be longer.
const MAX_DEPTH: usize = 140;
/// The most values one attribute is said to have.
const MAX_POSSIBLE: usize = 64;
/// The most attributes asked for after a name (`local.keys.a.spec` asks for
/// two). They add up along a chain of names, and each step keeps its own.
const MAX_PATH: usize = 32;
/// What may be read for one file ([`Work`]), in bytes of text, values and
/// members of objects: so many for each byte of the file, so that a tree of
/// many files takes time in proportion to its size, and some for a small file
/// whose locals are used often. The examples of this repository need less than
/// one for each byte.
const WORK_PER_BYTE: usize = 32;
const WORK_AT_LEAST: usize = 200_000;
/// How much memory the results kept for the names of one file may take, about.
const MAX_KEPT: usize = 16 << 20;
/// From this size on an object gets an index of its members.
const INDEXED: usize = 16;

/// A value in one of the two syntaxes.
#[derive(Clone, Copy)]
pub(super) enum Node<'a> {
    Expr(&'a Expression),
    Json(&'a Json),
}

/// Where a value stands in the parsed file: it is only compared.
type Place = *const ();

impl<'a> Node<'a> {
    fn place(self) -> Place {
        match self {
            Node::Expr(e) => std::ptr::from_ref(e).cast(),
            Node::Json(j) => std::ptr::from_ref(j).cast(),
        }
    }

    /// The members of an object, in file order. `None`: it is none.
    fn members(self) -> Option<Box<dyn Iterator<Item = (&'a str, Node<'a>)> + 'a>> {
        match self {
            Node::Expr(Expression::Object(o)) => Some(Box::new(o.iter().map(|(k, v)| (key_name(k), Node::Expr(v.expr()))))),
            Node::Json(Json::Map(m)) => Some(Box::new(m.iter().map(|(k, v)| (k.as_str(), Node::Json(v))))),
            _ => None,
        }
    }

    fn size(self) -> usize {
        match self {
            Node::Expr(Expression::Object(o)) => o.len(),
            Node::Json(Json::Map(m)) => m.len(),
            _ => 0,
        }
    }

    /// Whether this is a text, of which no attribute can be asked.
    fn text(self) -> bool {
        matches!(
            self,
            Node::Json(Json::Str(_)) | Node::Expr(Expression::String(_) | Expression::StringTemplate(_) | Expression::HeredocTemplate(_))
        )
    }

    fn holds_no_other(self) -> bool {
        match self {
            Node::Expr(e) => matches!(e, Expression::String(_) | Expression::Number(_) | Expression::Bool(_) | Expression::Null(_)),
            Node::Json(j) => !matches!(j, Json::List(_) | Json::Map(_)),
        }
    }
}

/// `each` or the label of a `dynamic` block, and what it goes through.
pub(super) type Scope<'a> = (&'a str, Node<'a>);

/// What reading the expressions of one file may cost, and what is known
/// already.
///
/// A name can be used by every key of a file, and names can name each other,
/// so that a few of them stand for a value of any size. Three times a limit on
/// the number of steps was too little here, since one step can read a text of
/// a megabyte. So everything that is read, copied or compared is paid for in
/// bytes, before it is done; the result for a name is kept; and a name that is
/// being followed is not followed again. When nothing is left, no value is
/// made up: the attribute stays an expression, a module call counts as one
/// that may set a spec, and [`Names::cut`] makes the scan incomplete.
struct Work<'a> {
    #[cfg(test)]
    all: usize,
    left: Cell<usize>,
    kept: Cell<usize>,
    /// How often something was not followed for its size, depth or length.
    cuts: Cell<usize>,
    /// The names being followed.
    open: RefCell<HashSet<Place>>,
    found: RefCell<HashMap<Asked<'a>, Rc<[Value]>>>,
    sets: RefCell<HashMap<(Place, Ask), bool>>,
    decodes: RefCell<HashMap<Place, bool>>,
    index: RefCell<HashMap<Place, Index<'a>>>,
}

/// The members of an object by their name, those of one name in file order.
type Index<'a> = Box<[(&'a str, u32, Node<'a>)]>;

/// What [`Work::found`] holds the values of: a name or a `for_each`, the kind
/// of value, and the attributes asked for. `names`: the names of its members
/// are asked for instead (`each.key`).
#[derive(PartialEq, Eq, Hash)]
struct Asked<'a> {
    place: Place,
    kind: Kind,
    names: bool,
    wanted: Box<[&'a str]>,
}

#[cfg(test)]
thread_local! {
    /// What the last file of this thread cost, and what was kept for it.
    pub(crate) static SPENT: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

#[cfg(test)]
impl Drop for Work<'_> {
    fn drop(&mut self) {
        SPENT.set((self.all - self.left.get(), MAX_KEPT - self.kept.get()));
    }
}

impl<'a> Work<'a> {
    fn new(file: usize) -> Self {
        let all = file.saturating_mul(WORK_PER_BYTE).saturating_add(WORK_AT_LEAST);
        Work {
            #[cfg(test)]
            all,
            left: Cell::new(all),
            kept: Cell::new(MAX_KEPT),
            cuts: Cell::new(0),
            open: RefCell::default(),
            found: RefCell::default(),
            sets: RefCell::default(),
            decodes: RefCell::default(),
            index: RefCell::default(),
        }
    }

    /// Something is not followed.
    fn cut(&self) {
        self.cuts.set(self.cuts.get().saturating_add(1));
    }

    /// Pay for `cost` bytes, values or members, before they are read. When
    /// that is more than is left, nothing is left for anything else either.
    fn pay(&self, cost: usize) -> bool {
        aegisq_core::clock::tick();
        let left = self.left.get().checked_sub(cost.max(1));
        self.left.set(left.unwrap_or(0));
        if left.is_none() {
            self.cut();
        }
        left.is_some()
    }

    /// One level deeper, at a value that takes `cost` to read.
    fn enter(&self, depth: usize, cost: usize) -> bool {
        if depth > MAX_DEPTH {
            self.cut();
            return false;
        }
        self.pay(cost)
    }

    /// Whether a result of about `size` bytes may be kept.
    fn keep(&self, size: usize) -> bool {
        let left = self.kept.get().checked_sub(size);
        if let Some(left) = left {
            self.kept.set(left);
        }
        left.is_some()
    }

    /// The members of `object` with one of the names in `wanted`, in file
    /// order. The index is made once for each object, so it costs no more
    /// than reading the file did; those of one name can be many, and are paid
    /// for each time. None, when there is not enough left.
    fn named(&self, object: Node<'a>, wanted: &[&str]) -> Vec<Node<'a>> {
        if wanted.is_empty() {
            return Vec::new();
        }
        if object.size() < INDEXED {
            return object.members().into_iter().flatten().filter(|(k, _)| wanted.contains(k)).map(|(_, v)| v).collect();
        }
        let mut index = self.index.borrow_mut();
        let index = index.entry(object.place()).or_insert_with(|| {
            let mut all: Vec<_> = object.members().into_iter().flatten().zip(0..).map(|((k, v), i)| (k, i, v)).collect();
            all.sort_by_key(|(k, i, _)| (*k, *i));
            all.into()
        });
        let mut found: Vec<(u32, Node)> = Vec::new();
        for name in wanted {
            let first = index.partition_point(|(k, _, _)| k < name);
            let same = &index[first..index.partition_point(|(k, _, _)| k <= name)];
            if !self.pay(same.len()) {
                return Vec::new();
            }
            found.extend(same.iter().map(|(_, i, v)| (*i, *v)));
        }
        found.sort_by_key(|(i, _)| *i);
        found.into_iter().map(|(_, v)| v).collect()
    }
}

/// The `locals` and the variable defaults of one file.
pub(super) struct Names<'a> {
    locals: HashMap<&'a str, Vec<Node<'a>>>,
    variables: HashMap<&'a str, Vec<Node<'a>>>,
    work: Work<'a>,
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

/// Of those, the ones that can put a text together from parts of it, or take
/// one out: a part of a key spec in them can make one.
const TEXT_BUILDERS: &[&str] = &["format", "formatlist", "join", "replace", "substr", "trim", "trimprefix", "trimsuffix"];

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

/// What the name of an argument, or of a member of an object, says about the
/// value it is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Class {
    /// It can only be the spec of a key ([`MODULE_SPECS`]).
    Spec,
    /// It is a part of one in some modules ([`MODULE_SHARED`]).
    Shared,
    /// Free text, which may well name a spec, sets none.
    Description,
    /// Something else, as far as names go ([`NOT_A_KEY`]).
    NoKey,
    Other,
}

impl Class {
    fn of(name: &str) -> Self {
        let lower = name.to_ascii_lowercase();
        // `keySpec` and `key-spec` as `key_spec`.
        let bare = |s: &str| s.bytes().filter(|b| !b"_-".contains(b)).map(char::from).collect::<String>();
        let ends = |with: &[&str]| {
            let short = bare(&lower);
            with.iter().any(|s| lower.ends_with(s) || short.ends_with(&bare(s)))
        };
        // `algorithm_name` and `key_spec_version` hold a spec, whatever they
        // end with; `algolia_name` and `inspector_id` do not.
        let names_spec = || {
            let spec = |at: usize| !lower[at..].starts_with(['i', 't', 'u']);
            lower.contains("algo") && !lower.contains("algolia")
                || lower.split(['_', '-']).any(|part| part == "alg")
                || lower.match_indices("spec").any(|(at, m)| spec(at + m.len()))
                || ["curve", "key_type", "keytype", "key_size", "keysize"].iter().any(|s| lower.contains(s))
        };
        if ends(&MODULE_SPECS) {
            Class::Spec
        } else if lower.ends_with("description") {
            Class::Description
        } else if ends(&MODULE_SHARED) {
            Class::Shared
        } else if NOT_A_KEY.iter().any(|end| lower.ends_with(end)) && !names_spec() {
            Class::NoKey
        } else {
            Class::Other
        }
    }

    /// Whether an argument of this class sets the spec of a key with this
    /// value of its own (`None`: a list, an object or `null`). The value
    /// decides too: a name AegisQ does not know that is given `RSA_2048` does.
    fn sets(self, value: Option<&Value>) -> bool {
        let shared = self == Class::Shared;
        match (self, value) {
            (Class::Spec, _) => true,
            (Class::Description, _) => false,
            (_, Some(Value::Name(n))) => {
                // The name of a spec, or in a shared argument of a part of one.
                let spec = || [KmsProvider::Aws, KmsProvider::Gcp].iter().any(|p| kms_names::identify(*p, n).is_some());
                let part = || {
                    kms_names::identify(KmsProvider::Azure, n).is_some()
                        || kms_names::identify(KmsProvider::TerraformTls, n).is_some()
                        || kms_names::azure_key("EC", None, Some(n)).is_some()
                        || kms_names::tls_private_key("ECDSA", None, Some(n)).is_some()
                        || n.parse::<u64>().is_ok_and(|n| (1..=MAX_SIZE).contains(&n))
                };
                spec() || (shared && part())
            }
            (_, Some(Value::Int(n))) => shared && (1..=MAX_SIZE).contains(n),
            (_, Some(Value::Expression)) => shared,
            _ => false,
        }
    }
}

/// Whether `v` is a type of keys whose name stands for nothing else:
/// `type = "RSA"` beside `size = 1024`.
fn key_type(v: Option<&Value>) -> bool {
    const TYPES: &[&str] = &["RSA", "RSA-HSM", "ECDSA", "EC-HSM", "ED25519"];
    v.and_then(Value::name).is_some_and(|n| TYPES.iter().any(|t| t.eq_ignore_ascii_case(n)))
}

/// Whether the argument `name` of a block that is not a module call, with
/// this value, sets the spec of a key: only when one of the two says so.
pub(super) fn names_a_spec(name: &str, value: Option<&Value>) -> bool {
    match Class::of(name) {
        Class::Spec => value.is_some(),
        Class::Description => false,
        _ => value
            .and_then(Value::name)
            .is_some_and(|n| [KmsProvider::Aws, KmsProvider::Gcp].iter().any(|p| kms_names::identify(*p, n).is_some())),
    }
}

/// Which values an attribute takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Aws,
    Gcp,
    Tls,
    AzureType,
    AzureCurve,
    TlsCurve,
    Size,
}

impl Kind {
    /// `None`: no expression in this attribute is looked into.
    fn of(rtype: &str, attr: &str) -> Option<Self> {
        Some(match attr {
            "key_spec" | "customer_master_key_spec" => Kind::Aws,
            "algorithm" if rtype == "tls_private_key" => Kind::Tls,
            "algorithm" => Kind::Gcp,
            "key_type" => Kind::AzureType,
            "curve" => Kind::AzureCurve,
            "ecdsa_curve" => Kind::TlsCurve,
            "key_size" | "rsa_bits" => Kind::Size,
            _ => return None,
        })
    }

    /// `v` when a provider takes it here.
    fn value(self, v: Value) -> Option<Value> {
        let attr = if self == Kind::Size { "key_size" } else { "key_spec" };
        let v = super::conform(attr, v);
        let known = match (self, &v) {
            (Kind::Aws, Value::Name(n)) => kms_names::identify(KmsProvider::Aws, n).is_some() || n.eq_ignore_ascii_case("SM2"),
            (Kind::Gcp, Value::Name(n)) => kms_names::identify(KmsProvider::Gcp, n).is_some(),
            (Kind::Tls, Value::Name(n)) => kms_names::identify(KmsProvider::TerraformTls, n).is_some(),
            (Kind::AzureType, Value::Name(n)) => kms_names::identify(KmsProvider::Azure, n).is_some(),
            (Kind::AzureCurve, Value::Name(n)) => kms_names::azure_key("EC", None, Some(n)).is_some(),
            (Kind::TlsCurve, Value::Name(n)) => kms_names::tls_private_key("ECDSA", None, Some(n)).is_some(),
            // Any other number of the expression is an index or a count.
            (Kind::Size, Value::Int(n)) => (128..=MAX_SIZE).contains(n) && n % 8 == 0,
            _ => false,
        };
        known.then_some(v)
    }
}

/// The values found for one attribute.
struct Found {
    kind: Kind,
    values: Vec<Value>,
}

impl Found {
    fn new(kind: Kind) -> Self {
        Found { kind, values: Vec::new() }
    }

    fn full(&self) -> bool {
        self.values.len() >= MAX_POSSIBLE
    }

    fn take(&mut self, v: Value) {
        if let Some(v) = self.kind.value(v) {
            self.add(v);
        }
    }

    fn add(&mut self, v: Value) {
        if !self.full() && !self.values.contains(&v) {
            self.values.push(v);
        }
    }
}

/// What [`Names::sets`] is asked about a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Ask {
    class: Class,
    /// A local that this file does not have counts.
    strict: bool,
    /// A text is put together of it, so a part of a spec counts.
    part: bool,
    /// It stands in an argument that holds no key (`tags`), where the type of
    /// a key alone is a word like any other.
    label: bool,
}

impl Ask {
    /// About the argument `name`.
    fn of(name: &str) -> Self {
        let class = Class::of(name);
        Ask { class, strict: true, part: false, label: class == Class::NoKey }
    }

    /// The same about a member with this name.
    fn member(self, name: &str) -> Self {
        let class = Class::of(name);
        Ask { class, label: self.label || class == Class::NoKey, ..self }
    }

    fn sets(self, value: Option<&Value>) -> bool {
        self.class.sets(value) || (!self.label && self.class != Class::Description && key_type(value))
    }
}

/// A name and the attributes asked for after it.
type Path<'a> = Vec<&'a str>;

impl<'a> Names<'a> {
    fn new(file: usize) -> Self {
        Names { locals: HashMap::new(), variables: HashMap::new(), work: Work::new(file) }
    }

    /// `file`: the size of the file in bytes.
    pub(super) fn of_body(body: &'a Body, file: usize) -> Self {
        let mut names = Self::new(file);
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

    pub(super) fn of_json(top: &'a Json, file: usize) -> Self {
        let mut names = Self::new(file);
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

    /// Whether something was not followed because it is too much, too deep or
    /// too long.
    pub(super) fn cut(&self) -> bool {
        self.work.cuts.get() > 0
    }

    // -- Paths ---------------------------------------------------------------

    /// The names in `local.a["b"][0].c`, without the indexes. `None`: there
    /// are more than anyone asks for, or nothing is left to read them.
    fn path(&self, root: Option<&'a str>, operators: &'a [Decorated<TraversalOperator>]) -> Option<Path<'a>> {
        let name = |o: &'a Decorated<TraversalOperator>| match o.value() {
            TraversalOperator::GetAttr(i) => Some(i.as_str()),
            TraversalOperator::Index(Expression::String(s)) => Some(s.as_str()),
            _ => None,
        };
        self.short(operators.len(), root.into_iter().chain(operators.iter().filter_map(name)))
    }

    fn short(&self, cost: usize, names: impl Iterator<Item = &'a str>) -> Option<Path<'a>> {
        if !self.work.pay(cost) {
            return None;
        }
        // One more shows that it is too long. The rest is not even read.
        let path: Path = names.take(MAX_PATH + 1).collect();
        if path.len() > MAX_PATH || !self.work.pay(path.iter().map(|p| p.len()).sum()) {
            self.work.cut();
            return None;
        }
        Some(path)
    }

    /// The attributes in `first` and in `then`, each once: which of them comes
    /// first makes no difference to [`Self::collect`].
    fn joined(&self, first: &[&'a str], then: &[&'a str]) -> Option<Path<'a>> {
        let mut path = Path::with_capacity(first.len() + then.len());
        for name in first.iter().chain(then) {
            if !path.contains(name) {
                path.push(*name);
            }
        }
        if path.len() > MAX_PATH {
            self.work.cut();
            return None;
        }
        Some(path)
    }

    // -- Which specs an attribute can have ----------------------------------

    /// The values that a provider takes for `attr`, of those written in
    /// `node` and behind the names in it.
    pub(super) fn possible(&self, rtype: &str, attr: &str, node: Node<'a>, scopes: &[Scope<'a>]) -> Vec<Value> {
        let Some(kind) = Kind::of(rtype, attr) else { return Vec::new() };
        let mut found = Found::new(kind);
        self.collect(node, &[], scopes, 0, &mut found);
        found.values
    }

    /// Every name and number at a place in `node` that can be its value.
    /// `wanted`: the attributes asked for after the name that led here, so an
    /// object that has one of them gives that alone.
    fn collect(&self, node: Node<'a>, wanted: &[&'a str], scopes: &[Scope<'a>], depth: usize, found: &mut Found) {
        if found.full() || !self.work.enter(depth, 1) {
            return;
        }
        let depth = depth + 1;
        if node.members().is_some() {
            return self.collect_members(node, wanted, scopes, depth, found);
        }
        let mut into = |n: Node<'a>, wanted: &[&'a str]| self.collect(n, wanted, scopes, depth, found);
        match node {
            Node::Expr(e) => match e {
                Expression::String(s) => {
                    if self.work.pay(s.len()) {
                        found.take(name_value(s.as_str()));
                    }
                }
                Expression::Number(n) => found.take(n.as_u64().map_or(Value::Dropped, Value::Int)),
                Expression::Array(a) => a.iter().for_each(|e| into(Node::Expr(e), wanted)),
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
                                self.words(s).iter().filter_map(Word::value).for_each(|v| found.take(v));
                            }
                            _ => self.collect(Node::Expr(arg), wanted, scopes, depth, found),
                        }
                    }
                }
                Expression::ForExpr(f) => {
                    into(Node::Expr(&f.value_expr), wanted);
                    into(Node::Expr(&f.intro.collection_expr), wanted);
                }
                Expression::Traversal(t) => {
                    if let Expression::Variable(root) = &t.expr {
                        if let Some(path) = self.path(Some(root.as_str()), &t.operators) {
                            self.behind(&path, wanted, scopes, depth, found);
                        }
                    } else if let Some(path) = self.path(None, &t.operators).and_then(|p| self.joined(&p, wanted)) {
                        into(Node::Expr(&t.expr), &path);
                    }
                }
                Expression::StringTemplate(t) => t.iter().for_each(|e| self.collect_element(e, scopes, depth, found)),
                Expression::HeredocTemplate(h) => h.template.iter().for_each(|e| self.collect_element(e, scopes, depth, found)),
                _ => {}
            },
            Node::Json(j) => match j {
                Json::Str(s) if self.work.pay(s.len()) && template(s) => {
                    for w in self.words(s) {
                        if let Some(path) = w.path().and_then(|p| self.short(1, p)) {
                            self.behind(&path, &[], scopes, depth, found);
                        }
                        w.value().into_iter().for_each(|v| found.take(v));
                        if found.full() {
                            break;
                        }
                    }
                }
                Json::Str(s) => found.take(name_value(s)),
                Json::Int(n) => found.take(Value::Int(*n)),
                Json::List(l) => l.iter().for_each(|j| into(Node::Json(j), wanted)),
                _ => {}
            },
        }
    }

    fn collect_members(&self, object: Node<'a>, wanted: &[&'a str], scopes: &[Scope<'a>], depth: usize, found: &mut Found) {
        let small = object.size() < INDEXED;
        if !self.work.pay(if small { object.size() } else { wanted.iter().map(|w| w.len()).sum() }) {
            return;
        }
        let named = self.work.named(object, wanted);
        if !named.is_empty() {
            return named.into_iter().for_each(|v| self.collect(v, wanted, scopes, depth, found));
        }
        if !small && !self.work.pay(object.size()) {
            return;
        }
        for (_, v) in object.members().into_iter().flatten() {
            if wanted.is_empty() || !v.holds_no_other() {
                self.collect(v, wanted, scopes, depth, found);
            }
        }
    }

    fn collect_element(&self, e: &'a Element, scopes: &[Scope<'a>], depth: usize, found: &mut Found) {
        let cost = if let Element::Literal(s) = e { s.len() } else { 1 };
        if found.full() || !self.work.enter(depth, cost) {
            return;
        }
        let mut all = |t: &'a Template| t.iter().for_each(|e| self.collect_element(e, scopes, depth + 1, found));
        match e {
            Element::Literal(s) => found.take(name_value(s.trim())),
            Element::Interpolation(i) => self.collect(Node::Expr(&i.expr), &[], scopes, depth, found),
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
    fn behind(&self, path: &[&'a str], wanted: &[&'a str], scopes: &[Scope<'a>], depth: usize, found: &mut Found) {
        let &[root, name, ref rest @ ..] = path else { return };
        let Some(wanted) = self.joined(rest, wanted) else { return };
        if let Some((_, through)) = scopes.iter().find(|(label, _)| *label == root) {
            if name == "key" {
                self.kept(through.place(), &[*through], &[], true, depth, found);
            }
            return self.kept(through.place(), &[*through], &wanted, false, depth, found);
        }
        let held = self.held(root, name);
        if !held.is_empty() {
            self.kept(held.as_ptr().cast(), held, &wanted, false, depth, found);
        }
    }

    /// The values of `nodes`, which stand at `place` and which a name leads
    /// to. They are looked for once. `names`: as in [`Asked`].
    fn kept(&self, place: Place, nodes: &[Node<'a>], wanted: &[&'a str], names: bool, depth: usize, found: &mut Found) {
        // A name can have many definitions, and can be asked for as often.
        if found.full() || !self.work.pay(nodes.len()) {
            return;
        }
        let wanted = if nodes.iter().all(|n| n.text()) { &[] } else { wanted };
        if !self.work.pay(1 + wanted.iter().map(|w| w.len()).sum::<usize>()) {
            return;
        }
        // The order makes no difference, so it makes no second question.
        let mut key: Box<[&str]> = wanted.into();
        key.sort_unstable();
        let asked = Asked { place, kind: found.kind, names, wanted: key };
        let known = self.work.found.borrow().get(&asked).map(Rc::clone);
        if let Some(known) = known {
            if self.work.pay(MERGE * known.len()) {
                known.iter().for_each(|v| found.add(v.clone()));
            }
            return;
        }
        // Terraform refuses a name that is made from itself.
        if !self.work.open.borrow_mut().insert(place) {
            return;
        }
        let cuts = self.work.cuts.get();
        let mut own = Found::new(found.kind);
        for node in nodes {
            if names {
                self.collect_names(*node, &mut own);
            } else {
                self.collect(*node, wanted, &[], depth, &mut own);
            }
        }
        self.work.open.borrow_mut().remove(&place);
        own.values.iter().for_each(|v| found.add(v.clone()));
        // What was cut here for its depth may not be when it is asked for
        // from another place.
        let size = 128 + 16 * wanted.len() + 96 * own.values.len();
        if self.work.cuts.get() == cuts && self.work.keep(size) {
            self.work.found.borrow_mut().insert(asked, own.values.into());
        }
    }

    fn collect_names(&self, node: Node<'a>, found: &mut Found) {
        if self.work.pay(node.size()) {
            node.members().into_iter().flatten().for_each(|(k, _)| found.take(name_value(k)));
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

    /// The words of a text, when there is enough left to read it.
    fn words(&self, text: &'a str) -> Vec<Word<'a>> {
        if self.work.pay(text.len()) {
            words(text)
        } else {
            Vec::new()
        }
    }

    // -- Whether a module call sets a spec -----------------------------------

    /// Whether the argument `name` of a module call, given `node`, sets the
    /// spec of a key or can do so: also when that is behind a local of another
    /// file, or in a text that a function decodes.
    pub(super) fn sets_spec(&self, name: &str, node: Node<'a>) -> bool {
        self.sets(Ask::of(name), node, 0)
    }

    fn sets(&self, ask: Ask, node: Node<'a>, depth: usize) -> bool {
        if !self.work.enter(depth, 1) {
            return true;
        }
        let depth = depth + 1;
        let own = |v: Option<&Value>| ask.sets(v);
        if let Some(members) = node.members() {
            return own(None) || members.into_iter().any(|(k, v)| !self.work.pay(k.len()) || self.sets(ask.member(k), v, depth));
        }
        let into = |e: &'a Expression| self.sets(ask, Node::Expr(e), depth);
        let expression = || own(Some(&Value::Expression));
        match node {
            Node::Expr(e) => match e {
                Expression::Array(a) => own(None) || a.iter().any(into),
                Expression::Parenthesis(p) => into(p.inner()),
                Expression::Conditional(c) => expression() || into(&c.true_expr) || into(&c.false_expr),
                Expression::FuncCall(f) => {
                    let function = f.name.name.as_str();
                    if DECODERS.contains(&function) {
                        return expression() || f.args.iter().any(|a| self.decodes_spec(a, depth));
                    }
                    let ask = Ask {
                        strict: ask.strict && !PLAIN_FUNCTIONS.contains(&function),
                        part: ask.part || TEXT_BUILDERS.contains(&function),
                        ..ask
                    };
                    expression() || f.args.iter().any(|a| self.sets(ask, Node::Expr(a), depth))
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
                    expression() || self.path(Some(root.as_str()), &t.operators).is_none_or(|p| self.sets_behind(ask, &p, depth))
                }
                Expression::StringTemplate(t) => self.sets_in_text(ask, t.iter(), depth),
                Expression::HeredocTemplate(h) => self.sets_in_text(ask, h.template.iter(), depth),
                Expression::String(s) => !self.work.pay(s.len()) || own(Some(&name_value(s))) || self.part_of_spec(ask, s),
                _ => own(super::expression_value(e).as_ref()),
            },
            Node::Json(j) => match j {
                Json::List(l) => own(None) || l.iter().any(|j| self.sets(ask, Node::Json(j), depth)),
                Json::Str(s) if !self.work.pay(s.len()) => true,
                Json::Str(s) if template(s) => expression() || self.sets_in_json_text(ask, s, depth),
                _ => own(j.value(true).as_ref()),
            },
        }
    }

    /// Whether a text that another is made of has a part of a spec.
    fn part_of_spec(&self, ask: Ask, text: &str) -> bool {
        ask.part && !matches!(ask.class, Class::NoKey | Class::Description) && part_of_a_spec(text)
    }

    /// [`Self::sets`] for `local.x.y` and `var.x.y`.
    fn sets_behind(&self, ask: Ask, path: &[&'a str], depth: usize) -> bool {
        let &[root, first, ref rest @ ..] = path else { return false };
        let held = self.held(root, first);
        if held.is_empty() {
            return root == "local" && ask.strict && ask.class != Class::NoKey && ask.class != Class::Description;
        }
        let place: Place = held.as_ptr().cast();
        if !self.work.open.borrow_mut().insert(place) {
            return true;
        }
        let sets = held.iter().any(|node| {
            let mut node = *node;
            for wanted in rest {
                // Each is looked up in an index, or among a few.
                if !self.work.pay(INDEXED) {
                    return true;
                }
                match self.work.named(node, &[*wanted]).first() {
                    Some(member) => node = *member,
                    None => break,
                }
            }
            self.sets_once(ask, node, depth)
        });
        self.work.open.borrow_mut().remove(&place);
        sets
    }

    /// [`Self::sets`], with the answer kept.
    fn sets_once(&self, ask: Ask, node: Node<'a>, depth: usize) -> bool {
        if !self.work.pay(1) {
            return true;
        }
        let key = (node.place(), ask);
        let known = self.work.sets.borrow().get(&key).copied();
        known.unwrap_or_else(|| {
            let cuts = self.work.cuts.get();
            let sets = self.sets(ask, node, depth);
            if self.work.cuts.get() == cuts && self.work.keep(64) {
                self.work.sets.borrow_mut().insert(key, sets);
            }
            sets
        })
    }

    /// A template: one constant or expression, or a text put together, which
    /// can be a spec only when it starts as one.
    fn sets_in_text(&self, ask: Ask, parts: impl Iterator<Item = &'a Element>, depth: usize) -> bool {
        if !self.work.enter(depth, 1) {
            return true;
        }
        let parts: Vec<&Element> = parts.collect();
        if let [Element::Interpolation(i)] = parts.as_slice() {
            return self.sets(ask, Node::Expr(&i.expr), depth);
        }
        let inner = Ask { strict: false, ..ask };
        let all = |t: &'a Template| self.sets_in_text(inner, t.iter(), depth + 1);
        ask.sets(Some(&Value::Expression))
            || parts.iter().any(|part| match part {
                Element::Literal(s) => {
                    !self.work.pay(s.len())
                        || ask.sets(Some(&name_value(s.trim())))
                        || (parts.len() > 1 && starts_a_spec(s))
                        || self.part_of_spec(ask, s)
                }
                Element::Interpolation(i) => self.sets(inner, Node::Expr(&i.expr), depth),
                Element::Directive(d) => match &**d {
                    Directive::If(d) => all(&d.if_expr.template) || d.else_expr.as_ref().is_some_and(|e| all(&e.template)),
                    Directive::For(d) => all(&d.for_expr.template),
                },
            })
    }

    fn sets_in_json_text(&self, ask: Ask, text: &'a str, depth: usize) -> bool {
        if ask.class == Class::Description {
            return false;
        }
        if !self.work.pay(text.len()) {
            return true;
        }
        let words = words(text);
        let called = |functions: &[&str]| words.iter().any(|w| w.called && functions.contains(&w.text));
        let one = text.trim().starts_with("${") && text.matches("${").count() == 1 && text.trim().ends_with('}');
        let ask = Ask { strict: ask.strict && one && !called(PLAIN_FUNCTIONS), part: ask.part || called(TEXT_BUILDERS), ..ask };
        called(DECODERS)
            || text.split("${").next().is_some_and(|start| !start.is_empty() && starts_a_spec(start))
            || words.iter().any(|w| {
                w.sets_spec()
                    || w.value().is_some_and(|v| ask.sets(Some(&v)))
                    || (!w.called && self.part_of_spec(ask, w.text))
                    || w.path().is_some_and(|p| self.short(1, p).is_none_or(|p| self.sets_behind(ask, &p, depth)))
            })
    }

    /// Whether the text that a function decodes sets the spec of a key. One
    /// that is not in the file is not known, so it counts.
    fn decodes_spec(&self, e: &'a Expression, depth: usize) -> bool {
        if !self.work.enter(depth, 1) {
            return true;
        }
        let depth = depth + 1;
        let in_text = |s: &'a str| !self.work.pay(s.len()) || words(s).iter().any(Word::sets_spec);
        let in_parts = |mut parts: hcl::edit::template::Iter<'a>| {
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
                let ask = Ask { class: Class::Other, strict: true, part: false, label: false };
                f.args.iter().any(|a| self.sets(ask, Node::Expr(a), depth))
            }
            Expression::Traversal(t) => {
                let Expression::Variable(root) = &t.expr else { return true };
                let Some(path) = self.path(None, &t.operators) else { return true };
                let &[name] = path.as_slice() else { return true };
                let held = self.held(root.as_str(), name);
                let place: Place = held.as_ptr().cast();
                if held.is_empty() {
                    return true;
                }
                if let Some(known) = self.work.decodes.borrow().get(&place) {
                    return *known;
                }
                if !self.work.open.borrow_mut().insert(place) {
                    return true;
                }
                let cuts = self.work.cuts.get();
                let sets = held.iter().any(|n| match *n {
                    Node::Expr(e) => self.decodes_spec(e, depth),
                    Node::Json(Json::Str(s)) => in_text(s),
                    Node::Json(_) => true,
                });
                self.work.open.borrow_mut().remove(&place);
                if self.work.cuts.get() == cuts {
                    self.work.decodes.borrow_mut().insert(place, sets);
                }
                sets
            }
            _ => true,
        }
    }
}

/// What it takes to add one value to those found: it is compared with each.
const MERGE: usize = 8;

/// The longest text that is looked at for a part of a spec; no spec, and no
/// format of one, is near it.
const MAX_PART: usize = 256;

/// Whether a text that a function takes apart or puts together has a part of
/// a key spec in it: `RSA`, `RSA_SIGN_PSS_%s_SHA256`, `RSA-2048`.
fn part_of_a_spec(text: &str) -> bool {
    if text.len() > MAX_PART {
        return false;
    }
    static KNOWN: LazyLock<Vec<String>> = LazyLock::new(|| kms_names::known_names().iter().map(|(_, n)| format!("_{n}_")).collect());
    // The letter of `%s` is not a part of what is beside it.
    let pieces = text.split('%').enumerate().map(|(i, p)| {
        let verb = p.find(|c: char| c.is_ascii_alphabetic()).map_or(p.len(), |at| at + 1);
        if i == 0 {
            p
        } else {
            &p[verb..]
        }
    });
    pieces.flat_map(|p| p.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))).any(|piece| {
        let piece = piece.trim_matches(['_', '-']);
        // `rsa` and `ec` in small letters are words of other names too.
        if SPEC_FAMILIES.contains(&piece) {
            return true;
        }
        let piece = format!("_{}_", piece.to_ascii_uppercase().replace('-', "_"));
        piece.matches('_').count() > 2
            && KNOWN.iter().any(|name| name.contains(&piece) || (name.matches('_').count() > 2 && piece.contains(name.as_str())))
    })
}

/// What key specs begin with, as far as it is a word of its own.
const SPEC_FAMILIES: &[&str] = &["RSA", "EC", "ECC", "ECDSA", "ED25519", "HMAC"];

/// Whether a text is the beginning of a key spec that something is put after:
/// `RSA_${local.bits}`.
fn starts_a_spec(text: &str) -> bool {
    let text = text.trim_start().to_ascii_uppercase();
    text.len() >= 4 && text.contains('_') && kms_names::known_names().iter().any(|(_, n)| n.len() > text.len() && n.starts_with(&text))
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

impl<'t> Word<'t> {
    /// `local.x.y`.
    fn path(&self) -> Option<impl Iterator<Item = &'t str> + use<'t>> {
        self.text.contains('.').then(|| self.text.split('.').filter(|p| !p.is_empty()))
    }

    fn value(&self) -> Option<Value> {
        let number = || self.text.parse().ok().map(Value::Int);
        (!self.compared && !self.called).then(|| number().unwrap_or_else(|| name_value(self.text)))
    }

    /// Whether the word is the name of a spec, or of a member that holds one.
    fn sets_spec(&self) -> bool {
        let member = || matches!(Class::of(self.text), Class::Spec | Class::Shared);
        (self.set && member()) || self.value().is_some_and(|v| Class::Other.sets(Some(&v)) || key_type(Some(&v)))
    }
}
