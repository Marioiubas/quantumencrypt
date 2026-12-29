//! One-level, in-file wrapper following, for every grammar.
//!
//! A *wrapper* is a function defined in the scanned file that passes one of
//! its parameters straight into an argument of a call in its body:
//!
//! ```python
//! def make_key(bits):
//!     return rsa.generate_private_key(public_exponent=65537, key_size=bits)
//!
//! legacy = make_key(1024)
//! ```
//!
//! At a call to the wrapper whose argument for that parameter is a literal or
//! a constant of the file, the call in the wrapper's body is rendered again
//! with the parameter replaced by the value
//! (`rsa.generate_private_key(public_exponent=65537, key_size=1024)`), and
//! that logical line is matched at the line of the call to the wrapper, so the
//! finding is RSA-1024 at `legacy = make_key(1024)`. Its note names both the
//! value and the wrapper: `syntax analysis resolved make_key(bits) = 1024
//! (line N)`, where N is the line of the wrapper's definition (and, when the
//! argument is a constant, `NAME = 1024 (line M)` before it).
//!
//! **What counts as recognised.** The rendered body call is kept only if the
//! rules report an algorithm for it that they do not report for the same
//! call with the parameter left as it is: a key size (`RSA` becomes
//! `RSA-1024`) or a curve (`ECDSA` becomes `ECDSA-P256`), or an algorithm
//! named by the argument. A parameter that only carries data
//! (`hashlib.md5(data)`) adds nothing, and the call to the wrapper gives no
//! finding. Of the places a match may start in the rendered call (the callee
//! and the option-bag keys, see [`CallText::accepts`]), only those whose
//! matches report something new are kept, so a hash named elsewhere in the
//! same WebCrypto algorithm object is not reported a second time at every
//! call site.
//!
//! **What is followed.**
//! - Definitions: Python `def`; Java methods; Go functions; TypeScript and
//!   JavaScript function declarations, methods, and `const`/`let`/`var`
//!   bound to an arrow function or function expression; C# methods and
//!   local functions; Rust `fn` items.
//! - Calls: by bare name, and in a class through `self.`/`cls.` (Python),
//!   `this.` (Java, TypeScript, JavaScript, C#) or `Self::`/`self.` (Rust).
//!   In that case the call and the definition have to be in the same class,
//!   or the class of the call has to name the other one in its header
//!   (`class B(A)`, `new A() { … }`). Arguments map to parameters by position, and by name for Python
//!   keyword arguments and C# named arguments. The receiver of a method is no
//!   parameter, in whatever form it is declared (`self: Arc<Self>`, a Python
//!   method's first parameter), and neither is the argument that passes it
//!   (`Self::make(self, 1024)`). Mapping by position stops at
//!   a spread or variadic argument or parameter (`*args`, `...rest`,
//!   `params`).
//! - Values: integer and plain string literals, and constants of the file as
//!   [`super`] resolves them.
//!
//! **What is not followed (by design).**
//! - More than one level: `def outer(b): return make_key(b)` called as
//!   `outer(512)` gives nothing at the call, because `make_key(512)` is not
//!   itself a call the rules recognise.
//! - A function name defined more than once in the file (overloads, methods
//!   of the same name in two classes): ambiguous, never followed.
//! - A function name that a parameter, a local or an import around the call
//!   is bound to as well ([`super::Shadows`]): the call may mean that one.
//! - A parameter that is reassigned, updated or shadowed anywhere in the
//!   wrapper's body (`bits = bits * 2`), using the grammar's own
//!   constant-assignment matcher: the value at the call would not be the
//!   value in the body.
//! - A Python function with a decorator that is not known to pass its
//!   arguments on as they are (one of the standard library, or one of the file
//!   that only wraps `f(*args, **kwargs)`), a JavaScript function that names `arguments`,
//!   and any function in a file with names that are spelled in a way that is
//!   not read (`Syntax::is_respelled`).
//! - A parameter used in the body other than as a direct argument of a call
//!   or as a property value of an option bag passed directly to a call (for
//!   example, an options object built in one statement and passed in
//!   another).
//! - Calls through another receiver (`obj.make_key(1024)`), callbacks, and
//!   default parameter values.
//! - Anything in another file. Cross-file resolution is out of scope.
//!
//! **Bounds.** All work runs inside the file's [`PARSE_BUDGET`], and what
//! the calls render to counts towards [`super::MAX_RENDERED`]: past either,
//! the whole file falls back to line rules and is counted, as for the other
//! passes. There is no cap of its own that could drop a wrapper without a
//! trace. Only the bodies of functions that are called with a literal or a
//! constant are read, so a file full of calls that pass a parameter on costs
//! little. The budget is checked before each body call is rendered at a call
//! site and before each place in it is matched, since one call site can reach
//! every call of a body. Parameter
//! names are looked up in hash sets, so a definition with tens of thousands
//! of parameters keeps the work linear in the file. Rendered lines are
//! capped at [`super::MAX_CALL_TEXT`] bytes as everywhere else.

use super::engine::{named_children, Bindings, Ctx, Lookup};
use super::{Analysis, CallText, Grammar, Resolved, Shadows, NODES_PER_CHECK, PARSE_BUDGET};
use crate::source::Lang;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Instant;
use tree_sitter::Node;

/// One parameter position of a definition.
#[derive(Clone, Debug, PartialEq)]
enum Slot<'a> {
    /// A parameter bound to a plain name.
    Name(&'a str),
    /// A parameter without a usable name (destructuring, an unnamed Go
    /// parameter): it takes a position but is never resolved.
    Other,
    /// A spread or variadic parameter, or Python's bare `*`: positions stop
    /// mapping here.
    Rest,
}

/// The receiver a method declares among its parameters.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Receiver {
    /// None that a call could pass.
    None,
    /// Rust's `self` in any form; the first parameter of a Python method,
    /// whatever its name.
    First,
    /// The first parameter of a Python class method (the class).
    Class,
    /// A Python static method, which is called through its class all the
    /// same.
    Static,
}

/// A function definition that may be a wrapper.
struct Def<'t, 'a> {
    node: Node<'t>,
    name: &'a str,
    slots: Vec<Slot<'a>>,
    /// The names in `slots`, for lookups that stay linear in the size of
    /// the file however many parameters a definition has.
    named: HashSet<&'a str>,
    /// How many leading slots take positional arguments: up to the first
    /// [`Slot::Rest`].
    positional: usize,
    /// How the definition takes its receiver, which `slots` leaves out.
    receiver: Receiver,
    /// The name of a Python receiver.
    first: Option<&'a str>,
    body: Node<'t>,
    /// 1-based line of the definition.
    line: usize,
}

/// A call in a wrapper's body that receives some of its parameters directly.
struct Candidate<'t> {
    def: usize,
    call: Node<'t>,
    /// Parameter names passed directly into `call`.
    params: Vec<String>,
    /// Algorithm names the rules report for `call` with its parameters left
    /// as they are. Computed on first use.
    plain: Option<BTreeSet<String>>,
}

/// The name, parameter list and body of a definition, if `n` is one.
/// TypeScript and JavaScript arrow functions with a single unparenthesised
/// parameter give that parameter's identifier as the "list".
fn parts<'t>(g: Grammar, n: Node<'t>) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let field = |n: Node<'t>, f: &str| n.child_by_field_name(f);
    let plain = |n: Node<'t>| Some((field(n, "name")?, field(n, "parameters")?, field(n, "body")?));
    match (g, n.kind()) {
        (Grammar::Python, "function_definition")
        | (Grammar::Java, "method_declaration")
        | (Grammar::Go, "function_declaration")
        | (Grammar::CSharp, "method_declaration" | "local_function_statement")
        | (Grammar::Rust, "function_item")
        | (
            Grammar::TypeScript | Grammar::Tsx | Grammar::JavaScript,
            "function_declaration" | "generator_function_declaration" | "method_definition",
        ) => plain(n),
        (Grammar::TypeScript | Grammar::Tsx | Grammar::JavaScript, "variable_declarator") => {
            let name = field(n, "name").filter(|x| x.kind() == "identifier")?;
            let mut value = field(n, "value")?;
            while value.kind() == "parenthesized_expression" {
                value = value.named_child(0)?;
            }
            match value.kind() {
                "arrow_function" => {
                    let params = field(value, "parameters").or_else(|| field(value, "parameter"))?;
                    Some((name, params, field(value, "body")?))
                }
                "function_expression" | "function" | "generator_function" => {
                    Some((name, field(value, "parameters")?, field(value, "body")?))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// The name and body of a definition, if `n` is one (for
/// [`super::Function`]).
pub(super) fn name_and_body<'t>(g: Grammar, n: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    parts(g, n).map(|(name, _, body)| (name, body))
}

/// Whether `n` defines a function that may be a wrapper. Called on every
/// node of the first pass, so it only looks at `n` and its fields.
pub(super) fn is_definition(g: Grammar, n: Node<'_>) -> bool {
    parts(g, n).is_some()
}

/// The parameter positions of a definition, in order.
fn slots<'a>(g: Grammar, cx: &Ctx<'a>, params: Node<'_>) -> Vec<Slot<'a>> {
    let name = |n: Option<Node<'_>>| match n {
        Some(x) if x.kind() == "identifier" => Slot::Name(cx.name(x)),
        _ => Slot::Other,
    };
    if params.kind() == "identifier" {
        return vec![Slot::Name(cx.name(params))];
    }
    let mut out = Vec::new();
    for p in named_children(params) {
        let kind = p.kind();
        if cx.spec.is_comment(kind) {
            continue;
        }
        let field = |f: &str| p.child_by_field_name(f);
        let slot = match (g, kind) {
            (Grammar::Python, "identifier") => Slot::Name(cx.name(p)),
            (Grammar::Python, "typed_parameter") => match p.named_child(0) {
                Some(x) if x.kind() == "identifier" => Slot::Name(cx.name(x)),
                _ => Slot::Rest,
            },
            (Grammar::Python, "default_parameter" | "typed_default_parameter") => name(field("name")),
            (Grammar::Python, "list_splat_pattern" | "dictionary_splat_pattern" | "keyword_separator") => Slot::Rest,
            (Grammar::Python, "positional_separator") => continue,
            (Grammar::Java, "formal_parameter") => name(field("name")),
            (Grammar::Java, "spread_parameter") => Slot::Rest,
            (Grammar::Java, "receiver_parameter") => continue,
            (Grammar::Go, "parameter_declaration") => {
                let mut c = p.walk();
                let names: Vec<Slot> = p.children_by_field_name("name", &mut c).map(|x| name(Some(x))).collect();
                if names.is_empty() {
                    out.push(Slot::Other);
                } else {
                    out.extend(names);
                }
                continue;
            }
            (Grammar::Go, "variadic_parameter_declaration") => Slot::Rest,
            (Grammar::TypeScript | Grammar::Tsx | Grammar::JavaScript, "required_parameter" | "optional_parameter") => {
                match field("pattern") {
                    Some(x) if x.kind() == "this" => continue,
                    Some(x) if x.kind() == "rest_pattern" => Slot::Rest,
                    x => name(x),
                }
            }
            (Grammar::TypeScript | Grammar::Tsx | Grammar::JavaScript, "identifier") => Slot::Name(cx.name(p)),
            (Grammar::TypeScript | Grammar::Tsx | Grammar::JavaScript, "assignment_pattern") => name(field("left")),
            (Grammar::TypeScript | Grammar::Tsx | Grammar::JavaScript, "rest_pattern") => Slot::Rest,
            (Grammar::CSharp, "parameter") => {
                let is_params = named_children(p).into_iter().any(|m| m.kind() == "modifier" && cx.text(m) == "params");
                if is_params {
                    Slot::Rest
                } else {
                    name(field("name"))
                }
            }
            (Grammar::CSharp, "attribute_list") => continue,
            // `self: Arc<Self>`
            (Grammar::Rust, "parameter") if field("pattern").is_some_and(|p| p.kind() == "self") => continue,
            (Grammar::Rust, "parameter") => name(field("pattern")),
            (Grammar::Rust, "self_parameter" | "attribute_item") => continue,
            (Grammar::Rust, "variadic_parameter") => Slot::Rest,
            _ => Slot::Other,
        };
        out.push(slot);
    }
    out
}

/// How definition `n` with parameters `params` takes a receiver. `None` if a
/// decorator can change what a call passes on.
fn receiver(g: Grammar, cx: &Ctx<'_>, n: Node<'_>, params: Node<'_>, passing: &HashSet<&str>) -> Option<Receiver> {
    if g == Grammar::Rust {
        let method = named_children(params).into_iter().any(|p| {
            p.kind() == "self_parameter" || p.child_by_field_name("pattern").is_some_and(|x| p.kind() == "parameter" && x.kind() == "self")
        });
        return Some(if method { Receiver::First } else { Receiver::None });
    }
    if g != Grammar::Python {
        return Some(Receiver::None);
    }
    let mut kind = Receiver::First;
    let mut around = n.parent();
    if let Some(d) = around.filter(|d| d.kind() == "decorated_definition") {
        for decorator in named_children(d).into_iter().filter(|c| c.kind() == "decorator") {
            let whole = cx.text(decorator).trim_start_matches('@').trim();
            if passing.contains(whole) {
                continue;
            }
            let name = whole.split('(').next().unwrap_or("").trim();
            match name.rsplit('.').next().unwrap_or("") {
                "staticmethod" => kind = Receiver::Static,
                "classmethod" => kind = Receiver::Class,
                "abstractmethod" | "override" | "final" | "cache" | "lru_cache" | "contextmanager" | "asynccontextmanager" => {}
                _ => return None,
            }
        }
        around = d.parent();
    }
    let method = around.is_some_and(|b| b.kind() == "block" && b.parent().is_some_and(|c| c.kind() == "class_definition"));
    Some(if method { kind } else { Receiver::None })
}

/// The decorators of the file that call what they decorate with the arguments
/// they are given: one function around `f(*args, **kwargs)`.
fn passing_decorators<'a>(cx: &Ctx<'a>, defs: &[Node<'_>], bindings: &Bindings) -> HashSet<&'a str> {
    let mut found: HashMap<&str, bool> = HashMap::new();
    for n in defs {
        let Some(name) = n.child_by_field_name("name").map(|x| cx.name(x)) else { continue };
        let top = n.parent().is_some_and(|p| p.kind() == "module");
        let once = !found.contains_key(name);
        found.insert(name, once && top && !bindings.mentions(name) && passes_on(cx, *n));
    }
    found.into_iter().filter(|(_, passes)| *passes).map(|(name, _)| name).collect()
}

fn passes_on(cx: &Ctx<'_>, n: Node<'_>) -> bool {
    fn field<'t>(n: Node<'t>, name: &str) -> Option<Node<'t>> {
        n.child_by_field_name(name)
    }
    let Some((params, body)) = field(n, "parameters").zip(field(n, "body")) else { return false };
    let params = named_children(params);
    let [param] = params.as_slice() else { return false };
    if param.kind() != "identifier" {
        return false;
    }
    let f = cx.name(*param);
    // The function in it, which it returns.
    let mut inner = None;
    let mut returned = None;
    for s in named_children(body) {
        let def = if s.kind() == "decorated_definition" { field(s, "definition") } else { Some(s) };
        match s.kind() {
            "function_definition" | "decorated_definition" if inner.is_none() => inner = def.filter(|d| d.kind() == "function_definition"),
            "return_statement" if returned.is_none() => returned = s.named_child(0).filter(|x| x.kind() == "identifier"),
            // A docstring.
            "expression_statement" if s.named_child(0).is_some_and(|x| x.kind() == "string") => {}
            _ => return false,
        }
    }
    let Some((inner, returned)) = inner.zip(returned) else { return false };
    if field(inner, "name").map(|x| cx.name(x)) != Some(cx.name(returned)) {
        return false;
    }
    let taken: Vec<&str> = field(inner, "parameters").map(named_children).unwrap_or_default().into_iter().map(|p| cx.text(p)).collect();
    let [args, kwargs] = taken.as_slice() else { return false };
    let (Some(list), Some(dict)) = (args.strip_prefix('*'), kwargs.strip_prefix("**")) else { return false };
    if list.starts_with('*') || [list, dict].contains(&f) {
        return false;
    }
    // Every use of the three names, and that `f` gets both.
    let mut stack = vec![body];
    while let Some(x) = stack.pop() {
        stack.extend(named_children(x));
        if x.kind() != "identifier" {
            continue;
        }
        let name = cx.name(x);
        let parent = x.parent();
        let kind = parent.map_or("", |p| p.kind());
        let fine = if name == f {
            match kind {
                "call" => parent.and_then(|p| field(p, "arguments")).is_some_and(|a| {
                    let passed: Vec<&str> = named_children(a).into_iter().map(|a| cx.text(a)).collect();
                    passed == [*args, *kwargs]
                }),
                // `f.__name__`, `@wraps(f)`
                "attribute" => true,
                "argument_list" => parent.and_then(|p| p.parent()).and_then(|c| c.parent()).is_some_and(|d| d.kind() == "decorator"),
                _ => false,
            }
        } else if name == list {
            // A tuple cannot be changed, only bound again.
            matches!(kind, "list_splat_pattern" | "list_splat" | "argument_list" | "interpolation")
        } else if name == dict {
            matches!(kind, "dictionary_splat_pattern" | "dictionary_splat" | "interpolation")
        } else {
            true
        };
        if !fine {
            return false;
        }
    }
    true
}

/// Whether call `site`, through the receiver, passes the receiver of `def` as
/// an argument: `Self::make(self, 1024)`, `cls.make(obj, 1024)`.
fn passes_receiver(g: Grammar, cx: &Ctx<'_>, site: Node<'_>, def: &Def<'_, '_>) -> bool {
    let Some(f) = site.child_by_field_name("function").filter(|_| def.receiver == Receiver::First) else { return false };
    match g {
        Grammar::Rust => f.kind() == "scoped_identifier",
        // `cls` can be the name of an instance's first parameter as well.
        Grammar::Python => {
            let object = f.child_by_field_name("object").map(|o| cx.text(o));
            object == Some("cls") && def.first != Some("cls")
        }
        _ => false,
    }
}

/// The name a call calls, and whether it goes through the receiver of the
/// enclosing class (`self.f`, `this.f`, `Self::f`). `None` for any other
/// callee.
fn callee<'a>(g: Grammar, cx: &Ctx<'a>, call: Node<'_>) -> Option<(&'a str, bool)> {
    let ident = |n: Node<'_>| (n.kind() == "identifier").then(|| cx.name(n));
    if g == Grammar::Java {
        if call.kind() != "method_invocation" {
            return None;
        }
        let name = ident(call.child_by_field_name("name")?)?;
        return match call.child_by_field_name("object") {
            None => Some((name, false)),
            Some(o) if o.kind() == "this" => Some((name, true)),
            Some(_) => None,
        };
    }
    let f = call.child_by_field_name("function")?;
    if let Some(name) = ident(f) {
        return Some((name, false));
    }
    let field = |f2: &str| f.child_by_field_name(f2);
    let (receiver, member) = match (g, f.kind()) {
        (Grammar::Python, "attribute") => (field("object")?, field("attribute")?),
        (Grammar::TypeScript | Grammar::Tsx | Grammar::JavaScript, "member_expression") => (field("object")?, field("property")?),
        (Grammar::CSharp, "member_access_expression") => (field("expression")?, field("name")?),
        (Grammar::Rust, "scoped_identifier") => (field("path")?, field("name")?),
        (Grammar::Rust, "field_expression") => (field("value")?, field("field")?),
        _ => return None,
    };
    let own = match g {
        Grammar::Python => matches!(cx.text(receiver), "self" | "cls") && receiver.kind() == "identifier",
        Grammar::Rust => matches!(cx.text(receiver), "self" | "Self"),
        _ => receiver.kind() == "this",
    };
    let name = cx.name(member);
    (own && matches!(member.kind(), "identifier" | "property_identifier" | "field_identifier")).then_some((name, true))
}

/// One argument at a call site: its keyword (Python keyword argument, C#
/// named argument), its value node, or `Err(())` for a spread.
fn argument<'t, 'a>(g: Grammar, cx: &Ctx<'a>, a: Node<'t>) -> Result<(Option<&'a str>, Option<Node<'t>>), ()> {
    match a.kind() {
        "list_splat" | "dictionary_splat" | "spread_element" | "variadic_argument" => Err(()),
        "keyword_argument" if g == Grammar::Python => {
            Ok((a.child_by_field_name("name").map(|n| cx.text(n)), a.child_by_field_name("value")))
        }
        _ => {
            let keyword = (g == Grammar::CSharp).then(|| a.child_by_field_name("name")).flatten().map(|n| cx.text(n));
            // C# `argument` nodes and Rust casts give their value; `out`
            // and `ref` arguments give none.
            let value =
                if a.kind() == "argument" || a.kind() == "type_cast_expression" { cx.spec.named_argument_value(a) } else { Some(a) };
            Ok((keyword, value))
        }
    }
}

/// The parameters of `def` passed directly into `call`: as arguments, as
/// values of named arguments or casts, or as property values (or shorthand
/// properties) of option bags passed as arguments.
fn passed_params(cx: &Ctx<'_>, def: &Def<'_, '_>, call: Node<'_>) -> Vec<String> {
    let Some(seg) = cx.call_segment(call) else { return vec![] };
    let Some(args) = cx.spec.arguments(call) else { return vec![] };
    let mut idents = Vec::new();
    for a in named_children(args) {
        if a.kind() == "identifier" {
            idents.push(a);
        } else if let Some(v) = cx.spec.named_argument_value(a).filter(|v| v.kind() == "identifier") {
            idents.push(v);
        }
    }
    for bag in &seg.bags {
        for p in named_children(*bag) {
            if let Some((k, v)) = cx.spec.property(p) {
                if k == v || v.kind() == "identifier" {
                    idents.push(v);
                }
            }
        }
    }
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for i in idents {
        let t = cx.name(i);
        if def.named.contains(t) && seen.insert(t) {
            out.push(t.to_string());
        }
    }
    out
}

/// Parameter names that are rebound anywhere in `body` (assigned, updated,
/// shadowed by a local of the same name, the parameter of a nested
/// function): never substituted. JavaScript's `arguments` reaches every
/// parameter, so none is if the body names it.
fn rebound(g: Grammar, cx: &Ctx<'_>, body: Node<'_>, started: Instant) -> Option<Bindings> {
    let lang = g.lang();
    let mut b = Bindings::default();
    let mut inert = Vec::new();
    let mut stack = vec![body];
    let mut visited = 0usize;
    while let Some(n) = stack.pop() {
        visited += 1;
        if visited.is_multiple_of(NODES_PER_CHECK) && started.elapsed() > PARSE_BUDGET {
            return None;
        }
        let kind = n.kind();
        if cx.spec.is_comment(kind) || (cx.spec.is_string(kind) && cx.spec.is_text(n)) {
            inert.extend(cx.spec.trusts(cx, n).then(|| n.byte_range()));
            continue;
        }
        cx.spec.collect_bindings(cx, n, &mut b);
        if kind == "identifier" && lang == Lang::Js && cx.text(n) == "arguments" {
            b.unreadable();
        }
        let mut c = n.walk();
        stack.extend(n.children(&mut c));
    }
    cx.spec.collect_from_text(&super::engine::code_in(cx.text(body), body.start_byte(), &inert), &mut b);
    Some(b)
}

/// The file's constants plus the parameters of one wrapper at one call site.
struct Overlay<'b> {
    base: &'b Bindings,
    /// parameter -> (value, line of the wrapper's definition)
    params: HashMap<&'b str, (&'b str, usize)>,
}

impl Lookup for Overlay<'_> {
    fn lookup(&self, name: &str, at: usize) -> Option<(&str, usize)> {
        match self.params.get(name) {
            Some((v, l)) => Some((v, *l)),
            None => self.base.lookup(name, at),
        }
    }
}

/// Compile what [`reported`] needs. The first file with a wrapper would pay for
/// it with its own parse budget, and lose its analysis on a busy machine.
pub(super) fn prepare(g: Grammar) {
    let text = String::from("f()");
    let (keys, strings, resolved, pieces) = (vec![], vec![], vec![], vec![]);
    reported(g, &CallText { callee_end: 1, text, keys, strings, resolved, pieces, cut: false, doubt: false });
}

/// Algorithm names the rules report for `call` alone, as a logical line.
fn reported(g: Grammar, call: &CallText) -> BTreeSet<String> {
    // Every byte is inert, so only the logical line itself is matched (with
    // its own `accepts`), never the text as a physical line.
    let a = Analysis {
        inert: std::iter::once(0..call.text.len().max(1)).collect(),
        calls: BTreeMap::from([(0, vec![CallText { pieces: vec![], ..call.clone() }])]),
        ..Analysis::default()
    };
    crate::source::scan_source_with(g.lang(), "", &call.text, Some(&a)).into_iter().filter_map(|f| f.algorithm.map(|a| a.name)).collect()
}

/// `call` narrowed to the places a match may start (the callee, each
/// option-bag key) whose matches report something not in `plain`.
/// `Some(None)` if there is none: the substitution is not a recognised
/// argument. `None` when the budget runs out, checked before each place is
/// matched (a call can have hundreds of option-bag keys).
fn narrow(g: Grammar, call: CallText, plain: &BTreeSet<String>, started: Instant) -> Option<Option<CallText>> {
    let adds = |c: &CallText| -> Option<bool> {
        if started.elapsed() > PARSE_BUDGET {
            return None;
        }
        Some(!reported(g, c).is_subset(plain))
    };
    let keep_callee = call.callee_end > 0 && adds(&CallText { keys: vec![], ..call.clone() })?;
    let mut keys = Vec::new();
    for k in &call.keys {
        if adds(&CallText { callee_end: 0, keys: vec![k.clone()], ..call.clone() })? {
            keys.push(k.clone());
        }
    }
    if !keep_callee && keys.is_empty() {
        return Some(None);
    }
    Some(Some(CallText { callee_end: if keep_callee { call.callee_end } else { 0 }, keys, ..call }))
}

/// The class around `n`: its name, or its node if it has none (an anonymous
/// class, an object literal), and its header, which names its base classes.
#[derive(Clone, PartialEq)]
struct Class<'a> {
    name: Result<&'a str, usize>,
    header: &'a str,
}

fn class_around<'a>(cx: &Ctx<'a>, n: Node<'_>, started: Instant) -> Option<Class<'a>> {
    let mut from = n;
    while let Some(x) = from.parent() {
        if started.elapsed() > PARSE_BUDGET {
            return None;
        }
        let body = match x.kind() {
            "class_definition"
            | "class_declaration"
            | "abstract_class_declaration"
            | "class"
            | "enum_declaration"
            | "interface_declaration"
            | "record_declaration"
            | "struct_declaration"
            | "impl_item"
            | "trait_item" => x.child_by_field_name("body"),
            "object_creation_expression" if from.kind() == "class_body" => Some(from),
            // Methods of an object literal.
            "object" => Some(x),
            _ => None,
        };
        if let Some(body) = body {
            let name = x.child_by_field_name("name").or_else(|| x.child_by_field_name("type").filter(|_| x.kind() == "impl_item"));
            let text = cx.text(x);
            let header = text.get(..body.start_byte() - x.start_byte()).unwrap_or("");
            return Some(Class { name: name.map(|n| cx.text(n)).ok_or(x.id()), header });
        }
        from = x;
    }
    None
}

/// Whether a call through the receiver (`self.f()`) in class `site` can
/// reach a method of class `def`: the same class, or one it is based on.
fn reaches(site: &Option<Class<'_>>, def: &Option<Class<'_>>) -> bool {
    match (site, def) {
        (Some(s), Some(d)) => {
            s.name == d.name || d.name.is_ok_and(|n| s.header.split(|c: char| !c.is_alphanumeric() && c != '_').any(|w| w == n))
        }
        (s, d) => s == d,
    }
}

/// A call to a wrapper with a literal or a constant.
struct Site<'t, 'a> {
    node: Node<'t>,
    def: usize,
    /// (parameter, value, the constant it came from).
    values: Vec<(&'a str, String, Option<Resolved>)>,
}

/// Resolve calls to wrappers one level deep: for each call to a wrapper
/// whose arguments for the wrapper's parameters are literals or constants,
/// the calls in the wrapper's body that receive those parameters, rendered
/// with the values and narrowed to what the values add. Returned as
/// (call-site start byte, call-site 0-based row, rendered call). `None` when
/// the budget runs out, or the calls render to more than `most` bytes.
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve<'t>(
    cx: &Ctx<'_>,
    g: Grammar,
    def_nodes: &[Node<'t>],
    calls: &[Node<'t>],
    bindings: &Bindings,
    shadows: &Shadows,
    started: Instant,
    mut most: usize,
) -> Option<Vec<(usize, usize, CallText)>> {
    // The names of what is resolved, which can be longer than the text.
    let mut most_names = most;
    let mut out = Vec::new();
    if def_nodes.is_empty() || calls.is_empty() || bindings.is_unreadable() {
        return Some(out);
    }
    let passing = if g == Grammar::Python { passing_decorators(cx, def_nodes, bindings) } else { HashSet::new() };
    let mut defs: Vec<Def> = def_nodes
        .iter()
        .filter_map(|n| {
            let (name, params, body) = parts(g, *n)?;
            // Of a name that is defined again, both count below.
            let receiver = receiver(g, cx, *n, params, &passing);
            let mut slots = slots(g, cx, params);
            let first = match (slots.first(), receiver) {
                (Some(Slot::Name(n)), _) => Some(*n),
                _ => None,
            };
            if g == Grammar::Python && matches!(receiver, Some(Receiver::First | Receiver::Class)) && slots.first() != Some(&Slot::Rest) {
                slots.drain(..1.min(slots.len()));
            }
            if receiver.is_none() {
                slots.clear();
            }
            let receiver = receiver.unwrap_or(Receiver::None);
            let named = slots
                .iter()
                .filter_map(|s| match s {
                    Slot::Name(n) if !n.is_empty() => Some(*n),
                    _ => None,
                })
                .collect();
            let positional = slots.iter().position(|s| *s == Slot::Rest).unwrap_or(slots.len());
            let name = cx.name(name);
            // An identifier the parser filled in for a damaged file.
            if name.is_empty() {
                return None;
            }
            Some(Def { node: *n, name, slots, named, positional, receiver, first, body, line: n.start_position().row + 1 })
        })
        .collect();
    defs.sort_by_key(|d| d.node.start_byte());
    let mut sorted: Vec<Node> = calls.to_vec();
    sorted.sort_by_key(|c| (c.start_byte(), std::cmp::Reverse(c.end_byte())));

    // Names defined once: a name defined again is ambiguous.
    let mut defined: HashMap<&str, Option<usize>> = HashMap::new();
    for (i, d) in defs.iter().enumerate() {
        defined.entry(d.name).and_modify(|x| *x = None).or_insert(Some(i));
    }

    // Call sites: calls to one of these names that pass it a literal or a
    // constant.
    let mut sites: Vec<Site> = Vec::new();
    let mut classes: HashMap<usize, Option<Class>> = HashMap::new();
    for (i, site) in sorted.iter().enumerate() {
        if i.is_multiple_of(NODES_PER_CHECK) && started.elapsed() > PARSE_BUDGET {
            return None;
        }
        let Some((name, own)) = callee(g, cx, *site) else { continue };
        let Some(d) = defined.get(name).copied().flatten() else { continue };
        let def = &defs[d];
        // A Python method is not reached by its bare name.
        if g == Grammar::Python && def.receiver != Receiver::None && !own {
            continue;
        }
        if !own && shadows.hide(name, site.start_byte()) {
            continue;
        }
        let mut skip = usize::from(passes_receiver(g, cx, *site, def));
        let Some(args) = cx.spec.arguments(*site) else { continue };
        let mut values: Vec<(&str, String, Option<Resolved>)> = Vec::new();
        let mut assigned: HashSet<&str> = HashSet::new();
        let mut position = Some(0usize);
        for a in named_children(args) {
            if cx.spec.is_comment(a.kind()) {
                continue;
            }
            let Ok((keyword, value)) = argument(g, cx, a) else {
                position = None;
                continue;
            };
            if keyword.is_none() && position.is_some() && skip > 0 {
                skip -= 1;
                continue;
            }
            let param = match keyword {
                Some(k) => def.named.get(k).copied(),
                None => position.and_then(|p| {
                    position = Some(p + 1);
                    match def.slots[..def.positional].get(p) {
                        Some(Slot::Name(n)) => Some(*n),
                        _ => None,
                    }
                }),
            };
            let (Some(param), Some(value)) = (param, value) else { continue };
            if assigned.contains(param) {
                continue;
            }
            let entry = if let Some(lit) = cx.literal(value) {
                Some((param, lit, None))
            } else if value.kind() == "identifier" {
                let ident = cx.name(value);
                bindings
                    .lookup(ident, value.start_byte())
                    .map(|(v, line)| (param, v.to_string(), Some(Resolved { name: ident.to_string(), value: v.to_string(), line })))
            } else {
                None
            };
            if let Some(e) = entry {
                assigned.insert(param);
                values.push(e);
            }
        }
        if values.is_empty() {
            continue;
        }
        if own {
            let class = classes.entry(d).or_insert_with(|| class_around(cx, def.node, started));
            if !reaches(&class_around(cx, *site, started), class) {
                continue;
            }
        }
        sites.push(Site { node: *site, def: d, values });
    }
    if sites.is_empty() {
        return Some(out);
    }
    let called: HashSet<usize> = sites.iter().map(|s| s.def).collect();

    // Candidates: calls whose innermost enclosing definition is called at one
    // of these sites and passes them one of its parameters directly. Definitions are tree nodes, so they nest or
    // are disjoint: on a stack of the open ones, swept in source order, the
    // innermost is on top, and whatever has ended is popped from the top
    // (amortised constant time, however deep the nesting).
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    let mut next = 0;
    for (i, call) in sorted.iter().enumerate() {
        if i.is_multiple_of(NODES_PER_CHECK) && started.elapsed() > PARSE_BUDGET {
            return None;
        }
        let at = call.start_byte();
        while next < defs.len() && defs[next].node.start_byte() <= at {
            let start = defs[next].node.start_byte();
            while open.last().is_some_and(|d| defs[*d].node.end_byte() <= start) {
                open.pop();
            }
            open.push(next);
            next += 1;
        }
        while open.last().is_some_and(|d| defs[*d].node.end_byte() <= at) {
            open.pop();
        }
        let Some(&d) = open.last().filter(|d| called.contains(d)) else { continue };
        let body = defs[d].body.byte_range();
        if !(body.start <= at && call.end_byte() <= body.end) {
            continue;
        }
        let params = passed_params(cx, &defs[d], *call);
        if !params.is_empty() {
            candidates.push(Candidate { def: d, call: *call, params, plain: None });
        }
    }
    if candidates.is_empty() {
        return Some(out);
    }

    // Each wrapper's parameters that its body never rebinds.
    let mut usable: HashMap<usize, HashSet<&str>> = HashMap::new();
    for c in &candidates {
        if usable.contains_key(&c.def) {
            continue;
        }
        let def = &defs[c.def];
        let b = rebound(g, cx, def.body, started)?;
        let names = def.slots.iter().filter_map(|s| match s {
            Slot::Name(n) if !n.is_empty() && !b.mentions(n) => Some(*n),
            _ => None,
        });
        usable.insert(c.def, names.collect());
    }
    let mut by_def: HashMap<usize, Vec<usize>> = HashMap::new();
    for (i, c) in candidates.iter().enumerate() {
        if c.params.iter().any(|p| usable[&c.def].contains(p.as_str())) {
            by_def.entry(c.def).or_default().push(i);
        }
    }

    // The body calls at each site.
    let mut narrowed: HashMap<(usize, String), Option<CallText>> = HashMap::new();
    for (i, Site { node: site, def: d, values }) in sites.into_iter().enumerate() {
        if i.is_multiple_of(NODES_PER_CHECK) && started.elapsed() > PARSE_BUDGET {
            return None;
        }
        let Some(cands) = by_def.get(&d) else { continue };
        let def = &defs[d];
        let values: Vec<_> = values.into_iter().filter(|(p, _, _)| usable[&d].contains(p)).collect();
        // Where each parameter is in `values`.
        let assigned: HashMap<&str, usize> = values.iter().enumerate().map(|(i, (p, _, _))| (*p, i)).collect();
        if values.is_empty() {
            continue;
        }
        let overlay = Overlay { base: bindings, params: values.iter().map(|(p, v, _)| (*p, (v.as_str(), def.line))).collect() };
        for &ci in cands {
            // One call site can reach every call of the body, each rendered
            // and matched: check the budget for every one.
            if started.elapsed() > PARSE_BUDGET {
                return None;
            }
            if !candidates[ci].params.iter().any(|p| assigned.contains_key(p.as_str())) {
                continue;
            }
            let Some(seg) = cx.call_segment(candidates[ci].call) else { continue };
            let Some((mut text, _)) = cx.render(&seg, &overlay, started) else {
                if started.elapsed() > PARSE_BUDGET {
                    return None;
                }
                continue;
            };
            let key = (ci, text.text.clone());
            let kept = match narrowed.get(&key) {
                Some(k) => k.clone(),
                None => {
                    if candidates[ci].plain.is_none() {
                        let plain = cx.render(&seg, bindings, started).map(|(t, _)| reported(g, &t)).unwrap_or_default();
                        candidates[ci].plain = Some(plain);
                    }
                    let plain = candidates[ci].plain.as_ref().expect("set above");
                    let k = narrow(g, text.clone(), plain, started)?;
                    narrowed.insert(key, k.clone());
                    k
                }
            };
            let Some(kept) = kept else { continue };
            text = kept;
            // Name each substituted parameter after its wrapper, and put the
            // constants the call site passed first.
            let mut constants: Vec<Resolved> = Vec::new();
            let mut resolved: Vec<Resolved> = Vec::new();
            for r in &text.resolved {
                if let Some((p, _, constant)) = assigned.get(r.name.as_str()).map(|i| &values[*i]) {
                    if let Some(c) = constant.as_ref().filter(|c| !constants.contains(c)) {
                        constants.push(c.clone());
                    }
                    resolved.push(Resolved { name: format!("{}({p})", def.name), ..r.clone() });
                } else {
                    resolved.push(r.clone());
                }
            }
            constants.extend(resolved);
            text.resolved = constants;
            // The finding is at the call to the wrapper.
            text.pieces.clear();
            most = most.checked_sub(text.text.len())?;
            most_names = most_names.checked_sub(text.noted())?;
            out.push((site.start_byte(), site.start_position().row, text));
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use crate::ast::{analyze, Grammar};

    /// (0-based row, rendered text, note parts) of every logical line.
    fn calls(g: Grammar, src: &str) -> Vec<(usize, String, Vec<String>)> {
        analyze(g, src)
            .expect("analysed")
            .calls
            .into_iter()
            .flat_map(|(l, v)| {
                v.into_iter().map(move |c| {
                    let notes = c.resolved.iter().map(|r| format!("{} = {} (line {})", r.name, r.value, r.line)).collect();
                    (l, c.text, notes)
                })
            })
            .collect()
    }

    /// (1-based line, algorithm name) of every finding, with syntax analysis.
    fn names(path: &str, src: &str) -> Vec<(usize, String)> {
        let mut stats = crate::ScanStats::default();
        let f = crate::scan_bytes_with(path, src.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, true, &mut stats);
        assert_eq!(stats.syntax_analysed, 1, "{path}: not analysed");
        let mut v: Vec<(usize, String)> = f.into_iter().filter_map(|f| Some((f.location.line?, f.algorithm?.name))).collect();
        v.sort();
        v
    }

    fn rows(v: &[(usize, &str)]) -> Vec<(usize, String)> {
        v.iter().map(|(l, n)| (*l, n.to_string())).collect()
    }

    /// `rows(v)`, plus `helpers` when the `experimental-helpers` feature is
    /// on: a call to a function whose body uses an algorithm is then itself
    /// a use, unsized (source/helpers.rs; tests/corpus/README.md, "Direct
    /// and transitive uses").
    fn rows_with_helpers(v: &[(usize, &str)], helpers: &[(usize, &str)]) -> Vec<(usize, String)> {
        let mut r = rows(v);
        if cfg!(feature = "experimental-helpers") {
            r.extend(rows(helpers));
            r.sort();
        }
        r
    }

    #[test]
    fn python_wrapper_resolves_a_literal_a_constant_and_a_keyword() {
        let src = "BITS = 1024\ndef make_key(bits):\n    return rsa.generate_private_key(public_exponent=65537, key_size=bits)\nk = make_key(512)\nk = make_key(BITS)\nk = make_key(bits=3072)\n";
        let got = calls(Grammar::Python, src);
        assert_eq!(
            got,
            vec![
                (
                    3,
                    "rsa.generate_private_key(public_exponent=65537, key_size=512)".to_string(),
                    vec!["make_key(bits) = 512 (line 2)".to_string()]
                ),
                // The call itself, with the constant resolved (it reports nothing).
                (4, "make_key(1024)".to_string(), vec!["BITS = 1024 (line 1)".to_string()]),
                (
                    4,
                    "rsa.generate_private_key(public_exponent=65537, key_size=1024)".to_string(),
                    vec!["BITS = 1024 (line 1)".to_string(), "make_key(bits) = 1024 (line 2)".to_string()]
                ),
                (
                    5,
                    "rsa.generate_private_key(public_exponent=65537, key_size=3072)".to_string(),
                    vec!["make_key(bits) = 3072 (line 2)".to_string()]
                ),
            ]
        );
        assert_eq!(names("a.py", src), rows(&[(3, "RSA"), (4, "RSA-512"), (5, "RSA-1024"), (6, "RSA-3072")]));
    }

    #[test]
    fn two_level_wrappers_are_not_resolved() {
        let src = "def make_key(bits):\n    return rsa.generate_private_key(key_size=bits)\ndef outer(b):\n    return make_key(b)\nk = outer(512)\n";
        assert!(calls(Grammar::Python, src).is_empty());
        // With helpers, line 4 calls make_key: a use, with the size unknown.
        assert_eq!(names("a.py", src), rows_with_helpers(&[(2, "RSA")], &[(4, "RSA")]));
    }

    #[test]
    fn data_parameters_add_nothing() {
        // The parameter does not change what the rules report: no finding at the call.
        let src = "def digest(data):\n    return hashlib.md5(data)\nd = digest(b'x')\nd = digest('abc')\n";
        assert!(calls(Grammar::Python, src).is_empty());
        // With helpers, each call to digest is a use of MD5.
        assert_eq!(names("a.py", src), rows_with_helpers(&[(2, "MD5")], &[(3, "MD5"), (4, "MD5")]));
    }

    #[test]
    fn rebound_shadowed_ambiguous_and_non_literal_are_not_resolved() {
        let cases = [
            // Reassigned in the body.
            "def k(bits):\n    bits = bits * 2\n    return rsa.generate_private_key(key_size=bits)\nk(1024)\n",
            "def k(bits):\n    bits += 1\n    return rsa.generate_private_key(key_size=bits)\nk(1024)\n",
            // Defined twice.
            "def k(bits):\n    return rsa.generate_private_key(key_size=bits)\ndef k(bits):\n    return None\nk(1024)\n",
            // A runtime value, a parameter, an ambiguous name.
            "def k(bits):\n    return rsa.generate_private_key(key_size=bits)\nk(n + 1)\ndef f(m):\n    k(m)\nX = 1\nX = 2\nk(X)\n",
            // Another receiver; a spread.
            "def k(bits):\n    return rsa.generate_private_key(key_size=bits)\nobj.k(1024)\nk(*[1024])\n",
            // A method called bare, which is not the method.
            "class A:\n    def k(self, bits):\n        return rsa.generate_private_key(key_size=bits)\nk(1024)\n",
            // Strings and comments are not calls.
            "def k(bits):\n    return rsa.generate_private_key(key_size=bits)\ns = 'k(1024)'\n# k(1024)\n",
        ];
        for src in cases {
            assert!(calls(Grammar::Python, src).iter().all(|(_, t, _)| !t.contains("1024")), "{src}: {:?}", calls(Grammar::Python, src));
        }
    }

    #[test]
    fn python_methods_through_self_and_keyword_only_parameters() {
        let src = "class A:\n    def k(self, bits):\n        return rsa.generate_private_key(key_size=bits)\n    def f(self):\n        return self.k(1024)\ndef g(*, bits):\n    return rsa.generate_private_key(key_size=bits)\ng(2048)\ng(bits=512)\n";
        // `g(2048)` passes a keyword-only parameter by position, so the size
        // is not resolved; with helpers it is still a use of g's RSA.
        assert_eq!(names("a.py", src), rows_with_helpers(&[(3, "RSA"), (5, "RSA-1024"), (7, "RSA"), (9, "RSA-512")], &[(8, "RSA")]));
    }

    #[test]
    fn java_go_csharp_rust_and_typescript_wrappers() {
        let java = "class A {\n  static final int B = 1024;\n  static void gen(int bits) throws Exception {\n    kpg.initialize(new RSAKeyGenParameterSpec(bits, RSAKeyGenParameterSpec.F4));\n  }\n  void f() throws Exception {\n    gen(B);\n    this.gen(2048);\n  }\n}\n";
        assert_eq!(names("A.java", java), rows(&[(4, "RSA"), (7, "RSA-1024"), (8, "RSA-2048")]));
        let go = "package a\nconst b = 1024\nfunc newKey(bits int) (*rsa.PrivateKey, error) {\n\treturn rsa.GenerateKey(rand.Reader, bits)\n}\nfunc f() {\n\tnewKey(b)\n\tnewKey(3072)\n}\n";
        assert_eq!(names("a.go", go), rows(&[(4, "RSA"), (7, "RSA-1024"), (8, "RSA-3072")]));
        let cs = "class A {\n  static RSA Make(int bits) => RSA.Create(bits);\n  void F() {\n    Make(1024);\n    this.Make(bits: 2048);\n  }\n}\n";
        assert_eq!(names("A.cs", cs), rows(&[(2, "RSA"), (4, "RSA-1024"), (5, "RSA-2048")]));
        let rs = "const B: usize = 1024;\nfn make(rng: &mut R, bits: usize) -> RsaPrivateKey {\n    RsaPrivateKey::new(rng, bits).unwrap()\n}\nfn f() { make(&mut r, B); }\n";
        // Line 2 names `RsaPrivateKey` as the return type.
        assert_eq!(names("a.rs", rs), rows(&[(2, "RSA"), (3, "RSA"), (5, "RSA-1024")]));
        let ts = "const E = 65537;\nfunction rsaKeys(modulusLength: number) {\n  return generateKeyPairSync('rsa', { modulusLength });\n}\nconst sign = (bits: number) =>\n  subtle.generateKey({ name: 'RSA-PSS', modulusLength: bits, hash: 'SHA-256' }, true, ['sign']);\nrsaKeys(1024);\nsign(2048);\n";
        // The hash named next to the key size is reported once, in the body.
        assert_eq!(names("a.ts", ts), rows(&[(3, "RSA"), (6, "RSA"), (6, "SHA-256"), (7, "RSA-1024"), (8, "RSA-2048")]));
    }

    #[test]
    fn curves_are_resolved() {
        let ts = "function ecdh(curve: string) {\n  return createECDH(curve);\n}\necdh('secp256k1');\n";
        assert_eq!(names("a.ts", ts), rows(&[(4, "ECDH-secp256k1")]));
        let py = "def key(curve):\n    return ECC.generate(curve=curve)\nkey('P-256')\n";
        let got = names("a.py", py);
        assert!(got.iter().any(|(l, n)| *l == 3 && n.contains("P256")), "{got:?}");
    }

    /// U2-F12: only the first 256 calls that pass a parameter on were
    /// looked at, and nothing said so.
    #[test]
    fn no_wrapper_is_dropped_however_many_calls_pass_a_parameter_on() {
        let mut src = String::new();
        for i in 0..300 {
            src.push_str(&format!("def k{i}(bits):\n    return rsa.generate_private_key(key_size=bits)\n"));
        }
        src.push_str("k0(1024)\nk255(1024)\nk256(1024)\nk299(1024)\n");
        let got: Vec<usize> = calls(Grammar::Python, &src).into_iter().map(|(l, _, _)| l).collect();
        assert_eq!(got, vec![600, 601, 602, 603]);
        let filler = "    print(x)\n".repeat(400);
        let src = format!("def f(x):\n{filler}def mk(bits):\n    return RSA.generate(bits)\nk = mk(1024)\n");
        assert!(names("a.py", &src).contains(&(404, "RSA-1024".to_string())), "{:?}", names("a.py", &src));
    }

    /// The adversarial inputs of the plan: 10 000 wrapper definitions, each
    /// called; one wrapper called 40 000 times with a different value each
    /// time (every call a new rendering to match); 100 000 nested
    /// definitions; one wrapper whose body has 256 calls, each with an
    /// option bag of 150 keys, called 2 000 times (every call site 256
    /// renderings, each matched once per key); and a wrapper with 30 000
    /// parameters, called with 30 000 keyword arguments, passing all of
    /// them into its body call, or called 30 000 times. Each file is under the size cap and finishes
    /// in under 2 s, in the analysis budget or by falling back to line rules.
    #[test]
    fn ten_thousand_wrappers_finish_in_time() {
        let mut many_defs = String::new();
        for i in 0..10_000 {
            many_defs.push_str(&format!("def k{i}(b):\n    return rsa.generate_private_key(key_size=b)\n"));
        }
        for i in 0..10_000 {
            many_defs.push_str(&format!("k{i}({})\n", 1024 + i % 3));
        }
        let mut many_values = String::from("def k(b):\n    return rsa.generate_private_key(key_size=b)\n");
        for i in 0..40_000 {
            many_values.push_str(&format!("k({})\n", 10_000 + i));
        }
        // Definitions nested 100 000 deep, the innermost passing its parameter on.
        let depth = 100_000;
        let nested = format!("{}createECDH(c);{}\nf('P-256');\n", "function f(c) {".repeat(depth), "}".repeat(depth));
        let keys: Vec<String> = (0..150).map(|j| format!("k{j}: b")).collect();
        let call = format!("  subtle.generateKey({{ name: 'RSA-PSS', modulusLength: b, {} }}, true, ['sign']);\n", keys.join(", "));
        let mut wide_bodies = format!("function w(b) {{\n{}}}\n", call.repeat(256));
        for i in 0..2_000 {
            wide_bodies.push_str(&format!("w({});\n", 1000 + i));
        }
        let params: Vec<String> = (0..30_000).map(|i| format!("p{i}")).collect();
        let keywords: Vec<String> = params.iter().map(|p| format!("{p}=1024")).collect();
        let many_keywords =
            format!("def w({}):\n    return rsa.generate_private_key(key_size=p0)\nw({})\n", params.join(", "), keywords.join(", "));
        let many_passed = format!("def w({0}):\n    return rsa.generate_private_key({0})\nw(1024)\n", params.join(", "));
        let many_sites =
            format!("def w({}):\n    return rsa.generate_private_key(key_size=p0)\n{}", params.join(", "), "w(1024)\n".repeat(30_000));
        let cases = [
            ("10k definitions", "a.py", many_defs, Some(10_000)),
            ("40k values", "a.py", many_values, None),
            ("nested definitions", "a.js", nested, None),
            ("256 body calls of 150 keys", "a.ts", wide_bodies, None),
            ("30k keyword arguments", "a.py", many_keywords, None),
            ("30k parameters passed on", "a.py", many_passed, None),
            ("30k calls to a wrapper of 30k parameters", "a.py", many_sites, None),
        ];
        for (what, path, src, sized) in cases {
            assert!(src.len() <= 2 * 1024 * 1024, "{what}: {} bytes", src.len());
            // A machine with other work can be slow once: the best of up to five.
            let limit = std::time::Duration::from_secs(2);
            let mut took = Vec::new();
            let (f, stats) = loop {
                let started = std::time::Instant::now();
                let mut stats = crate::ScanStats::default();
                let f = crate::scan_bytes_with(path, src.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, true, &mut stats);
                took.push(started.elapsed());
                if took.last().is_some_and(|t| *t < limit) || took.len() == 5 {
                    break (f, stats);
                }
            };
            assert!(took.iter().any(|t| *t < limit), "{what}: {took:?}");
            assert_eq!(stats.syntax_analysed + stats.syntax_fallbacks, 1, "{what}");
            if let (1, Some(n)) = (stats.syntax_analysed, sized) {
                let got = f.iter().filter(|f| f.algorithm.as_ref().is_some_and(|a| a.name.starts_with("RSA-"))).count();
                assert_eq!(got, n, "{what}");
            }
        }
    }
}
