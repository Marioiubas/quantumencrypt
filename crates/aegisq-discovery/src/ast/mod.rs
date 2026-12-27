//! Syntax-aware analysis built on tree-sitter.
//!
//! The pattern rules in [`crate::source`] see one physical line at a time.
//! This module parses the whole file and gives them what a line cannot:
//!
//! 1. **Multi-line calls.** Every call that spans several lines is rendered
//!    as one logical line, so `rsa.generate_private_key(\n    key_size=1024)`
//!    matches like its single-line form.
//! 2. **Constant propagation.** Bare identifiers passed as arguments are
//!    replaced by the literal they are bound to in the same file
//!    (`KEY_SIZE = 1024`, `static final int BITS = 1024;`, `const bits = 1024`).
//!    The analysis is intra-file and flow-insensitive, and deliberately
//!    conservative: a name that is bound to two different values anywhere in
//!    the file, assigned a non-literal, reassigned, imported, or used as a
//!    parameter, loop or pattern variable is never resolved. Nor is a name
//!    used where the binding is not in scope ([`Scope`]): a local of another
//!    function, or a constant that a base class may hide. A base class hides
//!    none if it is a well-known one without constants (`Runnable`), or one of
//!    this file whose own bases are known. A constant that an unknown Rust
//!    macro is given is in doubt: only a weak value is reported from it, with
//!    low confidence. Arguments of a call nested in a rendered call (the
//!    receiver of a method chain split over lines) are resolved too.
//! 3. **No matches inside strings or comments.** A rule match that starts in
//!    a string literal or comment (`print("hashlib.md5(")`, `# rsa.generate…`)
//!    is discarded. In a rendered call, a match must also start in the callee,
//!    not in the arguments. Code interpolated in a string is code, and text
//!    that a grammar may have taken for a string or comment by mistake
//!    (`Syntax::trusts`) is not inert. The analysis still tells the two apart (see
//!    [`Analysis::in_string_literal`]), so that string-only rules, such as
//!    the AI endpoint and model-name rules, can match inside string literals
//!    while comments stay excluded for every rule.
//! 4. **Option bags** (grammars with object literals: TypeScript and
//!    JavaScript). An object literal passed directly to a call is part of the
//!    call's logical line: its property values resolve like arguments, and a
//!    match may also start at one of its property keys. A multi-line object
//!    literal anywhere else is a logical line of its own, matched only at its
//!    keys. The keys of a rendered option bag are left out of physical-line
//!    matching, so `{ name: "RSA-PSS", modulusLength: 2048 }` written over
//!    several lines gives one RSA-2048 finding, not one per line.
//! 5. **Wrappers, one level deep** (every grammar, `wrappers.rs`). When a
//!    function of the file passes one of its parameters straight into a call
//!    the rules recognise (`def make_key(bits): return
//!    rsa.generate_private_key(key_size=bits)`), a call to it with a literal
//!    or a constant (`make_key(1024)`) gets that body call, rendered with the
//!    value, as a logical line of its own.
//!
//! # Layout
//!
//! This file holds everything shared by the grammars: the [`Grammar`]
//! dispatch by file extension, the parse budget, the iterative tree walks,
//! call rendering and constant bookkeeping. Each grammar lives in its own
//! module behind the [`Syntax`] trait, which supplies the tree-sitter
//! language, the node kinds the walks look for (calls, strings, comments,
//! integer literals), the constant-assignment matcher, and a rule table:
//!
//! | Module | Grammars | Enabled |
//! |---|---|---|
//! | `python.rs` | Python | yes |
//! | `java.rs` | Java | yes |
//! | `go.rs` | Go | yes |
//! | `typescript.rs` | TypeScript, TSX, JavaScript | yes |
//! | `csharp.rs` | C# | yes |
//! | `rust.rs` | Rust | yes |
//!
//! `wrappers.rs` is not a grammar: it follows wrapper functions for all of
//! them, after the calls are rendered and inside the same budget.
//!
//! A grammar that is not enabled is linked in (the `ast` feature) and maps
//! file extensions, but no scanned file is parsed with it: those files keep
//! line rules only, exactly as before the grammar was added.
//!
//! Tree-sitter's runtime and grammars are C. Parsing therefore runs only on
//! text of at most [`MAX_SOURCE`] bytes, whatever the caller lets through,
//! has a time budget, and can be turned off (the `ast` cargo feature, or
//! `ScanOptions::syntax_analysis`). When a file is too large, a parse fails or
//! times out, or a file renders to too much text ([`MAX_RENDERED`]), the
//! scanner falls back to line rules alone and counts the file.

mod csharp;
mod go;
mod java;
#[cfg(feature = "ast")]
pub mod process;
mod python;
mod rust;
mod typescript;
#[cfg(feature = "ast")]
mod wrappers;

use crate::source::{Lang, Rule};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ops::Range;
use std::time::Duration;

/// Maximum wall-clock time for analysing one file (parse and rendering).
/// Past it the file falls back to line rules.
pub const PARSE_BUDGET: Duration = Duration::from_millis(750);
/// The longest text that is parsed (2 MiB). Checked here, on the text itself:
/// a file can reach the parser in other ways than through the scanner's size
/// limit, and decoding invalid UTF-8 can triple its size. Longer text falls
/// back to line rules.
pub const MAX_SOURCE: usize = 2 * 1024 * 1024;
/// The most text a file's calls may render to, besides four times its own
/// size. Every rendered line is matched after the time budget has ended, and a
/// small file can render the same long call thousands of times. Past it the
/// file falls back to line rules.
pub const MAX_RENDERED: usize = 256 * 1024;
/// How many nodes of the syntax tree are visited between two looks at the
/// clock. Small, because one node can cost as much as the file is long: its
/// parent is searched for among all siblings, and every name under it may be
/// read.
#[cfg_attr(not(feature = "ast"), allow(dead_code))]
pub(crate) const NODES_PER_CHECK: usize = 16;
/// Rendered calls longer than this are not scanned (mirrors the line limit).
#[cfg_attr(not(feature = "ast"), allow(dead_code))]
pub(crate) const MAX_CALL_TEXT: usize = 2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grammar {
    Python,
    Java,
    Go,
    TypeScript,
    Tsx,
    JavaScript,
    CSharp,
    Rust,
}

impl Grammar {
    pub const ALL: [Grammar; 8] = [
        Grammar::Python,
        Grammar::Java,
        Grammar::Go,
        Grammar::TypeScript,
        Grammar::Tsx,
        Grammar::JavaScript,
        Grammar::CSharp,
        Grammar::Rust,
    ];

    /// Grammar for a file extension. Kotlin, Scala and Groovy share the JVM
    /// pattern rules but not the Java grammar, so they stay line-based.
    /// A grammar is used for scanning only if it [is enabled](Self::is_enabled).
    pub fn for_extension(ext: &str) -> Option<Grammar> {
        match ext.to_ascii_lowercase().as_str() {
            "py" | "pyw" => Some(Grammar::Python),
            "java" => Some(Grammar::Java),
            "go" => Some(Grammar::Go),
            "ts" | "mts" | "cts" => Some(Grammar::TypeScript),
            "tsx" => Some(Grammar::Tsx),
            "js" | "jsx" | "mjs" | "cjs" => Some(Grammar::JavaScript),
            "cs" => Some(Grammar::CSharp),
            "rs" => Some(Grammar::Rust),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Grammar::Python => "ast.python",
            Grammar::Java => "ast.java",
            Grammar::Go => "ast.go",
            Grammar::TypeScript => "ast.typescript",
            Grammar::Tsx => "ast.tsx",
            Grammar::JavaScript => "ast.javascript",
            Grammar::CSharp => "ast.csharp",
            Grammar::Rust => "ast.rust",
        }
    }

    /// The source-rule language whose rules scan this grammar's files.
    pub fn lang(self) -> Lang {
        match self {
            Grammar::Python => Lang::Python,
            Grammar::Java => Lang::Jvm,
            Grammar::Go => Lang::Go,
            Grammar::TypeScript | Grammar::Tsx | Grammar::JavaScript => Lang::Js,
            Grammar::CSharp => Lang::CSharp,
            Grammar::Rust => Lang::Rust,
        }
    }

    /// Whether files in this grammar are parsed when scanning. A grammar is
    /// enabled by its own module once its rules and tests have landed.
    pub fn is_enabled(self) -> bool {
        self.spec().enabled()
    }

    fn spec(self) -> &'static dyn Syntax {
        match self {
            Grammar::Python => &python::PYTHON,
            Grammar::Java => &java::JAVA,
            Grammar::Go => &go::GO,
            Grammar::TypeScript => &typescript::TYPESCRIPT,
            Grammar::Tsx => &typescript::TSX,
            Grammar::JavaScript => &typescript::JAVASCRIPT,
            Grammar::CSharp => &csharp::CSHARP,
            Grammar::Rust => &rust::RUST,
        }
    }
}

/// A part of a file that names can be bound in, as [`Syntax::scope`] tells
/// them apart. What is bound outside every scope is seen in the whole file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(feature = "ast"), allow(dead_code))]
pub(crate) enum Scope {
    /// A function whose names are seen everywhere in it.
    Function,
    /// A block whose names are seen everywhere in it.
    Block,
    /// A block (or function) whose names are seen after their declaration.
    Sequence,
    /// A class body. A name it does not hold may come from what the class is
    /// based on, if it is based on anything (`inherits`), before it comes from
    /// around the class.
    Class { inherits: bool },
    /// A Python class body: its names are seen in it, not in its methods.
    Body,
    /// The body of a Rust `impl` or `trait`: its constants are never named
    /// alone.
    Members,
    /// A Rust module that does not take in the names around it.
    Module,
}

/// A class of a file, or a type of another that it imports.
#[cfg(feature = "ast")]
struct Class<'a> {
    /// Its name; none for an anonymous class.
    name: Option<&'a str>,
    /// Where its scope starts and ends.
    range: Range<usize>,
    /// The types it is based on, as written.
    bases: Vec<&'a str>,
    /// More of it can be elsewhere: a type of another library, or a part of a
    /// partial class.
    open: bool,
}

/// What one grammar module supplies to the shared analysis.
///
/// Node-kind predicates take tree-sitter node kinds (`"call"`,
/// `"string_literal"`, …) as named in the grammar's `node-types.json`.
#[cfg_attr(not(feature = "ast"), allow(dead_code))]
trait Syntax: Sync {
    /// Whether scanned files in this grammar are parsed. A module turns this
    /// on in the same change that adds its rules, syntax cases and fuzz target.
    fn enabled(&self) -> bool;

    /// The tree-sitter language.
    #[cfg(feature = "ast")]
    fn language(&self) -> tree_sitter::Language;

    /// Call-node kinds: calls and object creations that are rendered as one
    /// logical line. Each has an argument list ([`Self::arguments`]).
    fn is_call(&self, kind: &str) -> bool;

    /// The argument list of call `n`.
    #[cfg(feature = "ast")]
    fn arguments<'t>(&self, n: tree_sitter::Node<'t>) -> Option<tree_sitter::Node<'t>> {
        n.child_by_field_name("arguments")
    }

    /// For a call that leaves out the class it creates (C#'s `new(1024)`): the
    /// type it is declared with, if the file says.
    #[cfg(feature = "ast")]
    fn created_type<'t>(&self, _n: tree_sitter::Node<'t>) -> Option<tree_sitter::Node<'t>> {
        None
    }

    /// The scope `n` opens, if it does, and the node it covers.
    #[cfg(feature = "ast")]
    fn scope<'t>(&self, cx: &Ctx<'_>, n: tree_sitter::Node<'t>) -> Option<(tree_sitter::Node<'t>, Scope)>;

    /// The class that `n` declares or imports, if names of the file's own
    /// classes can come from another class it is based on.
    #[cfg(feature = "ast")]
    fn class<'a>(&self, _cx: &Ctx<'a>, _n: tree_sitter::Node<'_>) -> Option<Class<'a>> {
        None
    }

    /// Whether the library type `name` has no constant that a class based on
    /// it could mean by a bare name.
    fn is_plain_base(&self, _name: &str) -> bool {
        false
    }

    /// `text`, an identifier as written, without what marks it as one
    /// (`@bits`, `r#bits`): both spellings are one name.
    fn plain_name<'a>(&self, text: &'a str) -> &'a str {
        text
    }

    /// Whether character `c`, in a name, can stand for another character. A
    /// file with such a name has no constants: any of its names could be meant.
    fn is_respelled(&self, _c: char) -> bool {
        false
    }

    /// Whether a name can be written with `\u0041` escapes.
    fn has_escaped_names(&self) -> bool {
        false
    }

    /// Bindings that the grammar has no node for, read from the text of a file
    /// or of a function body.
    #[cfg(feature = "ast")]
    fn collect_from_text(&self, _text: &str, _b: &mut Bindings) {}

    /// Argument-list node kinds (see [`Self::arguments`]).
    fn is_argument_list(&self, kind: &str) -> bool;

    /// String and character literal kinds. They are inert: rule matches that
    /// start inside them are dropped.
    fn is_string(&self, kind: &str) -> bool;

    /// The kinds among [`Self::is_string`] that are string literals proper,
    /// where string-only rules may match ([`Analysis::string_literal_matches`]).
    /// Inert kinds that are not literals (a regular-expression literal, JSX
    /// text) are left out by the grammar.
    fn is_string_literal(&self, kind: &str) -> bool {
        self.is_string(kind)
    }

    /// Whether string node `n` (one of [`Self::is_string_literal`]) is
    /// documentation rather than a value: a Python docstring, or any other
    /// string that is a statement on its own. Such strings stay inert but are
    /// not string literals for string-only rules.
    #[cfg(feature = "ast")]
    fn is_docstring(&self, _n: tree_sitter::Node<'_>) -> bool {
        false
    }

    /// Comment kinds. Inert, and left out of rendered calls.
    fn is_comment(&self, kind: &str) -> bool;

    /// Integer literal kinds that can be bound to a constant.
    fn is_integer(&self, kind: &str) -> bool;

    /// Whether node `n`, of an [`Self::is_string`] kind, is text from end to
    /// end. If not, it is walked into: code interpolated in it is code.
    #[cfg(feature = "ast")]
    fn is_text(&self, n: tree_sitter::Node<'_>) -> bool {
        self.is_string(n.kind())
    }

    /// Whether the grammar's reading of `n`, a string or comment, can be
    /// relied on. In a file the grammar misreads, live code can end up in a
    /// node that looks like text; such a node is then not inert, so what the
    /// rules find in it is reported.
    #[cfg(feature = "ast")]
    fn trusts(&self, _cx: &Ctx<'_>, n: tree_sitter::Node<'_>) -> bool {
        n.start_position().row == n.end_position().row || !n.has_error()
    }

    /// For an expression that names a place in something else (`seen[BITS]`,
    /// `this.bits`): `Some` of the name that assigning to it may rebind, if
    /// any. `None` for every other node. The other names in it are only read.
    #[cfg(feature = "ast")]
    fn place<'t>(&self, _n: tree_sitter::Node<'t>) -> Option<Option<tree_sitter::Node<'t>>> {
        None
    }

    /// String kinds that can be bound to a constant (excludes, say,
    /// implicitly concatenated strings).
    fn is_bindable_string(&self, kind: &str) -> bool {
        self.is_string(kind)
    }

    /// Child kinds that make a string non-constant (interpolation).
    fn is_interpolation(&self, kind: &str) -> bool {
        kind == "interpolation"
    }

    /// For a named argument (`key_size=bits`), the value node.
    #[cfg(feature = "ast")]
    fn named_argument_value<'t>(&self, _arg: tree_sitter::Node<'t>) -> Option<tree_sitter::Node<'t>> {
        None
    }

    /// Object-literal kinds: "option bags" such as `{ modulusLength: BITS }`.
    /// Their property values are resolved like direct arguments, and a rule
    /// match may start at one of their property keys. An option bag passed
    /// directly as a call argument is matched as part of its call; any other
    /// is rendered as a logical line of its own when it spans lines or has a
    /// resolvable property. Either way, its keys are then left out of
    /// physical-line matching, so each property is reported once.
    fn is_option_bag(&self, _kind: &str) -> bool {
        false
    }

    /// For a property of an option bag, its key and value nodes
    /// (`modulusLength: BITS`). A shorthand property (`{ modulusLength }`)
    /// is its own key and value.
    #[cfg(feature = "ast")]
    fn property<'t>(&self, _n: tree_sitter::Node<'t>) -> Option<(tree_sitter::Node<'t>, tree_sitter::Node<'t>)> {
        None
    }

    /// The constant-assignment matcher: record the bindings and shadowing
    /// introduced by node `n` (see `Ctx::bind_or_poison`,
    /// `Ctx::poison_targets` and `Ctx::poison_identifiers`). A form that is
    /// not recognised here leaves a name with the value it had elsewhere, so
    /// every way the language can bind a name belongs in it.
    #[cfg(feature = "ast")]
    fn collect_bindings(&self, cx: &Ctx<'_>, n: tree_sitter::Node<'_>, b: &mut Bindings);

    /// Rules for this grammar's language that live with the grammar rather
    /// than in [`crate::source`]. They are ordinary pattern rules: they run on
    /// physical lines and rendered calls, before the shared rules (so a more
    /// specific grammar rule wins), with or without the `ast` feature.
    fn rules(&self) -> &'static [Rule];
}

/// The rule tables of every grammar module, each once, in [`Grammar::ALL`]
/// order. [`crate::source`] runs them before its own rules.
pub(crate) fn rule_tables() -> Vec<&'static [Rule]> {
    let mut out: Vec<&'static [Rule]> = Vec::new();
    for g in Grammar::ALL {
        let table = g.spec().rules();
        if !out.iter().any(|t| std::ptr::eq(*t, table)) {
            out.push(table);
        }
    }
    out
}

/// A call (or an option bag) rendered as one logical line.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CallText {
    pub text: String,
    /// Offset in `text` where the argument list starts. Matches must start
    /// before it, or in one of `keys`. Zero for an option bag rendered on
    /// its own.
    pub callee_end: usize,
    /// Ranges of `text` that are property keys of option bags (see
    /// `Syntax::is_option_bag`) where a match may also start.
    pub keys: Vec<Range<usize>>,
    /// Ranges of `text` that are string literals.
    pub strings: Vec<Range<usize>>,
    /// Identifiers replaced by their constant values.
    pub resolved: Vec<Resolved>,
    /// Where the pieces of `text` come from: (offset in `text`, byte offset
    /// in the file), in order. Empty for the body of a wrapper rendered for a
    /// call to it, which belongs to that call's line.
    pub pieces: Vec<(usize, usize)>,
    /// Whether the call goes on after `text`: it was too long.
    pub cut: bool,
    /// A name in `resolved` may have another value: an unknown macro was given
    /// it. Only a weak algorithm is reported from such a text.
    #[serde(default)]
    pub doubt: bool,
}

impl CallText {
    /// Whether a rule match starting at `offset` belongs to this call.
    pub fn accepts(&self, offset: usize) -> bool {
        (offset < self.callee_end || self.keys.iter().any(|r| r.contains(&offset))) && !self.strings.iter().any(|r| r.contains(&offset))
    }

    /// The byte of the file that `offset` in the text comes from. `None` for
    /// the body of a wrapper, whose text is that of another place.
    pub fn origin(&self, offset: usize) -> Option<usize> {
        let i = self.pieces.partition_point(|(at, _)| *at <= offset);
        self.pieces.get(i.checked_sub(1)?).map(|(at, from)| from + (offset - at))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Resolved {
    pub name: String,
    pub value: String,
    /// 1-based line of the binding.
    pub line: usize,
}

#[cfg(feature = "ast")]
impl CallText {
    /// The length of the names and values in `resolved`.
    fn noted(&self) -> usize {
        self.resolved.iter().map(|r| r.name.len() + r.value.len()).sum()
    }
}

/// The result of analysing one file.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Analysis {
    /// Sorted, non-overlapping byte ranges of string literals and comments.
    inert: Vec<Range<usize>>,
    /// The ranges of `inert` that are string literals proper
    /// (`Syntax::is_string_literal`), sorted.
    literals: Vec<Range<usize>>,
    /// The ranges of `inert` that are comments, sorted.
    comments: Vec<Range<usize>>,
    /// Sorted, non-overlapping byte ranges of option-bag property keys that
    /// a rendered logical line in `calls` is matched at instead.
    consumed: Vec<Range<usize>>,
    /// Rendered calls by 0-based start line, in source order.
    pub calls: BTreeMap<usize, Vec<CallText>>,
    /// The file's constants: names bound to exactly one literal (its
    /// source text, quotes included) and the 1-based line of the binding.
    /// The same conservative bookkeeping as constant propagation: a name
    /// bound twice to different values, assigned a non-literal, reassigned
    /// or used as a parameter or loop variable is not here.
    constants: BTreeMap<String, (String, usize)>,
    /// Where each of `constants` is in scope.
    scopes: Scopes,
    /// The file's function definitions (the same set that wrapper
    /// following reads), in source order: helper following in
    /// [`crate::source`] reads which findings each body holds.
    pub functions: Vec<Function>,
    /// Where the names of `functions` are also bound to something else.
    shadows: Shadows,
}

/// Where the name of a function of the file means something else: a
/// parameter, a local or an import of the same name.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Shadows(BTreeMap<String, Vec<Shadow>>);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(not(feature = "ast"), allow(dead_code))]
struct Shadow {
    /// The innermost function around the binding, or the file.
    scope: Range<usize>,
    /// The value it is bound to, where the name still means the function
    /// (`let key = key(1024)`).
    value: Range<usize>,
}

impl Shadows {
    /// Whether `name`, called at byte `at`, may be something other than the
    /// file's function of that name.
    pub(crate) fn hide(&self, name: &str, at: usize) -> bool {
        self.0.get(name).is_some_and(|s| s.iter().any(|s| s.scope.contains(&at) && !s.value.contains(&at)))
    }
}

/// The most scopes that are looked through for a name. Deeper in nested code
/// a name stays unresolved.
const MAX_SCOPES: usize = 64;

type Bound = BTreeMap<String, BTreeMap<Option<usize>, usize>>;

/// [`Scopes::bound`] in JSON, where the key of a map is a string.
mod bound {
    use super::Bound;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    pub(super) fn serialize<S: Serializer>(b: &Bound, to: S) -> Result<S::Ok, S::Error> {
        b.iter().map(|(name, scopes)| (name, scopes.iter().collect())).collect::<BTreeMap<_, Vec<_>>>().serialize(to)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Bound, D::Error> {
        let b = BTreeMap::<String, Vec<(Option<usize>, usize)>>::deserialize(from)?;
        Ok(b.into_iter().map(|(name, scopes)| (name, scopes.into_iter().collect())).collect())
    }
}

/// The scopes of a file, and in which of them its constants are bound.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Scopes {
    /// By start, an outer scope before the ones in it.
    all: Vec<(Range<usize>, Scope)>,
    /// The scope around each of `all`.
    around: Vec<Option<usize>>,
    /// Constant -> the scopes it is bound in (`None` is the file), each with
    /// the byte it is seen from.
    #[serde(with = "bound")]
    bound: Bound,
    /// Whether what is bound outside every scope is not seen in a class (C#'s
    /// top-level statements).
    top_is_local: bool,
}

impl Scopes {
    /// The innermost scope around byte `at`.
    #[cfg_attr(not(feature = "ast"), allow(dead_code))]
    fn innermost(&self, at: usize) -> Result<Option<usize>, ()> {
        let mut i = self.all.partition_point(|s| s.0.start <= at).checked_sub(1);
        for _ in 0..MAX_SCOPES {
            match i {
                Some(k) if !self.all[k].0.contains(&at) => i = self.around[k],
                found => return Ok(found),
            }
        }
        Err(())
    }

    /// Whether `name`, used at byte `at`, is the constant of that name that
    /// the file binds.
    pub(crate) fn sees(&self, name: &str, at: usize) -> bool {
        let Some(bound) = self.bound.get(name) else { return false };
        let Ok(mut scope) = self.innermost(at) else { return false };
        let (mut in_function, mut in_class) = (false, false);
        for _ in 0..MAX_SCOPES {
            let kind = scope.map(|i| self.all[i].1);
            let seen = match kind {
                Some(Scope::Members) => false,
                Some(Scope::Body) => !in_function,
                Some(_) => true,
                None => !(self.top_is_local && in_class),
            };
            if seen && bound.get(&scope).is_some_and(|from| *from <= at) {
                return true;
            }
            match kind {
                None | Some(Scope::Module | Scope::Class { inherits: true }) => return false,
                Some(Scope::Function) => in_function = true,
                Some(Scope::Class { .. }) => in_class = true,
                Some(_) => {}
            }
            scope = scope.and_then(|i| self.around[i]);
        }
        false
    }
}

/// One function definition of a file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    /// The name the definition binds.
    pub name: String,
    /// 0-based line of the definition's start.
    pub line: usize,
    /// 0-based first and last line of the body.
    pub body: std::ops::RangeInclusive<usize>,
}

impl Analysis {
    /// Whether every offset and line in this analysis lies in `src`, or in the
    /// text of its call, a value that stands for a name is in that text, and
    /// there is no more text, names and values included, than an analysis
    /// makes: one that another process sent may say anything.
    #[cfg(feature = "ast")]
    fn fits(&self, src: &str) -> bool {
        let within = |text: &str, r: &Range<usize>| r.start <= r.end && text.is_char_boundary(r.start) && text.is_char_boundary(r.end);
        let sorted = |v: &[Range<usize>]| v.iter().all(|r| within(src, r)) && v.windows(2).all(|w| w[0].end <= w[1].start);
        let lines = crate::source::line_ends(src).bytes().filter(|b| *b == b'\n').count() + 1;
        let call = |c: &CallText| {
            c.text.len() <= MAX_CALL_TEXT
                && c.text.is_char_boundary(c.callee_end)
                && c.keys.iter().chain(&c.strings).all(|r| within(&c.text, r))
                && c.resolved.iter().map(|r| r.value.len()).sum::<usize>() <= 2 * c.text.len()
                && c.resolved.iter().all(|r| (1..=lines).contains(&r.line) && !r.value.is_empty() && c.text.contains(&r.value))
                && c.pieces.iter().all(|(at, from)| c.text.is_char_boundary(*at) && src.is_char_boundary(*from))
                && c.pieces.is_sorted_by_key(|(at, _)| *at)
        };
        let scopes = &self.scopes;
        let rendered: usize = self.calls.values().flatten().map(|c| c.text.len()).sum();
        let noted: usize = self.calls.values().flatten().map(CallText::noted).sum();
        let most = MAX_RENDERED + 4 * src.len();
        // These are each once in the file.
        let constants: usize = self.constants.iter().map(|(name, (value, _))| name.len() + value.len()).sum();
        let functions: usize = self.functions.iter().map(|f| f.name.len()).sum();
        let others = [constants, functions, self.shadows.0.keys().map(String::len).sum(), scopes.bound.keys().map(String::len).sum()];
        rendered <= most
            && noted <= 2 * most
            && others.into_iter().all(|n| n <= src.len())
            && [&self.inert, &self.literals, &self.comments, &self.consumed].into_iter().all(|v| sorted(v))
            && self.calls.iter().all(|(line, calls)| *line < lines && calls.iter().all(call))
            && self.constants.values().all(|(_, line)| (1..=lines).contains(line))
            && scopes.all.iter().all(|(r, _)| within(src, r))
            && scopes.around.len() == scopes.all.len()
            && scopes.around.iter().flatten().all(|i| *i < scopes.all.len())
            && self.functions.iter().all(|f| f.line < lines && *f.body.end() < lines && f.body.start() <= f.body.end())
            && self.shadows.0.values().flatten().all(|s| within(src, &s.scope) && within(src, &s.value))
    }

    /// Whether a physical-line match starting at byte `offset` of the file is
    /// dropped: the offset lies in a string literal or comment, or in an
    /// option-bag property key that a rendered logical line is matched at
    /// instead (see [`CallText::keys`]).
    pub fn is_inert(&self, offset: usize) -> bool {
        within(&self.inert, offset) || within(&self.consumed, offset)
    }

    /// Whether byte `offset` of the file lies in a string literal. Never true
    /// in a comment, a regular-expression literal or JSX text.
    pub fn in_string_literal(&self, offset: usize) -> bool {
        within(&self.literals, offset)
    }

    /// Where the string literal that byte `offset` of the file lies in
    /// begins.
    pub(crate) fn literal_start(&self, offset: usize) -> Option<usize> {
        let i = self.literals.partition_point(|r| r.end <= offset);
        self.literals.get(i).map(|r| r.start).filter(|s| *s <= offset)
    }

    /// Whether byte `offset` of the file lies in a comment (doc comments
    /// included).
    pub fn in_comment(&self, offset: usize) -> bool {
        within(&self.comments, offset)
    }

    /// Whether bytes `r` of the file all lie in one comment.
    pub fn is_comment(&self, r: Range<usize>) -> bool {
        let i = self.comments.partition_point(|c| c.end <= r.start);
        self.comments.get(i).is_some_and(|c| c.start <= r.start && r.end <= c.end)
    }

    /// Whether `name`, called at byte `at` of the file, may be something
    /// other than the file's function of that name: a parameter or a local
    /// around the call is called so too.
    pub fn is_shadowed(&self, name: &str, at: usize) -> bool {
        self.shadows.hide(name, at)
    }

    /// Whether `offset` is in text that is not code: a string, a comment, a
    /// docstring, a regular expression or JSX text. Unlike
    /// [`Self::is_inert`], an option-bag key is code here.
    pub(crate) fn in_text(&self, offset: usize) -> bool {
        within(&self.inert, offset)
    }

    /// The strings and comments of the file, in order, and whether each is a
    /// comment.
    pub(crate) fn texts(&self) -> Vec<(Range<usize>, bool)> {
        self.inert.iter().map(|r| (r.clone(), self.in_comment(r.start))).collect()
    }

    /// The literal that constant `name` is bound to in the file (its source
    /// text, quotes and prefix included) and the 1-based line of the
    /// binding, if the name is bound to exactly one literal. One level only:
    /// a constant bound to another name is not followed.
    pub fn constant(&self, name: &str) -> Option<(&str, usize)> {
        self.constants.get(name).map(|(v, l)| (v.as_str(), *l))
    }

    /// The same for `name` used at byte `at` of the file: `None` also if the
    /// binding is not in scope there.
    pub fn constant_at(&self, name: &str, at: usize) -> Option<(&str, usize)> {
        self.constant(name).filter(|_| self.scopes.sees(name, at))
    }

    /// The matches of `re` that lie wholly inside one string literal of
    /// `src`, as byte ranges of `src`, in source order. For string-only
    /// rules: a match in a comment, or one that runs past the end of its
    /// literal, is not returned. `src` must be the text this analysis was
    /// made from. A literal's range includes its quotes and prefix
    /// (`"…"`, `b"…"`, `@"…"`); in an interpolated string each literal part
    /// is a range of its own and the interpolated code is in none.
    pub fn string_literal_matches(&self, src: &str, re: &regex::Regex) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        for r in &self.literals {
            let Some(text) = src.get(r.clone()) else { continue };
            out.extend(re.find_iter(text).map(|m| r.start + m.start()..r.start + m.end()));
        }
        out
    }
}

/// Whether `offset` lies in one of `ranges` (sorted, non-overlapping).
fn within(ranges: &[Range<usize>], offset: usize) -> bool {
    let i = ranges.partition_point(|r| r.end <= offset);
    ranges.get(i).is_some_and(|r| r.start <= offset)
}

#[cfg(feature = "ast")]
use engine::{Bindings, Ctx};

#[cfg(feature = "ast")]
mod engine {
    use super::*;
    use std::borrow::Cow;
    use std::collections::{HashMap, HashSet};
    use std::ops::ControlFlow;
    use std::time::Instant;
    use tree_sitter::{Node, ParseOptions, ParseState, Parser};

    #[derive(Clone, Debug, PartialEq)]
    enum Binding {
        Value(String, usize),
        Ambiguous,
    }

    /// One binding of a name: where, and the value it is given there.
    #[derive(Clone, Debug)]
    struct Event {
        at: usize,
        value: Range<usize>,
    }

    /// The most bindings of one name that are looked at one by one; a name
    /// with more of them counts as shadowed in the whole file.
    const MAX_EVENTS: usize = 64;

    /// Constant bindings found in one file.
    #[derive(Default)]
    pub(in crate::ast) struct Bindings {
        names: HashMap<String, Binding>,
        /// Where names are bound to literals: the start of the name, and the
        /// end of the declaration.
        places: HashMap<String, Vec<(usize, usize)>>,
        /// Starts of names that belong to the function around the block they
        /// are declared in (JavaScript's `var`).
        hoisted: HashSet<usize>,
        /// Starts of names that are seen before their declaration as well.
        early: HashSet<usize>,
        /// Whether some name of the file may be spelled in a way that is not
        /// read: any name could be bound again.
        unreadable: bool,
        /// Where names are in scope, once every binding is read.
        scopes: Scopes,
        /// Every binding of a name, up to [`MAX_EVENTS`] and one more.
        events: HashMap<String, Vec<Event>>,
        /// Names of functions and classes.
        defined: HashSet<String>,
        /// Names that a macro was given which may do more than read them.
        doubts: HashSet<String>,
        /// The last line of an import that may bind any name.
        star: usize,
        /// Start of the node being read, for names bound without a value.
        at: usize,
    }

    impl Bindings {
        /// Bindings are read from the node starting at `at` now.
        pub(in crate::ast) fn visit(&mut self, at: usize) {
            self.at = at;
        }

        fn event(&mut self, name: &str, at: usize, value: Range<usize>) {
            let e = Event { at, value };
            match self.events.get_mut(name) {
                Some(v) if v.len() > MAX_EVENTS => {}
                Some(v) => v.push(e),
                None => _ = self.events.insert(name.to_string(), vec![e]),
            }
        }

        fn bind(&mut self, name: &str, value: String, line: usize) {
            // In a damaged file the parser fills in a missing identifier, with
            // no text. It names nothing.
            if name.is_empty() {
                return;
            }
            let entry = self.names.entry(name.to_string()).or_insert_with(|| Binding::Value(value.clone(), line));
            if matches!(entry, Binding::Value(v, _) if *v != value) {
                *entry = Binding::Ambiguous;
            }
        }

        fn ambiguous(&mut self, name: &str) {
            match self.names.get_mut(name) {
                Some(b) => *b = Binding::Ambiguous,
                None => _ = self.names.insert(name.to_string(), Binding::Ambiguous),
            }
        }

        /// Mark `name` as never resolvable (reassigned, a parameter, …).
        pub(in crate::ast) fn poison(&mut self, name: &str) {
            self.ambiguous(name);
            self.event(name, self.at, 0..0);
        }

        /// `name` may mean something else, but nothing in the file says so.
        pub(in crate::ast) fn doubt(&mut self, name: &str) {
            self.doubts.insert(name.to_string());
            self.event(name, self.at, 0..0);
        }

        /// The name starting at `at` belongs to the function around it.
        pub(in crate::ast) fn hoist(&mut self, at: usize) {
            self.hoisted.insert(at);
        }

        /// The name starting at `at` is seen in all of the block it is in.
        pub(in crate::ast) fn seen_early(&mut self, at: usize) {
            self.early.insert(at);
        }

        /// The file has a name whose spelling is not read.
        pub(in crate::ast) fn unreadable(&mut self) {
            self.unreadable = true;
        }

        pub(in crate::ast) fn is_unreadable(&self) -> bool {
            self.unreadable
        }

        /// `name` is a function or class of the file.
        pub(in crate::ast) fn define(&mut self, name: &str) {
            self.defined.insert(name.to_string());
        }

        /// An import on 1-based `line` that may bind any name.
        pub(in crate::ast) fn import_all(&mut self, line: usize) {
            self.star = self.star.max(line);
        }

        /// Settle what depends on the whole file: a constant that is also a
        /// function or class, or that a later `import *` may replace, has no
        /// one value. The others are seen in the scope they are bound in, one
        /// of `scopes` (in any order).
        fn finish(&mut self, mut scopes: Vec<(Range<usize>, Scope)>, top_is_local: bool) {
            for (name, b) in &mut self.names {
                if matches!(b, Binding::Value(_, line) if self.unreadable || *line < self.star || self.defined.contains(name)) {
                    *b = Binding::Ambiguous;
                }
            }
            scopes.sort_by_key(|(r, _)| (r.start, std::cmp::Reverse(r.end)));
            let mut around = Vec::with_capacity(scopes.len());
            let mut open: Vec<usize> = Vec::new();
            for (i, (r, _)) in scopes.iter().enumerate() {
                while open.last().is_some_and(|o| scopes[*o].0.end <= r.start) {
                    open.pop();
                }
                around.push(open.last().copied());
                open.push(i);
            }
            let mut out = Scopes { all: scopes, around, bound: BTreeMap::new(), top_is_local };
            for (name, places) in std::mem::take(&mut self.places) {
                if self.get(&name).is_none() {
                    continue;
                }
                let mut bound: BTreeMap<Option<usize>, usize> = BTreeMap::new();
                for (at, end) in places {
                    let Ok(mut scope) = out.innermost(at) else { continue };
                    if self.hoisted.contains(&at) {
                        let mut left = MAX_SCOPES;
                        while let Some(i) = scope.filter(|i| left > 0 && out.all[*i].1 != Scope::Function) {
                            scope = out.around[i];
                            left -= 1;
                        }
                    }
                    let ordered = scope.is_some_and(|i| out.all[i].1 == Scope::Sequence) && !self.early.contains(&at);
                    let from = if ordered { end } else { 0 };
                    bound.entry(scope).and_modify(|f| *f = from.min(*f)).or_insert(from);
                }
                out.bound.insert(name, bound);
            }
            self.scopes = out;
        }

        /// Where the names of the functions `defs` are bound to something
        /// else. `defs` holds each function's name, the start of that name
        /// and its range, sorted by start; `len` is the length of the file.
        fn shadows(&self, defs: &[(&str, usize, Range<usize>)], len: usize) -> Shadows {
            // The function around each function: a stack, as in `wrappers.rs`.
            let mut parent: Vec<Option<usize>> = Vec::with_capacity(defs.len());
            let mut open: Vec<usize> = Vec::new();
            for (i, d) in defs.iter().enumerate() {
                while open.last().is_some_and(|o| defs[*o].2.end <= d.2.start) {
                    open.pop();
                }
                parent.push(open.last().copied());
                open.push(i);
            }
            let scope = |at: usize| {
                let mut i = defs.partition_point(|d| d.2.start <= at).checked_sub(1);
                // Far out in deep nesting, the file will do.
                for _ in 0..64 {
                    match i {
                        Some(k) if defs[k].2.contains(&at) => return defs[k].2.clone(),
                        Some(k) => i = parent[k],
                        None => break,
                    }
                }
                0..len
            };
            let mut own: HashMap<&str, HashSet<usize>> = HashMap::new();
            for (name, at, _) in defs {
                own.entry(name).or_default().insert(*at);
            }
            let mut out = BTreeMap::new();
            for (name, own) in own {
                let Some(events) = self.events.get(name) else { continue };
                let s: Vec<Shadow> = if events.len() > MAX_EVENTS {
                    vec![Shadow { scope: 0..len, value: 0..0 }]
                } else {
                    events.iter().filter(|e| !own.contains(&e.at)).map(|e| Shadow { scope: scope(e.at), value: e.value.clone() }).collect()
                };
                if !s.is_empty() {
                    out.insert(name.to_string(), s);
                }
            }
            Shadows(out)
        }

        /// The one literal `name` is bound to, and the line, if it is.
        fn get(&self, name: &str) -> Option<(&str, usize)> {
            match self.names.get(name) {
                Some(Binding::Value(v, l)) => Some((v.as_str(), *l)),
                _ => None,
            }
        }

        /// Whether `name` is bound or poisoned at all, or may be.
        pub(in crate::ast) fn mentions(&self, name: &str) -> bool {
            self.unreadable || self.names.contains_key(name)
        }

        /// Every name bound to exactly one literal, without doubt.
        fn values(&self) -> BTreeMap<String, (String, usize)> {
            self.names
                .iter()
                .filter(|(k, _)| !self.doubts.contains(*k))
                .filter_map(|(k, b)| match b {
                    Binding::Value(v, l) => Some((k.clone(), (v.clone(), *l))),
                    Binding::Ambiguous => None,
                })
                .collect()
        }
    }

    /// Where [`Ctx::render`] looks up the value of an identifier: the
    /// file's constants, or (for a wrapper, see `wrappers.rs`) those plus the
    /// values of the wrapper's parameters at one call site.
    pub(in crate::ast) trait Lookup {
        /// The literal that `name`, used at byte `at`, is bound to and the
        /// 1-based line of the binding.
        fn lookup(&self, name: &str, at: usize) -> Option<(&str, usize)>;
    }

    #[test]
    fn an_identifier_without_text_is_never_bound() {
        let mut b = Bindings::default();
        b.bind("", "1024".into(), 1);
        assert_eq!(b.get(""), None);
        b.bind("BITS", "1024".into(), 1);
        assert_eq!(b.get("BITS"), Some(("1024", 1)));
    }

    impl Lookup for Bindings {
        fn lookup(&self, name: &str, at: usize) -> Option<(&str, usize)> {
            self.get(name).filter(|_| !self.doubts.contains(name) && self.scopes.sees(name, at))
        }
    }

    /// The constants of a file with those that are in doubt.
    struct WithDoubts<'a>(&'a Bindings);

    impl Lookup for WithDoubts<'_> {
        fn lookup(&self, name: &str, at: usize) -> Option<(&str, usize)> {
            self.0.get(name).filter(|_| self.0.scopes.sees(name, at))
        }
    }

    /// One file being analysed: its source and grammar.
    pub(in crate::ast) struct Ctx<'a> {
        pub(in crate::ast) spec: &'static dyn Syntax,
        src: &'a str,
        /// When the analysis of the file started, for its time budget.
        started: Instant,
    }

    impl<'a> Ctx<'a> {
        pub(in crate::ast) fn text(&self, n: Node) -> &'a str {
            self.src.get(n.byte_range()).unwrap_or("")
        }

        /// The name that identifier `n` spells.
        pub(in crate::ast) fn name(&self, n: Node) -> &'a str {
            self.spec.plain_name(self.text(n))
        }

        /// The literal source text of `n` if it is a plain integer or string
        /// literal (no interpolation).
        pub(in crate::ast) fn literal(&self, n: Node) -> Option<String> {
            let kind = n.kind();
            if self.spec.is_integer(kind) {
                return Some(self.text(n).to_string());
            }
            if self.spec.is_bindable_string(kind) {
                let mut c = n.walk();
                if n.children(&mut c).any(|ch| self.spec.is_interpolation(ch.kind())) {
                    return None;
                }
                return Some(self.text(n).to_string());
            }
            None
        }

        /// Bind identifier `name` to `value` if `value` is a literal, and
        /// poison it otherwise. Ignores non-identifier names.
        pub(in crate::ast) fn bind_or_poison(&self, b: &mut Bindings, name: Node, value: Option<Node>) {
            if name.kind() != "identifier" {
                return;
            }
            let key = self.name(name);
            match value.and_then(|v| self.literal(v)) {
                Some(v) => {
                    b.bind(key, v, name.start_position().row + 1);
                    let end = value.map_or(0, |v| v.end_byte()).max(name.end_byte());
                    match b.places.get_mut(key) {
                        Some(p) => p.push((name.start_byte(), end)),
                        None => _ = b.places.insert(key.to_string(), vec![(name.start_byte(), end)]),
                    }
                }
                None => b.ambiguous(key),
            }
            b.event(key, name.start_byte(), value.map_or(0..0, |v| v.byte_range()));
        }

        /// Poison every identifier in the subtree of `n`.
        pub(in crate::ast) fn poison_identifiers(&self, n: Node, b: &mut Bindings) {
            self.poison_tree(n, b, false);
        }

        /// Poison the names that assigning to `n` binds: those of a pattern
        /// or a list of targets, but not the ones a target only reads
        /// (`BITS` in `seen[BITS] = 1`, see `Syntax::place`).
        pub(in crate::ast) fn poison_targets(&self, n: Node, b: &mut Bindings) {
            self.poison_tree(n, b, true);
        }

        /// Iterative. Nested constructs can have the same names walked once
        /// for every level, so the walk looks at the clock itself; when it
        /// stops early, its caller finds the budget spent at its next look.
        fn poison_tree(&self, n: Node, b: &mut Bindings, targets: bool) {
            let mut stack = vec![n];
            let mut visited = 0usize;
            while let Some(x) = stack.pop() {
                visited += 1;
                if visited.is_multiple_of(NODES_PER_CHECK) && self.started.elapsed() > PARSE_BUDGET {
                    return;
                }
                if let Some(name) = targets.then(|| self.spec.place(x)).flatten() {
                    stack.extend(name);
                    continue;
                }
                if matches!(x.kind(), "identifier" | "shorthand_property_identifier_pattern") {
                    b.poison(self.name(x));
                }
                let mut c = x.walk();
                stack.extend(x.named_children(&mut c));
            }
        }

        /// Whether identifier `leaf` is passed directly as an argument of a
        /// call: the rendered call itself, or a call nested in it, such as
        /// the receiver of a method chain (`Rsa::generate(BITS)\n.unwrap()`).
        fn is_direct_argument(&self, leaf: Node) -> bool {
            let Some(parent) = leaf.parent() else { return false };
            let args = if self.spec.is_argument_list(parent.kind()) {
                parent
            } else if self.spec.named_argument_value(parent) == Some(leaf) {
                match parent.parent() {
                    Some(p) if self.spec.is_argument_list(p.kind()) => p,
                    _ => return false,
                }
            } else {
                return false;
            };
            args.parent().is_some_and(|c| self.spec.is_call(c.kind()))
        }

        /// The segment for `call`: its argument list and the option bags
        /// passed directly in it. `None` if it has no argument list.
        pub(in crate::ast) fn call_segment<'t>(&self, call: Node<'t>) -> Option<Segment<'t>> {
            let args = self.spec.arguments(call)?;
            let bags = named_children(args).into_iter().filter(|a| self.spec.is_option_bag(a.kind())).collect();
            Some(Segment { node: call, args: Some(args), bags })
        }

        /// Whether option bag `bag` is passed directly as a call argument.
        fn is_call_argument(&self, bag: Node) -> bool {
            bag.parent().is_some_and(|p| self.spec.is_argument_list(p.kind()) && p.parent().is_some_and(|c| self.spec.is_call(c.kind())))
        }

        /// The (key, value) pairs of the properties of `seg`'s option bags.
        fn properties<'t>(&self, seg: &Segment<'t>) -> Vec<(Node<'t>, Node<'t>)> {
            seg.bags.iter().flat_map(|b| named_children(*b)).filter_map(|p| self.spec.property(p)).collect()
        }

        /// Whether identifier `leaf` is the value of a (non-shorthand)
        /// property of one of `seg`'s option bags.
        fn is_bag_value(&self, leaf: Node, seg: &Segment) -> bool {
            let Some(prop) = leaf.parent() else { return false };
            prop.parent().is_some_and(|bag| seg.bags.contains(&bag))
                && self.spec.property(prop).is_some_and(|(k, v)| v == leaf && k != leaf)
        }

        /// Whether any direct argument of the call, or any property value of
        /// its option bags, is a resolvable identifier. Cheap: looks only at
        /// the argument list's and the bags' own children.
        fn has_resolvable_argument(&self, seg: &Segment, bindings: &dyn Lookup) -> bool {
            let bound = |n: Node| bindings.lookup(self.name(n), n.start_byte()).is_some();
            let direct = seg.args.is_some_and(|args| {
                named_children(args).into_iter().any(|a| {
                    let ident = if a.kind() == "identifier" {
                        Some(a)
                    } else {
                        self.spec.named_argument_value(a).filter(|v| v.kind() == "identifier")
                    };
                    ident.is_some_and(bound)
                })
            });
            direct || self.properties(seg).into_iter().any(|(k, v)| (k == v || v.kind() == "identifier") && bound(v))
        }

        /// Render `seg` as one logical line. Also returns the file byte
        /// ranges of the option-bag keys the rendering is matched at. A call
        /// that grows past [`MAX_CALL_TEXT`] is cut before the part that does not
        /// fit, and matched at its callee only. `None` if the budget runs out, or
        /// an option bag grows as long.
        pub(in crate::ast) fn render(
            &self,
            seg: &Segment,
            bindings: &dyn Lookup,
            started: Instant,
        ) -> Option<(CallText, Vec<Range<usize>>)> {
            let args_start = seg.args.map(|a| a.start_byte());
            let callee_end = if args_start.is_some() { usize::MAX } else { 0 };
            let mut out = CallText {
                text: String::new(),
                callee_end,
                keys: vec![],
                strings: vec![],
                resolved: vec![],
                pieces: vec![],
                cut: false,
                doubt: false,
            };
            // Keys a match may start at: atomic, unquoted property keys. A key
            // missing from the source (error recovery) has no text to match.
            let keys: Vec<Range<usize>> = self
                .properties(seg)
                .into_iter()
                .map(|(k, _)| k)
                .filter(|k| k.child_count() == 0 && !self.spec.is_string(k.kind()) && !k.byte_range().is_empty())
                .map(|k| k.byte_range())
                .collect();
            let mut consumed = Vec::new();
            let mut prev_end: Option<usize> = None;
            let mut stack = vec![seg.node];
            let mut visited = 0usize;
            while let Some(n) = stack.pop() {
                visited += 1;
                if visited.is_multiple_of(NODES_PER_CHECK) && started.elapsed() > PARSE_BUDGET {
                    return None;
                }
                let kind = n.kind();
                // The backslash at the end of a line of Python has a node of its own.
                if self.spec.is_comment(kind) || kind == "line_continuation" {
                    continue;
                }
                let atomic = (self.spec.is_string(kind) && self.spec.is_text(n)) || n.child_count() == 0;
                if !atomic {
                    let mut c = n.walk();
                    let children: Vec<Node> = n.children(&mut c).collect();
                    stack.extend(children.into_iter().rev());
                    continue;
                }
                let in_args = args_start.is_some_and(|s| n.start_byte() >= s);
                let kept = out.text.len();
                let kept_names = out.resolved.len();
                if out.callee_end == usize::MAX && in_args {
                    out.callee_end = out.text.len();
                }
                let text = self.text(n);
                // The rules read the class of a target-typed `new(…)`.
                if out.callee_end == out.text.len() && in_args && prev_end.is_some_and(|e| e <= args_start.unwrap_or(0)) {
                    if let Some(class) = self.spec.created_type(seg.node) {
                        out.pieces.push((out.text.len(), seg.node.start_byte()));
                        out.text.push(' ');
                        out.text.push_str(self.text(class));
                        out.callee_end = out.text.len();
                    }
                }
                // The rules are written for calls in one piece: a receiver
                // and its member, or a callee and its argument list, that are
                // on different lines are joined without a space.
                let joined = JOINTS.contains(&text)
                    || JOINTS.iter().any(|j| out.text.ends_with(j))
                    || (args_start == Some(n.start_byte()) && !out.text.is_empty());
                if !joined && prev_end.is_some_and(|e| n.start_byte() > e) {
                    out.text.push(' ');
                    if out.callee_end == out.text.len() - 1 && in_args {
                        out.callee_end = out.text.len();
                    }
                }
                out.pieces.push((out.text.len(), n.start_byte()));
                let is_key = keys.contains(&n.byte_range());
                let shorthand = is_key && self.spec.property(n) == Some((n, n));
                let name = self.spec.plain_name(text);
                let resolved = match bindings.lookup(name, n.start_byte()) {
                    Some((value, line))
                        if shorthand
                            || (kind == "identifier"
                                && (self.is_bag_value(n, seg) || (seg.args.is_some() && self.is_direct_argument(n)))) =>
                    {
                        out.resolved.push(Resolved { name: name.to_string(), value: value.to_string(), line });
                        Some(value)
                    }
                    _ => None,
                };
                fn push(out: &mut CallText, piece: &str, string: bool) {
                    let start = out.text.len();
                    out.text.push_str(piece);
                    if string || piece.starts_with(['"', '\'', '`']) {
                        out.strings.push(start..out.text.len());
                    }
                }
                if is_key {
                    let start = out.text.len();
                    out.text.push_str(text);
                    out.keys.push(start..out.text.len());
                    consumed.push(n.byte_range());
                    if let Some(value) = resolved {
                        // A shorthand property `{ bits }` reads as `bits: 1024`.
                        out.text.push_str(": ");
                        push(&mut out, value, false);
                    }
                } else {
                    // A bound value is an integer (starts with a digit) or a
                    // string literal, whose prefix (`b"…"`, `@"…"`) need not
                    // be a quote: either way it is a string of the line.
                    let bound_string = resolved.is_some_and(|v| !v.starts_with(|c: char| c.is_ascii_digit()));
                    push(&mut out, resolved.unwrap_or(text), self.spec.is_string(kind) || bound_string);
                }
                prev_end = Some(n.end_byte());
                if out.text.len() > MAX_CALL_TEXT {
                    // What the call is, and its first arguments, are there.
                    let whole = |r: &Range<usize>| r.end <= kept;
                    if args_start.is_none() || out.callee_end > kept {
                        return None;
                    }
                    out.text.truncate(kept);
                    out.strings.retain(whole);
                    out.pieces.retain(|p| p.0 < kept);
                    out.keys.clear();
                    out.resolved.truncate(kept_names);
                    out.cut = true;
                    return Some((out, Vec::new()));
                }
            }
            if out.callee_end == usize::MAX {
                out.callee_end = out.text.len();
            }
            Some((out, consumed))
        }
    }

    /// What joins a receiver, type or module and its member.
    const JOINTS: [&str; 3] = [".", "?.", "::"];

    /// A call, or an option bag that is not a call argument, to render as
    /// one logical line: its argument list (`None` for an option bag), and
    /// the option bags whose property keys a match may start at.
    pub(in crate::ast) struct Segment<'t> {
        node: Node<'t>,
        args: Option<Node<'t>>,
        pub(in crate::ast) bags: Vec<Node<'t>>,
    }

    pub(in crate::ast) fn named_children(n: Node) -> Vec<Node> {
        let mut c = n.walk();
        n.named_children(&mut c).collect()
    }

    /// `text`, which starts at byte `from` of the file, with the strings and
    /// comments `inert` blanked.
    pub(in crate::ast) fn code_in<'a>(text: &'a str, from: usize, inert: &[Range<usize>]) -> Cow<'a, str> {
        let ranges: Vec<_> = inert.iter().map(|r| (r.start - from..r.end - from, true)).collect();
        crate::source::blank(text, &ranges, false)
    }

    /// Whether a name in `src`, outside the sorted ranges `inert`, is spelled
    /// in a way that is not read: with an escape, or with a character that
    /// stands for another.
    fn respelled(spec: &dyn Syntax, src: &str, inert: &[Range<usize>]) -> bool {
        let escaped = |at: usize| {
            let hex = src[at + 2..].trim_start_matches('u');
            let hex = match hex.strip_prefix('{') {
                // No more than the digits of a character: a file of `\u{`
                // that never close must not be read to its end for each.
                Some(h) => {
                    let h = h.trim_start_matches('0');
                    let digits = h.bytes().take(7).take_while(u8::is_ascii_hexdigit).count();
                    h[digits..].starts_with('}').then(|| &h[..digits])
                }
                None => hex.get(..4),
            };
            let code = hex.and_then(|h| u32::from_str_radix(h, 16).ok()).and_then(char::from_u32);
            code.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
        };
        (spec.has_escaped_names() && src.match_indices("\\u").any(|(at, _)| !within(inert, at) && escaped(at)))
            || (!src.is_ascii() && src.char_indices().any(|(at, c)| spec.is_respelled(c) && !within(inert, at)))
    }

    /// How long a chain of classes of the file is followed.
    const MAX_BASES: usize = 8;

    /// Mark the class scopes that no name can come into from a base: every base
    /// is a type without constants, or another such class of the file. What
    /// that one binds is a binding of the file, so a name with two values has
    /// none already.
    fn close_classes(spec: &dyn Syntax, classes: &[super::Class], scopes: &mut [(Range<usize>, Scope)]) {
        if !classes.iter().any(|c| !c.open && !c.bases.is_empty()) {
            return;
        }
        let mut declared: HashMap<&str, usize> = HashMap::new();
        for name in classes.iter().filter_map(|c| c.name) {
            *declared.entry(name).or_default() += 1;
        }
        let bare = |base: &str| base.split('<').next().unwrap_or("").trim().to_string();
        let mut closed: HashSet<&str> = HashSet::new();
        let mut ranges: HashSet<(usize, usize)> = HashSet::new();
        for _ in 0..MAX_BASES {
            let before = ranges.len();
            let now: Vec<&super::Class> = classes
                .iter()
                .filter(|c| !c.open && !ranges.contains(&(c.range.start, c.range.end)))
                .filter(|c| {
                    c.bases.iter().all(|b| {
                        let b = bare(b);
                        match declared.get(b.as_str()) {
                            Some(n) => *n == 1 && closed.contains(b.as_str()),
                            None => spec.is_plain_base(&b),
                        }
                    })
                })
                .collect();
            for c in now {
                ranges.insert((c.range.start, c.range.end));
                closed.extend(c.name);
            }
            if ranges.len() == before {
                break;
            }
        }
        for (r, s) in scopes {
            if matches!(s, Scope::Class { .. }) && ranges.contains(&(r.start, r.end)) {
                *s = Scope::Class { inherits: false };
            }
        }
    }

    /// Parse `src` within [`PARSE_BUDGET`]. `None` if the language does not
    /// load, the parse fails, or the budget runs out.
    pub(super) fn parse(spec: &dyn Syntax, src: &str, started: Instant) -> Option<tree_sitter::Tree> {
        let mut parser = Parser::new();
        parser.set_language(&spec.language()).ok()?;
        let bytes = src.as_bytes();
        let mut progress =
            |_: &ParseState| if started.elapsed() > PARSE_BUDGET { ControlFlow::Break(()) } else { ControlFlow::Continue(()) };
        let mut read = |i: usize, _| bytes.get(i..).unwrap_or(&[]);
        parser.parse_with_options(&mut read, None, Some(ParseOptions::new().progress_callback(&mut progress)))
    }

    /// Parse `src` and analyse it. Returns `None` if the parse fails or exceeds
    /// [`PARSE_BUDGET`]; callers then use line rules alone.
    pub(super) fn analyze(g: Grammar, src: &str) -> Option<Analysis> {
        let spec = g.spec();
        super::wrappers::prepare(g);
        let started = Instant::now();
        // Both keep every byte where it is.
        let ends = crate::source::line_ends(src);
        let text = if g == Grammar::Java { crate::source::java_escapes(&ends) } else { Cow::Borrowed(&*ends) };
        let src: &str = &text;
        if src.len() > MAX_SOURCE {
            return None;
        }
        let tree = parse(spec, src, started)?;
        let ctx = Ctx { spec, src, started };

        // Pass 1: bindings and inert ranges. Iterative, so deeply nested input
        // cannot exhaust the stack.
        let mut bindings = Bindings::default();
        let mut inert: Vec<Range<usize>> = Vec::new();
        let mut literals: Vec<Range<usize>> = Vec::new();
        let mut comments: Vec<Range<usize>> = Vec::new();
        let mut calls: Vec<Node> = Vec::new();
        let mut bags: Vec<Node> = Vec::new();
        let mut defs: Vec<Node> = Vec::new();
        let mut scopes: Vec<(Range<usize>, Scope)> = Vec::new();
        let mut classes: Vec<super::Class> = Vec::new();
        let mut stack = vec![tree.root_node()];
        let mut visited = 0usize;
        while let Some(n) = stack.pop() {
            visited += 1;
            if visited.is_multiple_of(NODES_PER_CHECK) && started.elapsed() > PARSE_BUDGET {
                return None;
            }
            let kind = n.kind();
            if spec.is_comment(kind) || (spec.is_string(kind) && spec.is_text(n)) {
                if !spec.trusts(&ctx, n) {
                    continue;
                }
                inert.push(n.byte_range());
                if spec.is_comment(kind) {
                    comments.push(n.byte_range());
                } else if spec.is_string_literal(kind) && !spec.is_docstring(n) {
                    literals.push(n.byte_range());
                }
                continue;
            }
            bindings.visit(n.start_byte());
            spec.collect_bindings(&ctx, n, &mut bindings);
            scopes.extend(spec.scope(&ctx, n).map(|(n, s)| (n.byte_range(), s)));
            classes.extend(spec.class(&ctx, n));
            if spec.is_call(kind) {
                calls.push(n);
            }
            if spec.is_option_bag(kind) {
                bags.push(n);
            }
            if super::wrappers::is_definition(g, n) {
                defs.push(n);
            }
            let mut c = n.walk();
            stack.extend(n.children(&mut c));
        }
        // By both ends: a string that does not parse can have an empty part where
        // the next one starts, and `within` needs the ends in order too.
        let by_ends = |r: &Range<usize>| (r.start, r.end);
        inert.sort_by_key(by_ends);
        literals.sort_by_key(by_ends);
        comments.sort_by_key(by_ends);
        if respelled(spec, src, &inert) {
            bindings.unreadable();
        }
        spec.collect_from_text(&code_in(src, 0, &inert), &mut bindings);
        close_classes(spec, &classes, &mut scopes);
        bindings.finish(scopes, g == Grammar::CSharp);

        // The file's functions, and where their names mean something else.
        defs.sort_by_key(|n| n.start_byte());
        let mut functions: Vec<Function> = Vec::with_capacity(defs.len());
        let mut names: Vec<(&str, usize, Range<usize>)> = Vec::with_capacity(defs.len());
        for n in &defs {
            let Some((name, body)) = super::wrappers::name_and_body(g, *n) else { continue };
            functions.push(Function {
                name: ctx.name(name).to_string(),
                line: n.start_position().row,
                body: body.start_position().row..=body.end_position().row,
            });
            names.push((ctx.name(name), name.start_byte(), n.byte_range()));
        }
        functions.sort_by_key(|f| (f.line, *f.body.start()));
        // A Java method is never hidden by a variable: they are looked up
        // apart.
        let shadows = if g == Grammar::Java { Shadows::default() } else { bindings.shadows(&names, src.len()) };

        // Pass 2: render calls (and option bags outside calls) that span
        // lines or use a resolvable constant. The option bags of a call that
        // cannot be rendered are rendered on their own.
        let mut queue: Vec<Segment> = calls.iter().filter_map(|c| ctx.call_segment(*c)).collect();
        let mut standalone: Vec<Node> = Vec::new();
        for (i, bag) in bags.into_iter().enumerate() {
            if i.is_multiple_of(NODES_PER_CHECK) && started.elapsed() > PARSE_BUDGET {
                return None;
            }
            if !ctx.is_call_argument(bag) {
                standalone.push(bag);
            }
        }
        let most = MAX_RENDERED + 4 * src.len();
        // The names have the same limit: one can be longer than its call.
        let (mut size, mut noted) = (0usize, 0usize);
        let mut rendered: Vec<(usize, usize, CallText)> = Vec::new();
        let mut consumed: Vec<Range<usize>> = Vec::new();
        for round in 0..2 {
            for (i, seg) in std::mem::take(&mut queue).into_iter().enumerate() {
                if i.is_multiple_of(NODES_PER_CHECK) && started.elapsed() > PARSE_BUDGET {
                    return None;
                }
                // Beside what is certain, for a weak value that is not.
                let doubts = WithDoubts(&bindings);
                if !bindings.doubts.is_empty() && ctx.has_resolvable_argument(&seg, &doubts) {
                    let found = ctx.render(&seg, &doubts, started).map(|(text, _)| text);
                    if let Some(mut text) = found.filter(|t| t.resolved.iter().any(|r| bindings.doubts.contains(&r.name))) {
                        text.doubt = true;
                        size += text.text.len();
                        noted += text.noted();
                        if size.max(noted) > most {
                            return None;
                        }
                        rendered.push((seg.node.start_byte(), seg.node.start_position().row, text));
                    }
                }
                // The class of a target-typed `new(…)` can be on another line.
                let multiline = seg.node.end_position().row > seg.node.start_position().row || spec.created_type(seg.node).is_some();
                if !multiline && !ctx.has_resolvable_argument(&seg, &bindings) {
                    continue;
                }
                if started.elapsed() > PARSE_BUDGET {
                    return None;
                }
                let Some((text, keys)) = ctx.render(&seg, &bindings, started) else {
                    if started.elapsed() > PARSE_BUDGET {
                        return None;
                    }
                    if seg.args.is_some() {
                        standalone.extend(seg.bags);
                    }
                    continue;
                };
                // The properties past the cut are matched in their own right.
                if text.cut {
                    standalone.extend(seg.bags);
                }
                if multiline || !text.resolved.is_empty() {
                    size += text.text.len();
                    noted += text.noted();
                    if size.max(noted) > most {
                        return None;
                    }
                    rendered.push((seg.node.start_byte(), seg.node.start_position().row, text));
                    consumed.extend(keys);
                }
            }
            if round == 0 {
                queue = std::mem::take(&mut standalone).into_iter().map(|b| Segment { node: b, args: None, bags: vec![b] }).collect();
            }
        }
        consumed.sort_by_key(by_ends);
        consumed.dedup();

        // Pass 3: calls to wrapper functions defined in the file, resolved
        // one level deep (see `wrappers.rs`).
        rendered.extend(super::wrappers::resolve(&ctx, g, &defs, &calls, &bindings, &shadows, started, most - size)?);

        let constants = bindings.values();
        let scopes = std::mem::take(&mut bindings.scopes);
        let mut out = Analysis { inert, literals, comments, consumed, calls: BTreeMap::new(), constants, scopes, functions, shadows };
        rendered.sort_by_key(|(start, _, _)| *start);
        for (_, row, text) in rendered {
            out.calls.entry(row).or_default().push(text);
        }
        if src.len() == ends.len() && src.bytes().zip(ends.bytes()).any(|(a, b)| a == b'\n' && b != b'\n') {
            out.renumber(src, &ends);
        }
        Some(out)
    }

    impl Analysis {
        /// Number lines as `file` has them, not `parsed`, in which Java's
        /// escaped line breaks are line breaks.
        fn renumber(&mut self, parsed: &str, file: &str) {
            let mut lines = vec![0usize];
            let mut line = 0;
            for (a, b) in parsed.bytes().zip(file.bytes()) {
                line += usize::from(b == b'\n');
                if a == b'\n' {
                    lines.push(line);
                }
            }
            let of = |row: usize| lines.get(row).copied().unwrap_or(line);
            for (row, texts) in std::mem::take(&mut self.calls) {
                self.calls.entry(of(row)).or_default().extend(texts);
            }
            for r in self.calls.values_mut().flatten().flat_map(|c| &mut c.resolved) {
                r.line = of(r.line - 1) + 1;
            }
            for (_, l) in self.constants.values_mut() {
                *l = of(*l - 1) + 1;
            }
            for f in &mut self.functions {
                f.line = of(f.line);
                f.body = of(*f.body.start())..=of(*f.body.end());
            }
        }
    }
}

/// Parse `src` and analyse it. Returns `None` if `src` is longer than
/// [`MAX_SOURCE`], the parse fails or exceeds [`PARSE_BUDGET`], its calls
/// render to more than [`MAX_RENDERED`] allows, or the `ast` feature is off;
/// callers then use line rules alone. Callers check [`Grammar::is_enabled`]
/// first.
pub fn analyze(g: Grammar, src: &str) -> Option<Analysis> {
    #[cfg(feature = "ast")]
    {
        engine::analyze(g, src)
    }
    #[cfg(not(feature = "ast"))]
    {
        let _ = (g, src);
        None
    }
}

#[cfg(all(test, feature = "ast"))]
mod tests {
    use super::*;

    fn calls(g: Grammar, src: &str) -> Vec<(usize, String)> {
        analyze(g, src).unwrap().calls.into_iter().flat_map(|(l, v)| v.into_iter().map(move |c| (l, c.text))).collect()
    }

    #[test]
    fn python_multiline_and_constants() {
        let src = "KEY_SIZE: int = 1024\nk = rsa.generate_private_key(\n    public_exponent=65537,\n    key_size=KEY_SIZE,\n)\n";
        let a = analyze(Grammar::Python, src).unwrap();
        let c = &a.calls[&1][0];
        assert_eq!(c.text, "rsa.generate_private_key( public_exponent=65537, key_size=1024, )");
        assert_eq!(&c.text[..c.callee_end], "rsa.generate_private_key");
        assert_eq!(c.resolved, vec![Resolved { name: "KEY_SIZE".into(), value: "1024".into(), line: 1 }]);
    }

    /// One step of the analysis can cost as much as the file is long (the
    /// parent of a node with many siblings, every name under a node). The
    /// time limit has to hold all the same. Two sizes, because in the larger
    /// file a slow machine already runs out of time while it parses.
    #[test]
    fn the_time_limit_holds_when_every_step_is_slow() {
        let cases = [
            (Grammar::TypeScript, "a----------"),
            (Grammar::JavaScript, "[{a:1},"),
            (Grammar::Rust, "let _legacy ="),
            (Grammar::Python, "'''/*?"),
        ];
        for (g, unit) in cases {
            for kib in [32, 128] {
                let src = unit.repeat(kib * 1024 / unit.len());
                let started = std::time::Instant::now();
                let _ = analyze(g, &src);
                let took = started.elapsed();
                assert!(took < Duration::from_secs(2), "{g:?} {unit:?} {kib} KiB: {took:?}");
            }
        }
    }

    #[test]
    fn python_ambiguous_names_are_not_resolved() {
        let src =
            "n = 1024\nn = 4096\nrsa.generate_private_key(key_size=n)\ndef f(m):\n    rsa.generate_private_key(key_size=m)\nm = 512\n";
        assert!(calls(Grammar::Python, src).is_empty());
        let src = "n = 2048\nn += 1\nrsa.generate_private_key(key_size=n)\n";
        assert!(calls(Grammar::Python, src).is_empty());
        let src = "n = f'{x}'\nhashlib.new(n)\n";
        assert!(calls(Grammar::Python, src).is_empty());
    }

    #[test]
    fn strings_and_comments_are_inert() {
        let src = "print(\"hashlib.md5(x)\")  # hashlib.sha1(y)\nh = hashlib.md5(b)\n";
        let a = analyze(Grammar::Python, src).unwrap();
        assert!(a.is_inert(src.find("hashlib.md5(x)").unwrap()));
        assert!(a.is_inert(src.find("hashlib.sha1").unwrap()));
        assert!(!a.is_inert(src.find("hashlib.md5(b)").unwrap()));
    }

    /// String-only rules (AI endpoints and model names, docs/design/aibom.md
    /// AI-00): a match inside a string literal counts, the same text in a
    /// comment does not, in every grammar. Regular-expression literals and
    /// JSX text are inert but are not string literals.
    #[test]
    fn string_only_rules_match_in_string_literals_and_not_in_comments() {
        let re = regex::Regex::new(r"api\.openai\.com").unwrap();
        let cases: [(Grammar, &str); 8] = [
            (Grammar::Python, "# see https://api.openai.com/v1\nBASE = \"https://api.openai.com/v1\"\n"),
            (
                Grammar::Java,
                "// https://api.openai.com/v1\n/* https://api.openai.com/v1 */\n/** https://api.openai.com/v1 */\nclass A { String u = \"https://api.openai.com/v1\"; }\n",
            ),
            (Grammar::Go, "package a\n// https://api.openai.com/v1\n/* https://api.openai.com/v1 */\nconst u = `https://api.openai.com/v1`\n"),
            (Grammar::TypeScript, "// https://api.openai.com/v1\n/* https://api.openai.com/v1 */\nconst u: string = 'https://api.openai.com/v1';\n"),
            (Grammar::Tsx, "// https://api.openai.com/v1\nconst e = <a>api.openai.com</a>;\nconst u = `https://api.openai.com/${p}`;\n"),
            (
                Grammar::JavaScript,
                "// https://api.openai.com/v1\nconst r = /https:\\/\\/api.openai.com/;\nconst u = \"https://api.openai.com/v1\";\n",
            ),
            (Grammar::CSharp, "// https://api.openai.com/v1\n/// https://api.openai.com/v1\nclass A { string U = $\"https://api.openai.com/{v}\"; }\n"),
            (
                Grammar::Rust,
                "// https://api.openai.com/v1\n/// https://api.openai.com/v1\n/* https://api.openai.com/v1 */\nconst U: &str = \"https://api.openai.com/v1\";\n",
            ),
        ];
        let languages: std::collections::HashSet<Lang> = cases.iter().map(|(g, _)| g.lang()).collect();
        assert_eq!(languages.len(), 6, "one case per grammar family: Python, Java, Go, TS/JS, C#, Rust");
        for (g, src) in cases {
            let a = analyze(g, src).unwrap_or_else(|| panic!("{g:?}: no analysis"));
            let literal = src.rfind("api.openai.com").unwrap();
            let got: Vec<usize> = a.string_literal_matches(src, &re).into_iter().map(|r| r.start).collect();
            assert_eq!(got, vec![literal], "{g:?}: exactly the match in the string literal");
            assert!(a.in_string_literal(literal) && !a.in_comment(literal), "{g:?}");
            // Every other occurrence is a comment, a regex literal or JSX text:
            // still inert for the crypto rules, never a string literal.
            for (i, _) in src.match_indices("api.openai.com").filter(|(i, _)| *i != literal) {
                assert!(!a.in_string_literal(i), "{g:?}: offset {i} is not in a string literal");
                assert!(a.is_inert(i), "{g:?}: offset {i} stays inert");
            }
            let comment = src.find("api.openai.com").unwrap();
            assert!(a.in_comment(comment), "{g:?}: the first occurrence is in a comment");
        }
    }

    /// A string-only match must lie wholly inside one literal: text that
    /// starts in a literal and runs past its end is no match.
    #[test]
    fn string_only_matches_stay_inside_one_literal() {
        let re = regex::Regex::new(r"api\.openai\.com/v1\S*").unwrap();
        let src = "u = \"https://api.openai.com/v1\" + path  # api.openai.com/v1/x\n";
        let a = analyze(Grammar::Python, src).unwrap();
        let got = a.string_literal_matches(src, &re);
        assert_eq!(got.len(), 1);
        assert_eq!(&src[got[0].clone()], "api.openai.com/v1\"");
        assert!(a.string_literal_matches(src, &regex::Regex::new(r"\+ path").unwrap()).is_empty());
    }

    /// Python docstrings, and any other string that is a statement on its
    /// own, are documentation: inert for every rule and not string literals
    /// for string-only rules (W1-08, a W1-00 follow-up). A string that is a
    /// value stays a literal.
    #[test]
    fn python_docstrings_are_not_string_literals() {
        let re = regex::Regex::new(r"api\.openai\.com").unwrap();
        let src = "\"\"\"Module: https://api.openai.com/v1\"\"\"\nclass C:\n    \"\"\"Uses https://api.openai.com.\"\"\"\n    def f(self):\n        'https://api.openai.com'\n        return \"https://api.openai.com/v1\"\n";
        let a = analyze(Grammar::Python, src).unwrap();
        let value = src.rfind("api.openai.com").unwrap();
        let got: Vec<usize> = a.string_literal_matches(src, &re).into_iter().map(|r| r.start).collect();
        assert_eq!(got, vec![value]);
        for (i, _) in src.match_indices("api.openai.com").filter(|(i, _)| *i != value) {
            assert!(a.is_inert(i) && !a.in_string_literal(i) && !a.in_comment(i), "offset {i}");
        }
    }

    /// The file's constants are exposed one level deep, with the same
    /// conservative bookkeeping as constant propagation.
    #[test]
    fn constants_are_exposed_when_unambiguous() {
        let src = "BASE = \"https://gw.example/v1\"\nN = 1\nN = 2\nALIAS = BASE\ndef f(p):\n    pass\n";
        let a = analyze(Grammar::Python, src).unwrap();
        assert_eq!(a.constant("BASE"), Some(("\"https://gw.example/v1\"", 1)));
        assert_eq!(a.constant("N"), None);
        assert_eq!(a.constant("ALIAS"), None, "a name bound to a name is not followed");
        assert_eq!(a.constant("p"), None);
    }

    #[test]
    fn java_constants_and_multiline() {
        let src = "class A { static final int BITS = 1024; static final String T = \"AES/ECB/PKCS5Padding\";\n void f() { kpg.initialize(BITS);\n Cipher c = Cipher.getInstance(\n   T); } }\n";
        let got = calls(Grammar::Java, src);
        assert_eq!(got, vec![(1, "kpg.initialize(1024)".to_string()), (2, "Cipher.getInstance( \"AES/ECB/PKCS5Padding\")".to_string())]);
    }

    #[test]
    fn go_constants_and_shadowing() {
        let src = "package a\nconst bits = 1024\nfunc f() { k, _ := rsa.GenerateKey(rand.Reader, bits) }\nfunc g(bits2 int) { rsa.GenerateKey(rand.Reader, bits2) }\n";
        assert_eq!(calls(Grammar::Go, src), vec![(2, "rsa.GenerateKey(rand.Reader, 1024)".to_string())]);
    }

    #[test]
    fn match_must_start_in_the_callee_and_not_in_a_string() {
        let src = "x = wrap(\n  hashlib.md5(a), \"hashlib.sha1(\")\n";
        let a = analyze(Grammar::Python, src).unwrap();
        let c = &a.calls[&0][0];
        assert!(!c.accepts(c.text.find("hashlib.md5").unwrap()));
        assert!(!c.accepts(c.text.find("hashlib.sha1").unwrap()));
        assert!(c.accepts(0));
    }

    /// Every grammar loads into the linked tree-sitter runtime (its ABI
    /// version is one the runtime accepts) and parses a trivial file without
    /// errors.
    #[test]
    fn every_grammar_loads_and_parses_a_trivial_file() {
        let cases: [(Grammar, &str, &str); 8] = [
            (Grammar::Python, "x = 1\n", "module"),
            (Grammar::Java, "class A { int x = 1; }\n", "program"),
            (Grammar::Go, "package a\nconst x = 1\n", "source_file"),
            (Grammar::TypeScript, "const x: number = 1;\n", "program"),
            (Grammar::Tsx, "const e = <div>{x as number}</div>;\n", "program"),
            (Grammar::JavaScript, "const e = <div>{1}</div>;\n", "program"),
            (Grammar::CSharp, "class A { const int X = 1; }\n", "compilation_unit"),
            (Grammar::Rust, "const X: u32 = 1;\n", "source_file"),
        ];
        assert_eq!(cases.len(), Grammar::ALL.len());
        for (g, src, root) in cases {
            let mut parser = tree_sitter::Parser::new();
            parser.set_language(&g.spec().language()).unwrap_or_else(|e| panic!("{g:?}: {e}"));
            let tree = parser.parse(src, None).unwrap_or_else(|| panic!("{g:?}: no tree"));
            let node = tree.root_node();
            assert_eq!(node.kind(), root, "{g:?}");
            assert!(!node.has_error(), "{g:?}: {}", node.to_sexp());
            // The engine runs end to end on every grammar, enabled or not.
            assert!(analyze(g, src).is_some(), "{g:?}");
        }
    }

    #[test]
    fn extension_dispatch() {
        let cases = [
            ("py", Grammar::Python),
            ("java", Grammar::Java),
            ("go", Grammar::Go),
            ("ts", Grammar::TypeScript),
            ("mts", Grammar::TypeScript),
            ("tsx", Grammar::Tsx),
            ("js", Grammar::JavaScript),
            ("jsx", Grammar::JavaScript),
            ("cs", Grammar::CSharp),
            ("rs", Grammar::Rust),
        ];
        for (ext, g) in cases {
            assert_eq!(Grammar::for_extension(ext), Some(g), "{ext}");
            assert_eq!(Grammar::for_extension(&ext.to_uppercase()), Some(g), "{ext}");
            assert_eq!(crate::source::Lang::from_extension(ext), Some(g.lang()), "{ext}");
        }
        assert_eq!(Grammar::for_extension("kt"), None);
        assert_eq!(Grammar::for_extension("c"), None);
        for g in Grammar::ALL {
            assert!(g.is_enabled(), "{g:?}");
        }
    }

    /// A file in a grammar that is not enabled is not parsed: it gets the
    /// same findings with and without syntax analysis, including the
    /// line-rule match inside a string that an enabled grammar would drop.
    /// Grammars that are enabled are skipped; their own workstreams add the
    /// cases that hold once they are on.
    #[test]
    fn files_without_a_grammar_keep_line_rules() {
        // Every grammar is enabled now, so this covers the languages that
        // have none: syntax mode must leave their findings exactly as line
        // rules give them, and never count them as analysed or fallen back.
        let now = time::OffsetDateTime::UNIX_EPOCH;
        let files = [
            ("a.c", "RSA_generate_key_ex(r, 1024, e, NULL);\n"),
            ("a.rb", "k = OpenSSL::PKey::RSA.new(1024)\nd = OpenSSL::Digest::MD5.new\n"),
            ("a.php", "$k = openssl_pkey_new(['private_key_bits' => 1024]);\n$h = md5($data);\n"),
        ];
        for (path, src) in files {
            let ext = path.rsplit('.').next().unwrap_or_default();
            assert!(Grammar::for_extension(ext).is_none(), "{path} has a grammar now; pick another language");
            let names = |syntax: bool| {
                let mut stats = crate::ScanStats::default();
                let f = crate::scan_bytes_with(path, src.as_bytes(), now, syntax, &mut stats);
                assert_eq!((stats.syntax_analysed, stats.syntax_fallbacks), (0, 0), "{path}");
                f.into_iter().map(|f| (f.location.line, f.algorithm.map(|a| a.name))).collect::<Vec<_>>()
            };
            let with = names(true);
            assert_eq!(with, names(false), "{path}");
            assert_eq!(with.len(), src.lines().count(), "{path}: {with:?}");
        }
    }

    /// U2-F6: the size limit holds on the text that is parsed, however it
    /// got here.
    #[test]
    fn text_over_the_size_limit_is_never_parsed() {
        let line = "k = RSA.generate(1024)\n";
        let fits = line.repeat(20);
        assert!(analyze(Grammar::Python, &fits).is_some());
        let mut large = " ".repeat(MAX_SOURCE);
        assert!(analyze(Grammar::Python, &large).is_some());
        large.push('\n');
        assert!(analyze(Grammar::Python, &large).is_none());
        // Invalid UTF-8 is three times as long once decoded.
        let mut bytes = b"RSA.generate(1024) #".to_vec();
        bytes.resize(MAX_SOURCE / 2, 0xff);
        let mut stats = crate::ScanStats::default();
        let f = crate::scan_bytes_with("a.py", &bytes, time::OffsetDateTime::UNIX_EPOCH, true, &mut stats);
        assert_eq!((stats.syntax_analysed, stats.syntax_fallbacks, f.len()), (0, 1, 1));
    }

    /// U2-F13: what is matched after the budget has ended is bounded too.
    #[test]
    fn calls_that_render_to_too_much_text_fall_back() {
        let body = format!("  createHash(b, '{}');\n", "x".repeat(1800)).repeat(8);
        let src = format!("function k(b) {{\n{body}}}\n{}", "k('md5');\n".repeat(1000));
        assert!(analyze(Grammar::JavaScript, &src).is_none());
        let mut stats = crate::ScanStats::default();
        crate::scan_bytes_with("a.js", src.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, true, &mut stats);
        assert_eq!((stats.syntax_analysed, stats.syntax_fallbacks), (0, 1));
        let few = format!("function k(b) {{\n{body}}}\n{}", "k('md5');\n".repeat(10));
        assert_eq!(analyze(Grammar::JavaScript, &few).unwrap().calls.len(), 10);
    }

    /// U2-F13: binding forms nested in each other were walked once for every
    /// level, without a look at the clock (`&mut` 80 000 deep took 2.5 s).
    #[test]
    fn nested_bindings_stay_in_the_budget() {
        let rust = format!("fn f() {{ let q = {}y; }}\n", "&mut ".repeat(80_000));
        let java = format!("class A {{ Object o = {}1{}; }}", "a -> b = ".repeat(40_000), "");
        let js = format!("x = {}1{};", "[a = ".repeat(40_000), "] = 1".repeat(40_000));
        for (g, src) in [(Grammar::Rust, rust), (Grammar::Java, java), (Grammar::JavaScript, js)] {
            let started = std::time::Instant::now();
            let _ = analyze(g, &src);
            assert!(started.elapsed() < 4 * PARSE_BUDGET, "{g:?}: {:?}", started.elapsed());
        }
    }

    #[test]
    fn a_match_in_a_rendered_call_is_traced_to_the_file() {
        let src = "const h = crypto\n  // why\n  .createHash('md5')\n  .update(\n    'a');\n";
        let a = analyze(Grammar::JavaScript, src).unwrap();
        for c in a.calls.values().flatten() {
            let at = c.text.find("createHash").unwrap();
            assert_eq!(c.origin(at), src.find("createHash"), "{}", c.text);
            assert_eq!(c.origin(at + 3), src.find("ateHash"), "{}", c.text);
        }
        assert_eq!(a.calls[&0].len(), 2);
    }
}
