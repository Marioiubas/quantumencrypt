//! Syntax-aware analysis for Python, Java and Go, built on tree-sitter.
//!
//! The pattern rules in [`crate::source`] see one physical line at a time.
//! This module parses the whole file and gives them three things a line
//! cannot:
//!
//! 1. **Multi-line calls.** Every call that spans several lines is rendered
//!    as one logical line, so `rsa.generate_private_key(\n    key_size=1024)`
//!    matches like its single-line form.
//! 2. **Constant propagation.** Bare identifiers passed as arguments are
//!    replaced by the literal they are bound to in the same file
//!    (`KEY_SIZE = 1024`, `static final int BITS = 1024;`, `const bits = 1024`).
//!    The analysis is intra-file and flow-insensitive, and deliberately
//!    conservative: a name that is bound to two different values, assigned a
//!    non-literal, reassigned, or used as a parameter or loop variable is
//!    never resolved.
//! 3. **No matches inside strings or comments.** A rule match that starts in
//!    a string literal or comment (`print("hashlib.md5(")`, `# rsa.generate…`)
//!    is discarded. In a rendered call, a match must also start in the callee,
//!    not in the arguments.
//!
//! Tree-sitter's runtime and grammars are C. Parsing therefore runs only on
//! files under the scanner's size limit, has a time budget, and can be turned
//! off (the `ast` cargo feature, or `ScanOptions::syntax_analysis`). When a
//! parse fails or times out, the scanner falls back to line rules alone.

use std::collections::BTreeMap;
use std::ops::Range;
use std::time::Duration;

/// Maximum wall-clock time for analysing one file (parse and rendering).
/// Past it the file falls back to line rules.
pub const PARSE_BUDGET: Duration = Duration::from_millis(750);
/// Rendered calls longer than this are not scanned (mirrors the line limit).
#[cfg_attr(not(feature = "ast"), allow(dead_code))]
const MAX_CALL_TEXT: usize = 2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grammar {
    Python,
    Java,
    Go,
}

#[cfg_attr(not(feature = "ast"), allow(dead_code))]
impl Grammar {
    /// Grammar for a file extension. Kotlin, Scala and Groovy share the JVM
    /// pattern rules but not the Java grammar, so they stay line-based.
    pub fn for_extension(ext: &str) -> Option<Grammar> {
        match ext.to_ascii_lowercase().as_str() {
            "py" | "pyw" => Some(Grammar::Python),
            "java" => Some(Grammar::Java),
            "go" => Some(Grammar::Go),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Grammar::Python => "ast.python",
            Grammar::Java => "ast.java",
            Grammar::Go => "ast.go",
        }
    }

    fn is_call(self, kind: &str) -> bool {
        match self {
            Grammar::Python => kind == "call",
            Grammar::Java => matches!(kind, "method_invocation" | "object_creation_expression"),
            Grammar::Go => kind == "call_expression",
        }
    }

    fn is_string(self, kind: &str) -> bool {
        match self {
            Grammar::Python => matches!(kind, "string" | "concatenated_string"),
            Grammar::Java => matches!(kind, "string_literal" | "text_block" | "character_literal"),
            Grammar::Go => matches!(kind, "interpreted_string_literal" | "raw_string_literal" | "rune_literal"),
        }
    }

    fn is_comment(self, kind: &str) -> bool {
        match self {
            Grammar::Python | Grammar::Go => kind == "comment",
            Grammar::Java => matches!(kind, "line_comment" | "block_comment"),
        }
    }

    fn is_integer(self, kind: &str) -> bool {
        match self {
            Grammar::Python => kind == "integer",
            Grammar::Java => matches!(kind, "decimal_integer_literal" | "hex_integer_literal"),
            Grammar::Go => kind == "int_literal",
        }
    }
}

/// A call rendered as one logical line.
#[derive(Clone, Debug, PartialEq)]
pub struct CallText {
    pub text: String,
    /// Offset in `text` where the argument list starts. Matches must start
    /// before it.
    pub callee_end: usize,
    /// Ranges of `text` that are string literals.
    pub strings: Vec<Range<usize>>,
    /// Identifiers replaced by their constant values.
    pub resolved: Vec<Resolved>,
}

impl CallText {
    /// Whether a rule match starting at `offset` belongs to this call.
    pub fn accepts(&self, offset: usize) -> bool {
        offset < self.callee_end && !self.strings.iter().any(|r| r.contains(&offset))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Resolved {
    pub name: String,
    pub value: String,
    /// 1-based line of the binding.
    pub line: usize,
}

/// The result of analysing one file.
#[derive(Debug, Default)]
pub struct Analysis {
    /// Sorted, non-overlapping byte ranges of string literals and comments.
    inert: Vec<Range<usize>>,
    /// Rendered calls by 0-based start line, in source order.
    pub calls: BTreeMap<usize, Vec<CallText>>,
}

impl Analysis {
    /// Whether byte `offset` of the file lies in a string literal or comment.
    pub fn is_inert(&self, offset: usize) -> bool {
        let i = self.inert.partition_point(|r| r.end <= offset);
        self.inert.get(i).is_some_and(|r| r.start <= offset)
    }
}

#[cfg(feature = "ast")]
mod ts {
    use super::*;
    use std::collections::HashMap;
    use std::ops::ControlFlow;
    use std::time::Instant;
    use tree_sitter::{Language, Node, ParseOptions, ParseState, Parser};

    fn language(g: Grammar) -> Language {
        match g {
            Grammar::Python => tree_sitter_python::LANGUAGE.into(),
            Grammar::Java => tree_sitter_java::LANGUAGE.into(),
            Grammar::Go => tree_sitter_go::LANGUAGE.into(),
        }
    }

    #[derive(Clone, Debug, PartialEq)]
    enum Binding {
        Value(String, usize),
        Ambiguous,
    }

    #[derive(Default)]
    struct Bindings(HashMap<String, Binding>);

    impl Bindings {
        fn bind(&mut self, name: &str, value: String, line: usize) {
            let entry = self.0.entry(name.to_string()).or_insert_with(|| Binding::Value(value.clone(), line));
            if matches!(entry, Binding::Value(v, _) if *v != value) {
                *entry = Binding::Ambiguous;
            }
        }

        fn poison(&mut self, name: &str) {
            self.0.insert(name.to_string(), Binding::Ambiguous);
        }

        fn get(&self, name: &str) -> Option<(&str, usize)> {
            match self.0.get(name) {
                Some(Binding::Value(v, l)) => Some((v.as_str(), *l)),
                _ => None,
            }
        }
    }

    struct Ctx<'a> {
        g: Grammar,
        src: &'a str,
    }

    impl<'a> Ctx<'a> {
        fn text(&self, n: Node) -> &'a str {
            self.src.get(n.byte_range()).unwrap_or("")
        }

        /// The literal source text of `n` if it is a plain integer or string
        /// literal (no interpolation).
        fn literal(&self, n: Node) -> Option<String> {
            let kind = n.kind();
            if self.g.is_integer(kind) {
                return Some(self.text(n).to_string());
            }
            if self.g.is_string(kind) && kind != "concatenated_string" {
                let mut c = n.walk();
                if n.children(&mut c).any(|ch| ch.kind() == "interpolation") {
                    return None;
                }
                return Some(self.text(n).to_string());
            }
            None
        }

        fn bind_or_poison(&self, b: &mut Bindings, name: Node, value: Option<Node>) {
            if name.kind() != "identifier" {
                return;
            }
            let key = self.text(name);
            match value.and_then(|v| self.literal(v)) {
                Some(v) => b.bind(key, v, name.start_position().row + 1),
                None => b.poison(key),
            }
        }

        /// Record the bindings and shadowing introduced by `n`.
        fn collect_bindings(&self, n: Node, b: &mut Bindings) {
            let field = |f: &str| n.child_by_field_name(f);
            match (self.g, n.kind()) {
                (Grammar::Python, "assignment") => {
                    if let Some(left) = field("left") {
                        if left.kind() == "identifier" {
                            self.bind_or_poison(b, left, field("right"));
                        } else {
                            self.poison_identifiers(left, b);
                        }
                    }
                }
                (Grammar::Python, "augmented_assignment") | (Grammar::Python, "for_statement") => {
                    if let Some(left) = field("left") {
                        self.poison_identifiers(left, b);
                    }
                }
                (Grammar::Python, "parameters" | "lambda_parameters") => self.poison_identifiers(n, b),
                (Grammar::Java, "variable_declarator") => {
                    if let Some(name) = field("name") {
                        self.bind_or_poison(b, name, field("value"));
                    }
                }
                (Grammar::Java, "assignment_expression") => {
                    if let Some(left) = field("left") {
                        self.poison_identifiers(left, b);
                    }
                }
                (Grammar::Java, "formal_parameter" | "catch_formal_parameter" | "enhanced_for_statement") => {
                    if let Some(name) = field("name") {
                        b.poison(self.text(name));
                    }
                }
                (Grammar::Go, "const_spec" | "var_spec") => {
                    let mut c = n.walk();
                    let names: Vec<Node> = n.children_by_field_name("name", &mut c).collect();
                    let values: Vec<Node> = field("value").map(|v| named_children(v)).unwrap_or_default();
                    for (i, name) in names.iter().enumerate() {
                        let v = if names.len() == values.len() { values.get(i).copied() } else { None };
                        self.bind_or_poison(b, *name, v);
                    }
                }
                (Grammar::Go, "short_var_declaration") => {
                    let names = field("left").map(named_children).unwrap_or_default();
                    let values = field("right").map(named_children).unwrap_or_default();
                    for (i, name) in names.iter().enumerate() {
                        let v = if names.len() == values.len() { values.get(i).copied() } else { None };
                        self.bind_or_poison(b, *name, v);
                    }
                }
                (Grammar::Go, "assignment_statement" | "inc_statement" | "dec_statement" | "range_clause") => {
                    if let Some(left) = field("left") {
                        self.poison_identifiers(left, b);
                    } else {
                        self.poison_identifiers(n, b);
                    }
                }
                (Grammar::Go, "parameter_declaration" | "variadic_parameter_declaration") => {
                    let mut c = n.walk();
                    for name in n.children_by_field_name("name", &mut c) {
                        b.poison(self.text(name));
                    }
                }
                _ => {}
            }
        }

        fn poison_identifiers(&self, n: Node, b: &mut Bindings) {
            let mut stack = vec![n];
            while let Some(x) = stack.pop() {
                if x.kind() == "identifier" {
                    b.poison(self.text(x));
                }
                let mut c = x.walk();
                stack.extend(x.named_children(&mut c));
            }
        }

        /// Whether identifier `leaf` is passed directly as an argument of `call`.
        fn is_direct_argument(&self, leaf: Node, call: Node) -> bool {
            let Some(parent) = leaf.parent() else { return false };
            let args = match parent.kind() {
                "argument_list" => parent,
                "keyword_argument" if self.g == Grammar::Python => {
                    if parent.child_by_field_name("value") != Some(leaf) {
                        return false;
                    }
                    match parent.parent() {
                        Some(p) if p.kind() == "argument_list" => p,
                        _ => return false,
                    }
                }
                _ => return false,
            };
            args.parent() == Some(call)
        }

        /// Whether any direct argument of `call` is a resolvable identifier.
        /// Cheap: looks only at the argument list's own children.
        fn has_resolvable_argument(&self, call: Node, bindings: &Bindings) -> bool {
            let Some(args) = call.child_by_field_name("arguments") else { return false };
            named_children(args).into_iter().any(|a| {
                let ident = match a.kind() {
                    "identifier" => Some(a),
                    "keyword_argument" => a.child_by_field_name("value").filter(|v| v.kind() == "identifier"),
                    _ => None,
                };
                ident.is_some_and(|i| bindings.get(self.text(i)).is_some())
            })
        }

        /// Render `call` as one logical line.
        fn render(&self, call: Node, bindings: &Bindings) -> Option<CallText> {
            let args = call.child_by_field_name("arguments")?;
            let mut out = CallText { text: String::new(), callee_end: usize::MAX, strings: vec![], resolved: vec![] };
            let mut prev_end: Option<usize> = None;
            let mut stack = vec![call];
            while let Some(n) = stack.pop() {
                let kind = n.kind();
                if self.g.is_comment(kind) {
                    continue;
                }
                let atomic = self.g.is_string(kind) || n.child_count() == 0;
                if !atomic {
                    let mut c = n.walk();
                    let children: Vec<Node> = n.children(&mut c).collect();
                    stack.extend(children.into_iter().rev());
                    continue;
                }
                if out.callee_end == usize::MAX && n.start_byte() >= args.start_byte() {
                    out.callee_end = out.text.len();
                }
                if prev_end.is_some_and(|e| n.start_byte() > e) {
                    out.text.push(' ');
                    if out.callee_end == out.text.len() - 1 && n.start_byte() >= args.start_byte() {
                        out.callee_end = out.text.len();
                    }
                }
                let piece = match (kind, bindings.get(self.text(n))) {
                    ("identifier", Some((value, line))) if self.is_direct_argument(n, call) => {
                        out.resolved.push(Resolved { name: self.text(n).to_string(), value: value.to_string(), line });
                        value
                    }
                    _ => self.text(n),
                };
                let start = out.text.len();
                out.text.push_str(piece);
                if self.g.is_string(kind) || piece.starts_with(['"', '\'', '`']) {
                    out.strings.push(start..out.text.len());
                }
                prev_end = Some(n.end_byte());
                if out.text.len() > MAX_CALL_TEXT {
                    return None;
                }
            }
            if out.callee_end == usize::MAX {
                out.callee_end = out.text.len();
            }
            Some(out)
        }
    }

    fn named_children(n: Node) -> Vec<Node> {
        let mut c = n.walk();
        n.named_children(&mut c).collect()
    }

    /// Parse `src` and analyse it. Returns `None` if the parse fails or exceeds
    /// [`PARSE_BUDGET`]; callers then use line rules alone.
    pub(super) fn analyze(g: Grammar, src: &str) -> Option<Analysis> {
        let mut parser = Parser::new();
        parser.set_language(&language(g)).ok()?;
        let started = Instant::now();
        let bytes = src.as_bytes();
        let mut progress =
            |_: &ParseState| if started.elapsed() > PARSE_BUDGET { ControlFlow::Break(()) } else { ControlFlow::Continue(()) };
        let mut read = |i: usize, _| bytes.get(i..).unwrap_or(&[]);
        let tree = parser.parse_with_options(&mut read, None, Some(ParseOptions::new().progress_callback(&mut progress)))?;
        let ctx = Ctx { g, src };

        // Pass 1: bindings and inert ranges. Iterative, so deeply nested input
        // cannot exhaust the stack.
        let mut bindings = Bindings::default();
        let mut inert: Vec<Range<usize>> = Vec::new();
        let mut calls: Vec<Node> = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            let kind = n.kind();
            if g.is_string(kind) || g.is_comment(kind) {
                inert.push(n.byte_range());
                continue;
            }
            ctx.collect_bindings(n, &mut bindings);
            if g.is_call(kind) {
                calls.push(n);
            }
            let mut c = n.walk();
            stack.extend(n.children(&mut c));
        }
        inert.sort_by_key(|r| r.start);

        // Pass 2: render calls that span lines or use a resolvable constant.
        let mut out = Analysis { inert, calls: BTreeMap::new() };
        calls.sort_by_key(|n| n.start_byte());
        for call in calls {
            let multiline = call.end_position().row > call.start_position().row;
            if !multiline && !ctx.has_resolvable_argument(call, &bindings) {
                continue;
            }
            if started.elapsed() > PARSE_BUDGET {
                return None;
            }
            let Some(rendered) = ctx.render(call, &bindings) else { continue };
            if multiline || !rendered.resolved.is_empty() {
                out.calls.entry(call.start_position().row).or_default().push(rendered);
            }
        }
        Some(out)
    }
}

/// Parse `src` and analyse it. Returns `None` if the parse fails, exceeds
/// [`PARSE_BUDGET`], or the `ast` feature is off; callers then use line
/// rules alone.
pub fn analyze(g: Grammar, src: &str) -> Option<Analysis> {
    #[cfg(feature = "ast")]
    {
        ts::analyze(g, src)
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
}
