//! C# with `#if`, compared with what the compiler reads: for a generated file,
//! every combination of its parts that the directives allow is written out as a
//! file without directives, and what a scan of one of them reports must be
//! reported for the file, or that the algorithm of the call is chosen at run
//! time. A generated call has up to three `#if` beside each other, or is one of
//! up to twelve parts, each with an end of the call of its own or with one end
//! after them. The class is written by its own name or by one of `using`.

use aegisq_discovery::{scan_bytes_with, ScanStats};
use std::collections::BTreeSet;

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n
    }

    fn one<'a>(&mut self, of: &[&'a str]) -> &'a str {
        of[self.below(of.len())]
    }
}

enum Item {
    Line(String),
    /// The parts, and whether the last one is after `#else`.
    If(Vec<Vec<Item>>, bool),
}

fn group(r: &mut Random, depth: usize, part: &dyn Fn(&mut Random, usize) -> Vec<Item>) -> Item {
    let n = [1, 1, 2, 2, 3][r.below(5)];
    let parts = (0..n).map(|_| part(r, depth + 1)).collect();
    Item::If(parts, n > 1 && r.below(2) == 0)
}

/// Something between two parts of a call, or nothing, or an `#if` with that.
fn between(r: &mut Random, depth: usize) -> Vec<Item> {
    match r.below(6) {
        0 => Vec::new(),
        1 if depth < 3 => vec![group(r, depth, &between)],
        _ => vec![Item::Line(r.one(&[".Log(1)", "// c", "", "/* #1 */", "#pragma warning disable"]).to_string())],
    }
}

fn argument(r: &mut Random, depth: usize) -> Vec<Item> {
    match r.below(3) {
        0 if depth < 3 => vec![group(r, depth, &argument)],
        _ => vec![Item::Line(r.one(&["\"MD5\"", "\"SHA1\"", "\"SHA256\"", "\"SHA384\"", "name"]).to_string())],
    }
}

/// The names of `using` that the generated calls have.
const USING: &str = "using HA = System.Security.Cryptography.HashAlgorithm;
using CC = System.Security.Cryptography.CryptoConfig;
using C = System.Security.Cryptography;
using HM = System.Security.Cryptography.HMACMD5;";

/// A call that goes on in each part of a chain of up to twelve, and ends there
/// or after them. The last one is after `#else`: with none of them the call
/// would have no end.
fn chain(r: &mut Random) -> Vec<Item> {
    let starts = [
        "h = HashAlgorithm.Create(|",
        "h = HashAlgorithm|.Create(",
        "h = HA.Create(|",
        "h = HA|.Create(",
        "h = CC.CreateFromName(|",
        "h = C.HashAlgorithm.Create(|",
        "h = System.Security.Cryptography.HashAlgorithm.Create(|",
    ];
    let (start, before) = r.one(&starts).split_once('|').unwrap_or_default();
    let n = 4 + r.below(9);
    let (each, after) = if r.below(3) == 0 { ("", ");") } else { (");", "") };
    let parts = (0..n)
        .map(|_| vec![Item::Line(format!("{before}{}{each}", r.one(&["\"MD5\"", "\"SHA1\"", "\"SHA256\"", "\"SHA384\"", "\"SHA512\""])))])
        .collect();
    vec![Item::Line(start.to_string()), Item::If(parts, true), Item::Line(after.to_string())]
}

/// A call over several lines, with an `#if` in it or some, and others in those.
fn call(r: &mut Random, depth: usize) -> Vec<Item> {
    if r.below(8) == 0 {
        return chain(r);
    }
    let calls: [&[&str]; 8] = [
        &["h = HashAlgorithm", ".Create(", "?", ");"],
        &["h = HashAlgorithm.Create(", "?", ");"],
        &["h = MD5", ".Create", "();"],
        &["h = new", "HMACMD5(", "key", ");"],
        &["h = HA", ".Create(", "?", ");"],
        &["h = HA.Create(", "?", ");"],
        &["h = CC", ".CreateFromName(", "?", ");"],
        &["h = new", "HM(", "key", ");"],
    ];
    let lines = calls[r.below(calls.len())];
    let at = r.below(2 * lines.len());
    // Whether each place can have one, not only that.
    let more = r.below(2) == 0;
    let mut out = Vec::new();
    for (n, line) in lines.iter().enumerate() {
        match *line {
            "?" if at == n || more && r.below(2) == 0 => out.push(group(r, depth, &argument)),
            "?" => out.push(Item::Line(r.one(&["\"MD5\"", "\"SHA256\"", "name"]).to_string())),
            _ => {
                if n > 0 && (at == n || more && r.below(3) == 0) {
                    out.push(group(r, depth, &between));
                }
                out.push(Item::Line(line.to_string()));
            }
        }
    }
    out
}

fn block(r: &mut Random, depth: usize) -> Vec<Item> {
    match r.below(5) {
        0 | 1 if depth < 2 => vec![group(r, depth, &block)],
        4 => vec![Item::Line("x();".to_string())],
        _ => call(r, depth),
    }
}

/// The lines of `items`, each with the parts it stands in, and the size of each
/// `#if` with whether one of its parts is always taken.
fn write(items: &[Item], within: &[(usize, usize)], lines: &mut Vec<(String, Vec<(usize, usize)>)>, sizes: &mut Vec<(usize, bool)>) {
    // No part has the directives.
    let directive = |line: String| (line, vec![(usize::MAX, 0)]);
    for item in items {
        match item {
            Item::Line(line) => lines.push((line.clone(), within.to_vec())),
            Item::If(parts, last) => {
                let of = sizes.len();
                sizes.push((parts.len(), *last));
                for (n, part) in parts.iter().enumerate() {
                    lines.push(directive(match n {
                        0 => format!("#if A{of}"),
                        _ if *last && n + 1 == parts.len() => "#else".to_string(),
                        _ => format!("#elif A{of}_{n}"),
                    }));
                    write(part, &[within, &[(of, n)]].concat(), lines, sizes);
                }
                lines.push(directive("#endif".to_string()));
            }
        }
    }
}

/// What a scan reports: the line, and the algorithm or `?`.
fn reported(text: &str, syntax: bool) -> BTreeSet<(usize, String)> {
    let mut stats = ScanStats::default();
    let found = scan_bytes_with("A.cs", text.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, syntax, &mut stats);
    let named = found.into_iter().filter_map(|f| Some((f.location.line?, f.algorithm?.name)));
    named.chain(stats.runtime_selections.iter().map(|r| (r.line, "?".to_string()))).collect()
}

#[test]
fn what_a_combination_of_parts_has_is_reported() {
    let mut r = Random(0x9E37_79B9_7F4A_7C15);
    let (mut files, mut combinations, mut named) = (0, 0, 0);
    // Of the names, how many are only told as chosen at run time.
    let mut untold = 0;
    while files < 1_600 {
        let mut items: Vec<Item> = USING.lines().map(|line| Item::Line(line.to_string())).collect();
        items.push(Item::Line("class A { void F(string name) {".to_string()));
        items.extend(block(&mut r, 0));
        items.extend(block(&mut r, 0));
        items.push(Item::Line("} }".to_string()));
        let (mut lines, mut sizes) = (Vec::new(), Vec::new());
        write(&items, &[], &mut lines, &mut sizes);
        // How many ways there are, one more for an `#if` that can be left out.
        let ways: Vec<usize> = sizes.iter().map(|(n, last)| n + usize::from(!last)).collect();
        if sizes.is_empty() || ways.iter().product::<usize>() > 48 {
            continue;
        }
        files += 1;
        let file: String = lines.iter().map(|(line, _)| format!("{line}\n")).collect();
        let mut texts = BTreeSet::new();
        for mut n in 0..ways.iter().product() {
            let taken: Vec<usize> = ways.iter().map(|w| (n % w, n /= w).0).collect();
            let has = |parts: &[(usize, usize)]| parts.iter().all(|(of, part)| taken.get(*of) == Some(part));
            texts.insert(lines.iter().map(|(line, parts)| format!("{}\n", if has(parts) { line } else { "" })).collect::<String>());
        }
        combinations += texts.len();
        for syntax in [true, false] {
            let all = reported(&file, syntax);
            for text in &texts {
                for (line, name) in reported(text, syntax) {
                    named += usize::from(name != "?");
                    let told = all.contains(&(line, name.clone()));
                    untold += usize::from(!told);
                    let known = told || all.contains(&(line, "?".to_string()));
                    assert!(known, "syntax {syntax}: line {line} {name} is not in {all:?}\n{file}\n--- with these parts:\n{text}");
                }
            }
        }
    }
    // The generator makes what it is there for.
    assert!(combinations > 6_000 && named > 10_000, "{combinations} {named}");
    // And most of it is told by name.
    assert!(untold > 0 && untold * 20 < named, "{untold} of {named}");
}
