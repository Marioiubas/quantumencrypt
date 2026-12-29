//! What of a file is code: the file read once from its start, with what is known
//! at each place carried from line to line, or as its syntax tree says.
//!
//! The functions of [`super::lexical`] ask of one line at a time whether a place
//! is in a comment or a string, or in the text of a page around PHP. A line does
//! not always say: `<a href="<?php echo hash(` has a quotation mark of the page,
//! `/* as in src/*.php` a second sign in the comment, and `//****` one that is
//! none. [`Code`] knows, since it has read what comes before. It is the second
//! reading of each line and never the only one: what either of them finds
//! counts, so a file that this one misreads (a string that never ends) loses
//! nothing by it.

use super::lexical::{self, Joined};
use super::Lang;
use std::collections::HashSet;
use std::ops::Range;
use std::rc::Rc;

/// The most lines after its first one that a call is read over, as in
/// [`lexical::joined`].
const LINES: usize = 16;
/// How deep the code in a string of PHP is followed into strings again.
const DEPTH: usize = 16;
/// The most readings of a file with `#if`.
const READINGS: usize = 8;

/// A file with everything but its code blanked: each byte that is left is where
/// it was.
pub(super) struct Code {
    text: String,
    /// The text with its strings blanked too: the brackets in it are of the code.
    shape: Vec<u8>,
    /// What was blanked, in order and apart from each other.
    gaps: Vec<Range<usize>>,
    /// Its strings, in order.
    strings: Vec<Range<usize>>,
    /// What this reading leaves out from one directive to another, with the
    /// directives, in order, each with the number of its lines.
    left_out: Vec<(Range<usize>, usize)>,
    /// Where a part starts that no reading takes, and that has code in it, in
    /// order: there are more of them than [`READINGS`] can take.
    middles: Vec<usize>,
    /// Which combinations of parts the readings of the file have.
    combinations: Rc<Combinations>,
}

impl Code {
    /// Reads `text`, or takes what `syntax` says of it: `None` if that has no
    /// comment.
    pub(super) fn read(lang: Lang, text: &str, syntax: Option<&crate::ast::Analysis>) -> Option<Code> {
        let texts = match syntax {
            Some(a) => Some(a.texts()).filter(|t| t.iter().any(|(_, comment)| *comment))?,
            None if lang == Lang::Php => php(text.as_bytes()),
            None => lexical::texts(lang, text),
        };
        Code::without(lang, text, &texts)
    }

    /// Readings of a file of C# with `#if`, in which each part between two
    /// directives is read from its start: what a part leaves open (`@"`, `/*`) is
    /// closed where it ends, since a directive is none in a string or a comment.
    /// An `#if` without its `#endif` is not taken for a directive: it stands in a
    /// comment.
    ///
    /// Each is what the compiler reads for some choice of the parts that exclude
    /// each other, so a call around them is read as it does. Up to [`READINGS`]
    /// of them take each part once with all that it stands in, leave each `#if`
    /// without `#else` out once where what it stands in is taken, and then take
    /// the parts of two `#if` after each other in one statement in each
    /// combination. Of other parts not every combination is read:
    /// [`Code::skips_in`] says for which call.
    /// Empty for another file.
    pub(super) fn branches(lang: Lang, text: &str) -> Vec<Code> {
        if lang != Lang::CSharp || !text.contains('#') {
            return Vec::new();
        }
        // Where each `#if` stands that is not closed.
        let mut open: Vec<usize> = Vec::new();
        let mut at = 0;
        for line in text.split_inclusive('\n') {
            match directive(line) {
                Some("if") => open.push(at),
                Some("endif") => drop(open.pop()),
                _ => {}
            }
            at += line.len();
        }
        let open: HashSet<usize> = open.into_iter().collect();
        // The parts, each with the choices around it: which `#if`, and the
        // number of the branch. The directives are parts that no reading takes.
        let mut parts: Vec<(Range<usize>, Option<usize>)> = Vec::new();
        // Each branch: the one around its `#if`, that `#if`, and its number.
        let mut branches: Vec<(Option<usize>, usize, usize)> = Vec::new();
        let mut ifs: Vec<If> = Vec::new();
        let mut now: Option<usize> = None;
        let (mut from, mut end) = (0, 0);
        for line in text.split_inclusive('\n') {
            let start = end;
            end += line.len();
            let Some(word) = directive(line).filter(|_| !open.contains(&start)) else { continue };
            parts.push((from..start, now));
            parts.push((start..end, Some(usize::MAX)));
            from = end;
            now = match (word, now) {
                ("if", _) => {
                    branches.push((now, ifs.len(), 0));
                    ifs.push(If { around: now, size: 1, at: start..start, ..If::default() });
                    Some(branches.len() - 1)
                }
                ("endif", Some(n)) => {
                    let (around, of, _) = branches[n];
                    ifs[of].at.end = end;
                    around
                }
                (_, Some(n)) => {
                    let (around, of, _) = branches[n];
                    branches.push((around, of, ifs[of].size));
                    ifs[of].size += 1;
                    ifs[of].closed |= word == "else";
                    Some(branches.len() - 1)
                }
                // Without its `#if`.
                (_, None) => None,
            };
        }
        if parts.is_empty() {
            return Vec::new();
        }
        parts.push((from..text.len(), now));
        let mut texts = Vec::new();
        for (r, _) in parts.iter().filter(|(r, n)| *n != Some(usize::MAX) && !r.is_empty()) {
            texts.extend(lexical::texts(lang, &text[r.clone()]).into_iter().map(|(t, c)| (t.start + r.start..t.end + r.start, c)));
        }
        let Some(code) = Code::without(lang, text, &texts) else { return Vec::new() };
        let has_code = |r: &Range<usize>| code.text[r.clone()].lines().any(|l| !matches!(l.trim_start().bytes().next(), None | Some(b'#')));
        let mut content = vec![false; branches.len()];
        // Whether a statement goes on after a part.
        let mut goes_on = vec![true; branches.len()];
        for (r, n) in parts.iter().filter(|(r, _)| has_code(r)) {
            if let Some(n) = n.filter(|n| *n < branches.len()) {
                content[n] = true;
                goes_on[n] = !code.text[r.clone()].trim_end().ends_with([';', '{', '}']);
            }
        }
        let own = content.clone();
        for (n, (around, _, _)) in branches.iter().enumerate().rev() {
            if let Some(around) = around.filter(|_| content[n]) {
                content[around] = true;
            }
        }
        pair(&branches, &mut ifs, &content, &goes_on, &code.shape);
        let ranges: Vec<(Range<usize>, bool)> = ifs.iter().map(|i| (i.at.clone(), i.closed)).collect();
        let readings = choices(&branches, ifs, &own, &content);
        let unread = |n: usize| n < branches.len() && !readings.iter().any(|taken| taken[n]);
        let middles: Vec<usize> = parts.iter().filter(|(r, n)| n.is_some_and(unread) && has_code(r)).map(|(r, _)| r.start).collect();
        let combinations = Rc::new(Combinations::of(&parts, &branches, &ranges, &own, &readings));
        let reading = |taken: &Vec<bool>| {
            let out = |n: &Option<usize>| n.is_some_and(|n| !taken.get(n).is_some_and(|t| *t));
            let mut all: Vec<(Range<usize>, bool)> = Vec::with_capacity(texts.len() + parts.len());
            let mut inner = texts.iter().peekable();
            let mut without: Vec<(Range<usize>, usize)> = Vec::new();
            for (r, n) in &parts {
                let left_out = out(n);
                if left_out && !r.is_empty() {
                    all.push((r.clone(), true));
                    let lines = text[r.clone()].matches('\n').count();
                    match without.last_mut().filter(|(before, _)| before.end == r.start) {
                        Some((before, n)) => (before.end, *n) = (r.end, *n + lines),
                        None => without.push((r.clone(), lines)),
                    }
                }
                while let Some(t) = inner.next_if(|(t, _)| t.start < r.end) {
                    if !left_out {
                        all.push(t.clone());
                    }
                }
            }
            Some(Code {
                left_out: without,
                middles: middles.clone(),
                combinations: Rc::clone(&combinations),
                ..Code::without(lang, text, &all)?
            })
        };
        readings.iter().filter_map(reading).collect()
    }

    /// `text` with its strings and comments as `texts` has them.
    fn without(lang: Lang, text: &str, texts: &[(Range<usize>, bool)]) -> Option<Code> {
        let mut gaps: Vec<Range<usize>> = Vec::new();
        let mut out = text.as_bytes().to_vec();
        for (r, _) in texts.iter().filter(|(r, comment)| *comment && !r.is_empty()) {
            let mut r = r.clone();
            // The end of the code of PHP ends its statement.
            if lang == Lang::Php && out[r.clone()].starts_with(b"?>") {
                out[r.start] = b';';
                r.start += 1;
            }
            match gaps.last_mut().filter(|last| r.start <= last.end) {
                Some(last) => last.end = last.end.max(r.end),
                None => gaps.push(r),
            }
        }
        let fill = |out: &mut Vec<u8>, r: &Range<usize>, with: u8| {
            out[r.clone()].iter_mut().filter(|c| **c != b'\n').for_each(|c| *c = with);
        };
        for r in &gaps {
            fill(&mut out, r, b' ');
        }
        let mut shape = out.clone();
        for (r, _) in texts.iter().filter(|(_, comment)| !comment) {
            fill(&mut shape, r, b'_');
        }
        // Whole characters were blanked.
        let strings = texts.iter().filter(|(_, comment)| !comment).map(|(r, _)| r.clone()).collect();
        Some(Code {
            text: String::from_utf8(out).ok()?,
            shape,
            gaps,
            strings,
            left_out: Vec::new(),
            middles: Vec::new(),
            combinations: Rc::default(),
        })
    }

    /// The file as this reading has it.
    pub(super) fn text(&self) -> &str {
        &self.text
    }

    /// Whether a part that no reading takes starts in `r`, or the parts in it are
    /// not read in each combination: what a call from the one end to the other
    /// holds is then not all read. A part before the next code counts too, since
    /// the argument can go on in it.
    pub(super) fn skips_in(&self, r: Range<usize>) -> bool {
        let rest = self.text.as_bytes().get(r.end + 1..).unwrap_or_default();
        let r = r.start..r.end + 1 + rest.iter().take_while(|c| c.is_ascii_whitespace()).count();
        self.middles.get(self.middles.partition_point(|m| *m < r.start)).is_some_and(|m| *m < r.end) || self.combinations.lack(&r)
    }

    /// Where the string starts that byte `at` of the file is in.
    pub(super) fn string_at(&self, at: usize) -> Option<usize> {
        let i = self.strings.partition_point(|r| r.end <= at);
        self.strings.get(i).map(|r| r.start).filter(|start| *start <= at)
    }

    /// The code of the line at `line`, in its place in the line.
    pub(super) fn line(&self, lang: Lang, line: Range<usize>) -> &str {
        let code = self.text.get(line).unwrap_or_default().trim_end();
        if lexical::is_label(lang, code.trim_start()) {
            return "";
        }
        code
    }

    /// The pieces of code in the line `r`, without what is between them.
    fn pieces(&self, r: &Range<usize>) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        let mut from = r.start;
        let first = self.gaps.partition_point(|g| g.end <= r.start);
        let gaps = self.gaps[first..].iter().take_while(|g| g.start < r.end).cloned();
        for g in gaps.chain(std::iter::once(r.end..r.end)) {
            let piece = &self.text[from..g.start.max(from)];
            let start = from + (piece.len() - piece.trim_start().len());
            let end = from + piece.trim_end().len();
            if start < end {
                out.push(start..end);
            }
            from = g.end.min(r.end).max(from);
        }
        out
    }

    /// The line that starts at `start` and the ones that a call goes on over, as
    /// [`lexical::joined`] gives them. There can be comments and blank lines
    /// between them. A call that starts on a line before [`Joined::next`] is read
    /// over at least [`LINES`] lines, or [`super::MAX_LINE`] bytes.
    pub(super) fn joined(&self, lang: Lang, start: usize) -> Option<Joined> {
        let b = self.text.as_bytes();
        let line_at = |from: usize| {
            let end = b[from..].iter().position(|c| *c == b'\n').map_or(b.len(), |n| from + n);
            from..end
        };
        let depth_after = |r: &Range<usize>, open: usize| {
            self.shape[r.clone()].iter().fold(open, |open, c| match c {
                b'(' => open + 1,
                b')' => open.saturating_sub(1),
                _ => open,
            })
        };
        let first = line_at(start);
        let mut out = Joined::default();
        self.add(&mut out, start, 0, &first, false);
        if out.text.is_empty() {
            return None;
        }
        let mut open = depth_after(&first, 0);
        let (mut at, mut before) = (first.end + 1, first.clone());
        let mut next = None;
        // The line, and how many were read: what is left out does not count.
        let (mut n, mut read) = (0, 0);
        while read < 2 * LINES && at < b.len() {
            let part = self.left_out.partition_point(|(r, _)| r.start < at);
            if let Some((r, lines)) = self.left_out.get(part).filter(|(r, _)| r.start == at) {
                at = r.end;
                n += lines;
                continue;
            }
            read += 1;
            n += 1;
            let line = line_at(at);
            let code = self.text[line.clone()].trim();
            // Nothing, or a comment, or a line of the preprocessor in the arguments.
            if code.is_empty() || lang == Lang::C && code.starts_with('#') && (open > 0 || conditional(code)) {
                at = line.end + 1;
                continue;
            }
            // The code before ends in a string: a `new` there is none.
            let text = || self.string_at(before.start + self.text[before.clone()].trim_end().len().saturating_sub(1)).is_some();
            if !(open > 0 || lexical::wraps(&out.text, code, text)) {
                break;
            }
            let size = out.text.len() + code.len() + 1;
            if read > LINES || size > super::MAX_LINE {
                next.get_or_insert(n);
            }
            if size > 2 * super::MAX_LINE {
                break;
            }
            let (one, two) = (&self.text[before.clone()], &self.text[line.clone()]);
            let spliced = lexical::spliced(lang, &out.text, one, two);
            self.add(&mut out, start, n, &line, spliced);
            open = depth_after(&line, open);
            out.next = n;
            (at, before) = (line.end + 1, line);
        }
        // Not the first line again.
        out.next = next.unwrap_or(out.next).max(1);
        out.spans_lines().then_some(out)
    }

    /// Adds the code of the line `r`, the `n`th after the first one, to `out`.
    fn add(&self, out: &mut Joined, start: usize, n: usize, r: &Range<usize>, spliced: bool) {
        for (i, piece) in self.pieces(r).into_iter().enumerate() {
            let code = &self.text[piece.clone()];
            // The backslash that continues the line.
            let code =
                if piece.end == r.start + self.text[r.clone()].trim_end().len() { code.trim_end_matches('\\').trim_end() } else { code };
            let space = !out.text.is_empty() && (i > 0 || lexical::runs_together(&out.text, code) && !spliced);
            out.push(code, piece.start - start, n, space);
        }
    }
}

/// An `#if` with its `#elif` and `#else`.
#[derive(Default)]
struct If {
    /// The branch it stands in.
    around: Option<usize>,
    /// How many branches it has, and whether one is always taken.
    size: usize,
    closed: bool,
    at: Range<usize>,
    /// The `#if` before it in the same statement, and what of the two is still
    /// to be read together: a branch, or `None` for one without code.
    before: Option<usize>,
    pairs: Vec<(Option<usize>, Option<usize>)>,
}

/// The most `#if`s around the start of a call that are looked at; one with more
/// counts as not all read.
const LEVELS: usize = 64;

/// Which combinations of the parts of a file its readings have.
#[derive(Default)]
struct Combinations {
    /// Where each part of the file starts, and the branch that it is in.
    parts: Vec<(usize, Option<usize>)>,
    /// Where each branch ends, where its `#if` does, and the branch around that.
    branches: Vec<(usize, usize, Option<usize>)>,
    /// The `#if`s that make a difference, in order, each with the number of
    /// texts that it can stand for, up to one more than [`READINGS`].
    ifs: Vec<(Range<usize>, usize)>,
    /// The branches that each reading takes; and where those of them start that
    /// have code of their own, in order.
    readings: Vec<(Vec<bool>, Vec<usize>)>,
}

impl Combinations {
    /// `ifs` has where each `#if` is, and whether one of its branches is always
    /// taken; the others are as [`choices`] and [`Code::branches`] have them.
    fn of(
        parts: &[(Range<usize>, Option<usize>)],
        branches: &[(Option<usize>, usize, usize)],
        ifs: &[(Range<usize>, bool)],
        own: &[bool],
        readings: &[Vec<bool>],
    ) -> Combinations {
        let most = READINGS + 1;
        // For each `#if`, and for what is in each branch: how many texts it can
        // stand for that are not empty, and whether it can be empty.
        let mut of_if: Vec<(usize, bool)> = ifs.iter().map(|(_, closed)| (0, !closed)).collect();
        let mut inside = vec![(0, true); branches.len()];
        // An `#if` in a branch comes after it, so it is complete before that.
        let mut left: Vec<usize> = vec![0; ifs.len()];
        branches.iter().for_each(|(_, of, _)| left[*of] += 1);
        for (n, (around, of, _)) in branches.iter().enumerate().rev() {
            let (some, empty) = inside[n];
            let (all, none) = &mut of_if[*of];
            *all = (*all + some + usize::from(own[n] && empty)).min(most);
            *none |= empty && !own[n];
            left[*of] -= 1;
            if let Some(around) = around.filter(|_| left[*of] == 0) {
                let (all, none) = of_if[*of];
                let (some, empty) = inside[around];
                let both = (some + usize::from(empty)) * (all + usize::from(none));
                inside[around] = ((both - usize::from(empty && none)).min(most), empty && none);
            }
        }
        let mut starts = vec![None; branches.len()];
        let mut ends: Vec<(usize, usize, Option<usize>)> = branches.iter().map(|(around, of, _)| (0, ifs[*of].0.end, *around)).collect();
        for (r, n) in parts {
            if let Some(start) = n.and_then(|n| starts.get_mut(n)) {
                start.get_or_insert(r.start);
            }
            if let Some(end) = n.and_then(|n| ends.get_mut(n)) {
                end.0 = r.end;
            }
        }
        Combinations {
            parts: parts.iter().map(|(r, n)| (r.start, *n)).collect(),
            branches: ends,
            ifs: ifs
                .iter()
                .zip(of_if)
                .map(|((r, _), (all, none))| (r.clone(), (all + usize::from(none)).min(most)))
                .filter(|(_, n)| *n > 1)
                .collect(),
            readings: readings
                .iter()
                .map(|taken| (taken.clone(), (0..starts.len()).filter(|n| taken[*n] && own[*n]).filter_map(|n| starts[n]).collect()))
                .collect(),
        }
    }

    /// Whether a combination of the parts that start in `r` is in no reading, of
    /// those that have the start of `r`. An `#if` that starts in `r` counts whole.
    fn lack(&self, r: &Range<usize>) -> bool {
        let around = self.parts.partition_point(|(start, _)| *start <= r.start).checked_sub(1).and_then(|n| self.parts[n].1);
        let around = around.filter(|n| *n < self.branches.len());
        let (mut all, mut at, mut inside, mut left) = (1, r.start, around, 0);
        while at < r.end {
            let next = self.ifs.get(self.ifs.partition_point(|(i, _)| i.start < at)).filter(|(i, _)| i.start < r.end);
            // The other parts of what the start is in are none of its text.
            if let Some((end, whole, outer)) = inside.map(|n| self.branches[n]).filter(|b| next.is_none_or(|(i, _)| i.start >= b.0)) {
                left += 1;
                if left > LEVELS {
                    return true;
                }
                (at, inside) = (if end < r.end { whole } else { r.end }, outer);
                continue;
            }
            // What is in an `#if` is counted with it.
            let Some((i, texts)) = next else { break };
            all *= texts;
            if all > READINGS {
                return true;
            }
            at = i.end.max(at + 1);
        }
        if all == 1 {
            return false;
        }
        // Few: each has code, and few texts are left that these can make.
        let has = |starts: &Vec<usize>| starts.partition_point(|n| *n < r.start)..starts.partition_point(|n| *n < at.max(r.end));
        let taken = |taken: &[bool]| around.is_none_or(|n| taken[n]);
        let mut read: Vec<&[usize]> = self.readings.iter().filter(|(all, _)| taken(all)).map(|(_, starts)| &starts[has(starts)]).collect();
        read.sort_unstable();
        read.dedup();
        read.len() < all
    }
}

/// The most pairs of parts of two `#if` that are looked at.
const PAIRS: usize = 64;

/// Fills in which `#if` stand after each other in a statement.
fn pair(branches: &[(Option<usize>, usize, usize)], ifs: &mut [If], content: &[bool], goes_on: &[bool], shape: &[u8]) {
    // What each can have, and whether a statement goes on after it.
    let mut has: Vec<(Vec<Option<usize>>, bool)> = ifs.iter().map(|i| (if i.closed { vec![] } else { vec![None] }, false)).collect();
    // Whether that is already nothing: there can be many parts without code.
    let mut nothing: Vec<bool> = ifs.iter().map(|i| !i.closed).collect();
    for (n, (_, of, _)) in branches.iter().enumerate() {
        let (has, open) = &mut has[*of];
        if content[n] {
            has.push(Some(n));
        } else if !std::mem::replace(&mut nothing[*of], true) {
            has.push(None);
        }
        *open |= content[n] && goes_on[n];
    }
    // The last one in each branch, and outside of all.
    let mut last: Vec<Option<usize>> = vec![None; branches.len() + 1];
    for n in 0..ifs.len() {
        if has[n].0.len() < 2 {
            continue;
        }
        let Some(before) = last[ifs[n].around.map_or(0, |a| a + 1)].replace(n) else { continue };
        let between = ifs[before].at.end..ifs[n].at.start;
        if has[before].1 && has[before].0.len() * has[n].0.len() <= PAIRS && !shape[between].contains(&b';') {
            ifs[n].before = Some(before);
            ifs[n].pairs = has[before].0.iter().flat_map(|a| has[n].0.iter().map(|b| (*a, *b))).collect();
        }
    }
}

/// Which branches each reading of a file with `#if` takes. A branch is the one
/// around its `#if`, that `#if` and its number in it, and stands before those in
/// it; `own` says which have code, `content` also those with some in an `#if` in
/// them.
fn choices(branches: &[(Option<usize>, usize, usize)], mut ifs: Vec<If>, own: &[bool], content: &[bool]) -> Vec<Vec<bool>> {
    let last = |of: usize, number: usize| number == ifs[of].size - 1;
    let need = |of: usize| ifs[of].closed || ifs[of].size > 1;
    // The branches that `choose` takes, of those in one that is taken.
    let taken = |choose: &dyn Fn(usize, usize) -> bool| {
        let mut taken: Vec<bool> = Vec::with_capacity(branches.len());
        for (around, of, number) in branches {
            taken.push(around.is_none_or(|a| taken[a]) && choose(*of, *number));
        }
        taken
    };
    // The first of each and the last of each; both without the `#if`s that are
    // alone (`#if TRACE`), and the last without all that need not be taken.
    let mut readings = vec![taken(&|_, number| number == 0)];
    for reading in [
        taken(&last),
        taken(&|of, number| number == 0 && need(of)),
        taken(&|of, number| last(of, number) && need(of)),
        taken(&|of, number| last(of, number) && ifs[of].closed),
    ] {
        if !readings.contains(&reading) {
            readings.push(reading);
        }
    }
    // Which branches are still to be read. One without code is what is left
    // where nothing is taken: one of them is read where one is always taken.
    let mut wanted = content.to_vec();
    let mut nothing: Vec<Option<usize>> = vec![None; ifs.len()];
    let mut of_if: Vec<Vec<usize>> = vec![Vec::new(); ifs.len()];
    // Which `#if`s are still to be left out: of those with code.
    let mut out = vec![false; ifs.len()];
    for (n, (_, of, _)) in branches.iter().enumerate() {
        of_if[*of].push(n);
        out[*of] |= content[n] && !ifs[*of].closed;
    }
    for (n, (_, of, _)) in branches.iter().enumerate().filter(|(n, _)| !content[*n]) {
        if ifs[*of].closed && nothing[*of].is_none() {
            nothing[*of] = Some(n);
            wanted[n] = of_if[*of].iter().any(|n| content[*n]);
        }
    }
    let mut after: Vec<Option<usize>> = vec![None; ifs.len()];
    for (n, i) in ifs.iter().enumerate() {
        if let Some(before) = i.before {
            after[before] = Some(n);
        }
    }
    let mut read = 0;
    loop {
        for reading in &readings[read..] {
            let mut any = vec![None; ifs.len()];
            for (n, (_, of, _)) in branches.iter().enumerate().filter(|(n, _)| reading[*n]) {
                wanted[n] = false;
                any[*of] = Some(n);
            }
            // Those of which some code is read.
            let mut some = own.to_vec();
            for (n, (around, _, _)) in branches.iter().enumerate().rev() {
                if let Some(around) = around.filter(|_| reading[n] && some[n]) {
                    some[around] = true;
                }
            }
            let choice = |of: usize| any[of].filter(|n| content[*n]);
            let whole = |of: usize| choice(of).is_none_or(|n| some[n]);
            for (of, i) in ifs.iter_mut().enumerate().filter(|(_, i)| i.around.is_none_or(|a| reading[a])) {
                out[of] &= any[of].is_some();
                if let Some(before) = i.before.filter(|before| whole(*before) && whole(of)) {
                    i.pairs.retain(|pair| *pair != (choice(before), choice(of)));
                }
            }
        }
        read = readings.len();
        // Whether there is something to be read in each branch, or in it.
        let mut inside = wanted.clone();
        let mut more = false;
        for (_, i) in ifs.iter().enumerate().filter(|(of, i)| out[*of] || !i.pairs.is_empty()) {
            match i.around {
                Some(a) => inside[a] = true,
                None => more = true,
            }
        }
        for (n, (around, _, _)) in branches.iter().enumerate().rev() {
            if let Some(a) = around.filter(|_| inside[n]) {
                inside[a] = true;
            }
        }
        if read >= READINGS || !(more || inside.contains(&true)) {
            return readings;
        }
        let mut reading = vec![false; branches.len()];
        let mut chosen: Vec<Option<usize>> = vec![None; ifs.len()];
        for (of, i) in ifs.iter().enumerate() {
            if !i.around.is_none_or(|a| reading[a]) {
                continue;
            }
            let with_before = || i.pairs.iter().find(|(a, _)| i.before.is_some_and(|b| chosen[b] == *a)).map(|(_, b)| *b);
            let for_after = || after[of].and_then(|n| ifs[n].pairs.first()).map(|(a, _)| *a);
            // Where nothing is left to be read, the last with code in a part of
            // another, and else what is left out, or the last: with a part that
            // is not the first, an `#if` with the condition of the first is not
            // taken.
            let choice = match of_if[of].iter().find(|n| inside[**n]) {
                Some(n) => Some(*n),
                None if out[of] => None,
                None => match with_before().or_else(for_after) {
                    Some(choice) => choice.or(nothing[of]),
                    None => {
                        let inner = of_if[of].iter().rev().find(|n| i.around.is_some() && content[**n]);
                        inner.or(of_if[of].last().filter(|_| i.closed)).copied()
                    }
                },
            };
            if let Some(n) = choice {
                reading[n] = true;
            }
            chosen[of] = choice.filter(|n| content[*n]);
        }
        readings.push(reading);
    }
}

/// The word of a line of C# that chooses what is compiled: `#if`, `#elif`,
/// `#else` or `#endif`.
fn directive(line: &str) -> Option<&str> {
    let rest = line.trim_start_matches('\u{feff}').trim_start().strip_prefix('#')?.trim_start();
    let word = &rest[..rest.bytes().take_while(u8::is_ascii_alphabetic).count()];
    matches!(word, "if" | "elif" | "else" | "endif").then_some(word)
}

/// Whether `line` is one of the preprocessor of C that chooses what is compiled:
/// it can stand in the middle of a call.
fn conditional(line: &str) -> bool {
    ["if", "el", "endif"].iter().any(|w| line[1..].trim_start().starts_with(w))
}

/// The strings of a file of PHP and what in it is no code (comments, and the text
/// of the page around the code, with the tags), in order, and whether each is the
/// latter.
///
/// A file that has no tag, or `?>` first, is code from its start: a piece of one.
fn php(b: &[u8]) -> Vec<(Range<usize>, bool)> {
    let mut out = Vec::new();
    let first = b.windows(2).find(|w| matches!(*w, b"<?" | b"?>"));
    let mut i = 0;
    if first == Some(b"<?") {
        i = page(b, 0, &mut out);
    }
    while i < b.len() {
        i = php_code(b, i, None, 0, &mut out);
        if i < b.len() {
            i = page(b, i, &mut out);
        }
    }
    out.sort_by_key(|(r, _)| (r.start, r.end));
    out
}

/// The length of the tag at `i` that opens code. `<?xml` opens none.
fn opens(b: &[u8], i: usize) -> Option<usize> {
    let rest = b[i..].strip_prefix(b"<?")?;
    let word = |w: &[u8]| rest.get(..w.len()).is_some_and(|r| r.eq_ignore_ascii_case(w));
    match rest {
        _ if word(b"xml") => None,
        _ if word(b"php") => Some(5),
        [b'=', ..] => Some(3),
        _ => Some(2),
    }
}

/// The text of the page from `from` on, with the tag that ends it. Returns where
/// the code starts.
fn page(b: &[u8], from: usize, out: &mut Vec<(Range<usize>, bool)>) -> usize {
    let end = (from..b.len()).find_map(|i| opens(b, i).map(|n| i + n)).unwrap_or(b.len());
    out.push((from..end, true));
    end
}

/// Reads the code from `i` on up to the `?>` that ends it or, in a string that
/// has code in it, up to its `}` (`until`). Returns where that is, or the end of
/// the file.
fn php_code(b: &[u8], mut i: usize, until: Option<u8>, depth: usize, out: &mut Vec<(Range<usize>, bool)>) -> usize {
    let mut open = 0usize;
    let find = |from: usize, what: &[u8]| b.get(from..).and_then(|r| r.windows(what.len()).position(|w| w == what)).map(|n| from + n);
    while i < b.len() {
        let from = i;
        match &b[i..] {
            [b'?', b'>', ..] if until.is_none() => return i,
            [b'/', b'/', ..] | [b'#', ..] if !b[i..].starts_with(b"#[") => {
                i = (i..b.len()).find(|n| matches!(b[*n], b'\r' | b'\n') || b[*n..].starts_with(b"?>")).unwrap_or(b.len());
                out.push((from..i, true));
            }
            [b'/', b'*', ..] => {
                i = find(i + 2, b"*/").map_or(b.len(), |n| n + 2);
                out.push((from..i, true));
            }
            [q @ (b'\'' | b'"' | b'`'), ..] => {
                i = php_string(b, i + 1, *q, depth, out);
                out.push((from..i, false));
            }
            [b'<', b'<', b'<', ..] => match heredoc(b, i) {
                Some(end) => {
                    i = end;
                    out.push((from..i, false));
                }
                // Two at a time: `<<` is a sign of its own.
                None => i += 2,
            },
            [b'{', ..] if until.is_some() => {
                open += 1;
                i += 1;
            }
            [c, ..] if until == Some(*c) => {
                if open == 0 {
                    return i;
                }
                open -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    b.len()
}

/// The end of the string whose text starts at `i`, with its quote `q`. In all but
/// `'` there can be code, with strings of its own: `"{$a["key"]}"`.
fn php_string(b: &[u8], mut i: usize, q: u8, depth: usize, out: &mut Vec<(Range<usize>, bool)>) -> usize {
    while i < b.len() {
        match &b[i..] {
            [b'\\', ..] => i += 2,
            [c, ..] if *c == q => return i + 1,
            [b'{', b'$', ..] | [b'$', b'{', ..] if q != b'\'' && depth < DEPTH => i = php_code(b, i + 2, Some(b'}'), depth + 1, out) + 1,
            _ => i += 1,
        }
    }
    b.len()
}

/// The end of the text `<<<LABEL` … `LABEL` that starts at `i`, or `None` if it
/// is none. One that does not end goes up to the end of the file.
fn heredoc(b: &[u8], i: usize) -> Option<usize> {
    let ident = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_' || *c >= 0x80;
    let rest = &b[i + 3..];
    let rest = &rest[rest.iter().take_while(|c| matches!(c, b' ' | b'\t')).count()..];
    let quote = rest.first().filter(|c| matches!(c, b'\'' | b'"'));
    let rest = &rest[usize::from(quote.is_some())..];
    let label = &rest[..rest.iter().take_while(|c| ident(c)).count()];
    let rest = &rest[label.len()..];
    if label.is_empty() || label[0].is_ascii_digit() || quote.is_some() && rest.first() != quote {
        return None;
    }
    let rest = &rest[usize::from(quote.is_some())..];
    if !(rest.starts_with(b"\n") || rest.starts_with(b"\r\n")) {
        return None;
    }
    let mut at = b.len() - rest.len();
    while let Some(line) = b[at..].iter().position(|c| *c == b'\n').map(|n| at + n + 1) {
        let start = line + b[line..].iter().take_while(|c| matches!(c, b' ' | b'\t')).count();
        if b[start..].starts_with(label) && !b.get(start + label.len()).is_some_and(ident) {
            return Some(start + label.len());
        }
        at = line;
    }
    Some(b.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The code of `text`, and its brackets.
    fn code(lang: Lang, text: &str) -> (String, usize) {
        let c = Code::read(lang, text, None).expect("reads");
        assert_eq!((c.text.len(), c.shape.len()), (text.len(), text.len()));
        let words: Vec<&str> = c.text.split_whitespace().collect();
        (words.join(" "), c.shape.iter().filter(|c| **c == b'(').count())
    }

    #[test]
    fn the_code_of_a_page_is_what_php_reads_as_code() {
        for (text, want, brackets) in [
            ("a <?php f(1); ?> b (<?= g(2) ?>", "f(1); ; g(2) ;", 2),
            ("<?xml version='1.0'?><?php f();", "f();", 1),
            ("<?php /* ?> ( */ f(); # ?> (\n(<? g();", "f(); ; g();", 2),
            ("<?php #[A(1)]\nf();", "#[A(1)] f();", 2),
            ("<?php $a = 'it\\'s ?> ('; f(); // x\n g();", "$a = 'it\\'s ?> ('; f(); g();", 2),
            ("<?php \"{$a[\"b\"]} // (\" . f() /* \" */;", "\"{$a[\"b\"]} // (\" . f() ;", 1),
            ("<?php $a = <<<'X'\n // ( X\n  X . f() // y", "$a = <<<'X' // ( X X . f()", 1),
            ("<?php $a << 3; $b <<< 4; f(); // z", "$a << 3; $b <<< 4; f();", 1),
            // A piece of a file, without a tag.
            ("f(); // it's\ng();", "f(); g();", 2),
            ("f(); ?> it's (", "f(); ;", 1),
            // What never ends goes up to the end.
            ("<?php f(); // a\n'( // b", "f(); '( // b", 1),
            ("<?php f(); /* (", "f();", 1),
        ] {
            assert_eq!(code(Lang::Php, text), (want.to_string(), brackets), "{text}");
        }
        assert_eq!(code(Lang::Php, "f(1);"), ("f(1);".to_string(), 1));
        assert_eq!(code(Lang::C, "f(\"//\");"), ("f(\"//\");".to_string(), 1));
        assert_eq!(code(Lang::C, "a /* /* ( */ (b, '\"', \"/*\") // ("), ("a (b, '\"', \"/*\")".to_string(), 1));
        assert_eq!(code(Lang::Ruby, "a(/'/) # (\nb('#(')"), ("a(/'/) b('#(')".to_string(), 2));
    }

    #[test]
    fn deep_and_broken_strings_are_read_in_linear_time() {
        let started = std::time::Instant::now();
        for part in ["\"{$a[", "\"", "'", "<<<A\n", "<<<A\nA\n", "<?", "?>", "/*", "//", "\"${", "{$", "`{$\"", "\\"] {
            for lang in [Lang::Php, Lang::C, Lang::Js, Lang::Ruby] {
                let text = format!("<?php // a\n{}", part.repeat(1_000_000 / part.len()));
                if let Some(c) = Code::read(lang, &text, None) {
                    assert_eq!(c.text.len(), text.len());
                }
            }
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(60), "{:?}", started.elapsed());
    }
}
