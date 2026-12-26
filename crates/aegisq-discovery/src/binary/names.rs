//! What a file's name decides, for the hard links of a tar.
//!
//! A hard link gives a member a second name. Its content is read once, under
//! the name that comes first; where the second leads to other rules
//! (`store/3f/9a...` and `src/sign.py`), those must read it too. Nothing here
//! says what the rules are: each one's own test of a name is asked, so that a
//! rule cannot come to know a name that this comparison does not.
//!
//! Which file a link is to is what an extractor would make of it: the file that
//! has the target's name when the link is met, in its own layer or below. Where
//! that hangs on a symbolic link on the way, on `..` or on a file that is
//! nowhere, the link is counted, unless its name leads to no other rules.

use super::{jar, oci};
use crate::{ai, deps, kms, protocols, source};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::Bound;
use std::rc::Rc;

/// Everything that the rules for files take from the name of one. Two names
/// with the same are read alike.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct NameRules {
    /// The extension, if some rule knows it; `None` for one that none knows.
    /// Without an extension a script's `#!` line decides. Like `name`, a long
    /// one is here by its hash ([`short`]).
    ext: Option<String>,
    /// The whole name (lower case) of a dependency manifest, and of a file
    /// that is a client's own MCP configuration.
    name: Option<String>,
    /// One bit for each other question.
    flags: u16,
}

/// `text`, or its hash where it is long: `requirements-<60,000 letters>.txt` is
/// a manifest, and its rules are compared and kept for each file that a link of
/// that name may be to.
fn short(text: String) -> String {
    match text.len() {
        0..=64 => text,
        _ => super::digest::hex("sha256", text.as_bytes()).unwrap_or(text),
    }
}

impl NameRules {
    /// The rules for the file `path`, a path in an archive.
    pub(super) fn of(path: &str) -> NameRules {
        let file = path.rsplit(['/', '\\', '!']).next().unwrap_or_default();
        let ext = file.rsplit_once('.').filter(|(stem, _)| !stem.is_empty()).map(|(_, ext)| ext.to_ascii_lowercase());
        let known = |ext: &String| {
            source::Lang::from_extension(ext).is_some()
                || crate::unsupported_language(ext).is_some()
                || crate::is_key_file(Some(ext))
                || ["hcl", "ipynb", "json", "jsonc", "jsonl", "ndjson"].contains(&ext.as_str())
                || ai::endpoint::is_config(file, Some(ext))
        };
        let dialect = protocols::dialect_for_path(path, ext.as_deref());
        let state = kms::terraform::is_state_file(file);
        let flags = [
            crate::is_ssh_key_file(file),
            state,
            kms::terraform::is_source(file),
            // `.tf.json`, and files that change what others say.
            kms::terraform::is_source(file) && file.to_ascii_lowercase().ends_with(".json"),
            kms::terraform::is_source(file) && file.to_ascii_lowercase().contains("override.t"),
            kms::terraform::unread_input(file).is_some(),
            dialect == Some(protocols::Dialect::Ssh),
            dialect == Some(protocols::Dialect::Tls),
            ai::credentials::is_dotenv(file),
        ];
        let named = deps::dependencies(file, path, "").is_some() || ai::mcp::goes_by_name(file, path);
        NameRules {
            ext: match &ext {
                None => Some(String::new()),
                Some(ext) => Some(ext.clone()).filter(known).map(short),
            },
            name: named.then(|| short(file.to_ascii_lowercase())),
            flags: flags.iter().enumerate().fold(0, |all, (i, &on)| all | u16::from(on) << i),
        }
    }
}

/// Whether the first bytes of `bytes` say what they are, so that no name does.
pub(super) fn goes_by_content(bytes: &[u8]) -> bool {
    super::is_artefact(bytes) || jar::key_store("", bytes).is_some() || jar::is_class_file(bytes)
}

/// Another name of a member, under which other rules read it.
#[derive(Debug, Clone)]
pub(super) struct OtherName {
    /// The link's path, and whose layer it is in, if it is not in the
    /// member's own.
    pub path: Rc<str>,
    pub layer: Option<Rc<str>>,
}

/// The members to read once more, by their place in the tar: under one name
/// for each set of rules, however many links there are.
pub(super) type Again = BTreeMap<usize, BTreeMap<NameRules, OtherName>>;

/// What an entry of a tar is that is no hard link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    File,
    Dir,
    SymbolicLink,
    /// A device or a FIFO.
    Special,
}

/// What is at a path in a tar.
#[derive(Debug, Clone)]
enum At {
    /// The member that is this many entries from the start, and what was read
    /// of it under its own name.
    File(usize, Rc<NameRules>),
    /// A directory, a device or a symbolic link: nothing to read.
    Other(Kind),
    /// A hard link that came when nothing in the tar had its target's name:
    /// what a layer below has at this path, or what was there before.
    Below(Rc<str>),
}

/// A hard link.
#[derive(Debug)]
struct Link {
    path: Rc<str>,
    target: Rc<str>,
    /// The path to look for in all layers, if nothing had the target's name
    /// when the link was met.
    open: Option<Rc<str>>,
}

/// The names that a tar has given so far, as far as extracting it would.
#[derive(Debug, Default)]
pub(super) struct Links {
    at: BTreeMap<Rc<str>, At>,
    links: Vec<Link>,
    /// All symbolic links, also those that something else replaced.
    symbolic: BTreeSet<Rc<str>>,
    /// The last parts of names that are gone, of files that a symbolic link
    /// put into another directory.
    moved: BTreeSet<Rc<str>>,
    pub again: Again,
    /// Links that are not told apart any more: the names take too much memory.
    over: usize,
    /// A name was not kept for that reason.
    full: bool,
    /// Bytes of names kept, by this and by the tars before it.
    pub bytes: usize,
}

/// The links whose file is not known for certain.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Unresolved {
    /// To a file that is nowhere.
    pub absent: usize,
    /// To a path that a symbolic link or `..` may lead somewhere else.
    pub unclear: usize,
    /// Of too many to look at.
    pub over: usize,
}

/// The names that look for a file, and the files that they are to be read
/// from, are looked at this often in one archive or image. Each may stand for
/// a member to read, and 90,000 names in one layer for one file in each of
/// 1,000 others would be 90 million.
const MAX_LOOKS: usize = 500_000;

/// How often a link to a link that was open is followed. No writer makes such
/// chains.
const MAX_CHAIN: usize = 4;

/// Which paths are symbolic links, by a number for each. Two paths may have the
/// same number, and one is then taken for a link that is none.
#[derive(Debug, Default)]
pub(super) struct Symbolic(HashSet<u64>);

impl Symbolic {
    pub(super) fn of<'a>(layers: impl Iterator<Item = &'a Links>) -> Symbolic {
        Symbolic(layers.flat_map(|l| &l.symbolic).filter_map(|path| Symbolic::numbers(path).last()).collect())
    }

    /// The numbers of the directories above `path`, and at last its own. Made
    /// in one pass: a path may have 30,000 parts.
    fn numbers(path: &str) -> impl Iterator<Item = u64> + '_ {
        let mut hasher = DefaultHasher::new();
        path.split('/').map(move |part| {
            part.hash(&mut hasher);
            hasher.finish()
        })
    }

    /// Whether `path` is somewhere else than it says: below a symbolic link,
    /// or behind a `..`.
    pub(super) fn redirects(&self, path: &str) -> bool {
        let above = path.rsplit_once('/').map(|(dir, _)| dir);
        above.is_some_and(|dir| !self.0.is_empty() && Symbolic::numbers(dir).any(|n| self.0.contains(&n)))
            || path.contains("..") && path.split('/').any(|part| part == "..")
    }
}

fn last_part(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

impl Links {
    pub(super) fn new(bytes: usize) -> Links {
        Links { bytes, ..Links::default() }
    }

    fn room(&mut self, bytes: usize) -> bool {
        let room = self.bytes < oci::MAX_EFFECT_BYTES;
        self.bytes += if room { bytes + 64 } else { 0 };
        self.full |= !room;
        room
    }

    /// What was at `path` is gone, and what was below it: what comes there now
    /// is no directory.
    fn replace(&mut self, path: &str) {
        let was_link = matches!(self.at.remove(path), Some(At::Other(Kind::SymbolicLink)));
        let below = format!("{path}/");
        let gone: Vec<Rc<str>> = self
            .at
            .range::<str, _>((Bound::Included(below.as_str()), Bound::Unbounded))
            .map(|(k, _)| k.clone())
            .take_while(|k| k.starts_with(&below))
            .collect();
        for name in gone {
            self.at.remove(&name);
            if was_link {
                self.moved.insert(last_part(&name).into());
            }
        }
    }

    /// The entry `n` is at `path`, and is no hard link.
    pub(super) fn entry(&mut self, n: usize, path: &str, kind: Kind) {
        if path.is_empty() || !self.room(path.len()) {
            return;
        }
        if kind != Kind::Dir {
            self.replace(path);
        }
        let path: Rc<str> = path.into();
        if kind == Kind::SymbolicLink {
            self.symbolic.insert(path.clone());
        }
        let at = if kind == Kind::File { At::File(n, Rc::new(NameRules::of(&path))) } else { At::Other(kind) };
        self.at.insert(path, at);
    }

    /// The entry at `path` is a hard link to one of `targets`: to more than
    /// one where readers differ. Returns whether it is one to a symbolic link
    /// or a special file.
    pub(super) fn link(&mut self, path: &str, targets: &[String]) -> bool {
        let mut own: Option<At> = None;
        let mut special = false;
        let link: Rc<str> = path.into();
        let rules = NameRules::of(path);
        for target in targets {
            if !self.room(path.len() + 2 * target.len()) {
                self.over += 1;
                continue;
            }
            let target: Rc<str> = target.as_str().into();
            let at = self.at.get(&target).cloned().unwrap_or_else(|| At::Below(target.clone()));
            special |= matches!(&at, At::Other(kind) if *kind != Kind::Dir);
            read_as(&mut self.again, &at, &rules, &link, None);
            let open = if let At::Below(path) = &at { Some(path.clone()) } else { None };
            self.links.push(Link { path: link.clone(), target, open });
            own = own.or(Some(at));
        }
        if !path.is_empty() {
            self.replace(path);
            // A link to this one is a link to the same file.
            if let Some(at) = own.filter(|_| self.room(path.len())) {
                self.at.insert(link, at);
            }
        }
        special
    }

    /// [`Links::link`] for a hard link, one with `targets`, and
    /// [`Links::entry`] for anything else. Returns whether it is a symbolic
    /// link or a special file, or a hard link to one.
    pub(super) fn add(&mut self, n: usize, path: &str, kind: Kind, targets: &[String]) -> bool {
        if targets.is_empty() {
            self.entry(n, path, kind);
            matches!(kind, Kind::SymbolicLink | Kind::Special)
        } else {
            self.link(path, targets)
        }
    }

    /// Which entry `path` is, if it is a file or a link to one, in this tar.
    pub(super) fn file(&self, path: &str) -> Option<usize> {
        let mut at = self.at.get(path)?;
        for _ in 0..MAX_CHAIN {
            match at {
                At::File(n, _) => return Some(*n),
                At::Below(path) => at = self.at.get(path)?,
                At::Other(_) => return None,
            }
        }
        None
    }

    /// The names of the links that were met before a file of their target's
    /// name.
    pub(super) fn early(&self) -> impl Iterator<Item = &str> {
        self.links.iter().filter(|l| l.open.is_some()).map(|l| &*l.path)
    }
}

/// Note that the file `at` is to be read by the `rules` for its other name
/// `path` as well, if these are not its own.
fn read_as(again: &mut Again, at: &At, rules: &NameRules, path: &Rc<str>, layer: Option<&Rc<str>>) {
    let At::File(n, own) = at else { return };
    if *rules != **own {
        again.entry(*n).or_default().entry(rules.clone()).or_insert_with(|| OtherName { path: path.clone(), layer: layer.cloned() });
    }
}

/// The names that look for a file at a path: one for each set of rules, with
/// the layer it is in. Links that lead to the same rules are one, or 50,000 of
/// them to one file of every layer would take as many looks as they are times
/// the layers.
type Asked = BTreeMap<Rc<str>, BTreeMap<NameRules, (Rc<str>, usize)>>;

/// Look up in all `layers` of an image, or in the one tar there is, the
/// targets of the links that were open when they were met. An extractor makes
/// a link when it meets it: to the file that a lower layer has, also where one
/// of the same name comes later in the link's own. That later one is read as
/// well, as no reader is known to look for it and none to refuse it. Which
/// layers are below which is not asked: the one more that this may read is no
/// harm.
pub(super) fn resolve(layers: &mut [(Rc<str>, &mut Links)]) -> Unresolved {
    let mut out = Unresolved::default();
    for (_, links) in layers.iter() {
        out.over += links.over + usize::from(links.full && links.over == 0 && !links.links.is_empty());
    }
    let mut asked: Asked = BTreeMap::new();
    for (i, (_, links)) in layers.iter().enumerate() {
        for link in &links.links {
            if let Some(target) = &link.open {
                asked.entry(target.clone()).or_default().entry(NameRules::of(&link.path)).or_insert_with(|| (link.path.clone(), i));
            }
        }
    }
    let ids: Vec<Rc<str>> = layers.iter().map(|(id, _)| id.clone()).collect();
    let mut looks = MAX_LOOKS;
    let mut met: BTreeSet<Rc<str>> = BTreeSet::new();
    let mut chained: Vec<(Rc<str>, Rc<str>)> = Vec::new();
    for _ in 0..MAX_CHAIN {
        if asked.is_empty() {
            break;
        }
        let mut next: Asked = BTreeMap::new();
        for (i, (_, links)) in layers.iter_mut().enumerate() {
            let Links { at, again, .. } = &mut **links;
            for (target, at) in at.iter() {
                aegisq_core::clock::tick();
                let Some(names) = asked.get(target) else { continue };
                if names.len() > looks {
                    out.over += names.len();
                    continue;
                }
                looks -= names.len();
                match at {
                    At::Below(further) => {
                        chained.push((target.clone(), further.clone()));
                        let to = next.entry(further.clone()).or_default();
                        for (rules, name) in names {
                            to.entry(rules.clone()).or_insert_with(|| name.clone());
                        }
                    }
                    At::File(..) | At::Other(_) => {
                        met.insert(target.clone());
                        for (rules, (path, layer)) in names {
                            read_as(again, at, rules, path, (*layer != i).then(|| &ids[*layer]));
                        }
                    }
                }
            }
        }
        asked = next;
    }
    // A link to a link leads as far as that one does.
    for _ in 0..MAX_CHAIN {
        for (from, to) in &chained {
            if met.contains(to) {
                met.insert(from.clone());
            }
        }
    }
    // Where a path is somewhere else than it says, another file may be the
    // one that is linked: its name has the same last part.
    let symbolic = Symbolic::of(layers.iter().map(|(_, l)| &**l));
    let mut moved: BTreeSet<&str> = BTreeSet::new();
    if layers.iter().any(|(_, l)| !l.links.is_empty()) {
        for (_, links) in layers.iter() {
            let paths = links.at.iter().filter(|(_, at)| !matches!(at, At::Other(Kind::Dir))).map(|(path, _)| &**path);
            moved.extend(paths.filter(|path| symbolic.redirects(path)).map(last_part));
            moved.extend(links.moved.iter().map(|name| &**name));
        }
    }
    for link in layers.iter().flat_map(|(_, l)| &l.links) {
        if link.open.as_ref().is_some_and(|target| !met.contains(target)) {
            out.absent += 1;
        } else if (symbolic.redirects(&link.target) || moved.contains(last_part(&link.target)))
            && NameRules::of(&link.path) != NameRules::of(last_part(&link.target))
        {
            // With the rules of its own name it was read.
            out.unclear += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_the_rules_read_alike_are_alike() {
        let same = |a: &str, b: &str| assert_eq!(NameRules::of(a), NameRules::of(b), "{a} {b}");
        same("usr/bin/perl", "usr/bin/sudo");
        same("usr/lib/libz.so.1", "usr/lib/libz.so.1.3");
        same("src/a.py", "lib/b.PY");
        same("store/00/ab.dat", "share/x.bin");
    }

    #[test]
    fn a_name_that_some_rule_knows_is_told_from_one_that_none_does() {
        let plain = NameRules::of("store/ab.dat");
        for name in [
            "a.py",
            "a.ts",
            "a.kt",
            "a.sh",
            "a.pl",
            "a.ipynb",
            "a.pem",
            "a.crt",
            "a.key",
            "a.json",
            "a.jsonl",
            "a.yaml",
            "a.toml",
            "a.conf",
            "a.properties",
            ".env",
            "prod.env",
            "package.json",
            "Cargo.toml",
            "go.mod",
            "pom.xml",
            "requirements-dev.txt",
            "authorized_keys",
            "id_rsa.pub",
            "known_hosts",
            "sshd_config",
            "etc/ssh/sshd_config.d/50-x",
            ".ssh/config",
            "etc/nginx/sites-enabled/shop",
            "main.tf",
            "main.tf.json",
            "x_override.tf",
            "a.tfvars",
            "terragrunt.hcl",
            "terraform.tfstate",
            ".mcp.json",
            ".vscode/settings.json",
            "script",
        ] {
            assert_ne!(NameRules::of(name), plain, "{name}");
        }
        let differ = |a: &str, b: &str| assert_ne!(NameRules::of(a), NameRules::of(b), "{a} {b}");
        differ("a.json", "package.json");
        differ("a.json", ".vscode/settings.json");
        differ("a.json", "a.tf.json");
        differ("main.tf", "override.tf");
        differ("a.ts", "a.tsx");
    }

    #[test]
    fn a_long_name_has_short_rules_that_tell_it_apart() {
        let name = |last: &str| NameRules::of(&format!("requirements-{}{last}.txt", "a".repeat(60_000)));
        assert!(name("a").name.is_some_and(|name| name.len() <= 64));
        assert_eq!(name("a"), name("a"));
        assert_ne!(name("a"), name("b"));
        let env = |last: &str| NameRules::of(&format!(".env.{}{last}", "a".repeat(60_000)));
        assert!(env("a").ext.is_none_or(|ext| ext.len() <= 64));
    }

    /// U3B-2 and U3A-5: 250 links with names of 60 KB, and a file that they may
    /// be to in each of 1,000 layers, took half a minute.
    #[test]
    fn what_the_name_of_a_link_decides_is_found_out_once() {
        let make = |n: usize| (n * 8, format!("{}requirements.txt", "d/".repeat(n * 80)));
        let run = |(n, name): &(usize, String)| {
            let mut layers: Vec<Links> = (0..*n).map(|_| Links::new(0)).collect();
            for layer in &mut layers {
                layer.entry(0, "x", Kind::File);
            }
            let mut last = Links::new(0);
            last.link(name, &["x".to_string()]);
            layers.push(last);
            let mut layers: Vec<(Rc<str>, &mut Links)> = layers.iter_mut().map(|links| ("l".into(), links)).collect();
            assert_eq!(resolve(&mut layers), Unresolved::default());
            assert!(layers[..*n].iter().all(|(_, links)| links.again[&0].len() == 1));
        };
        crate::growth::assert_linear("looks", 100, make, run);
    }
}
