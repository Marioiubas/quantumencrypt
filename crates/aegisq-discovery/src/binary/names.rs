//! What a file's name decides, for the hard links of a tar.
//!
//! A hard link gives a member a second name. Its content is read once, under
//! the name that comes first; where the second leads to other rules
//! (`store/3f/9a...` and `src/sign.py`), those must read it too. Nothing here
//! says what the rules are: each one's own test of a name is asked, so that a
//! rule cannot come to know a name that this comparison does not.

use super::{jar, oci};
use crate::{ai, deps, kms, protocols, source};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// Everything that the rules for files take from the name of one. Two names
/// with the same are read alike.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct NameRules {
    /// The extension, if some rule knows it; `None` for one that none knows.
    /// Without an extension a script's `#!` line decides.
    ext: Option<String>,
    /// The whole name (lower case) of a dependency manifest, and of a file
    /// that is a client's own MCP configuration.
    name: Option<String>,
    /// One bit for each other question.
    flags: u16,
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
                Some(ext) => Some(ext.clone()).filter(known),
            },
            name: named.then(|| file.to_ascii_lowercase()),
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
    pub path: String,
    pub layer: Option<String>,
}

/// The members to read once more, by their place in the tar: under one name
/// for each set of rules, however many links there are.
pub(super) type Again = BTreeMap<usize, BTreeMap<NameRules, OtherName>>;

/// What is at a path in a tar.
#[derive(Debug, Clone)]
enum At {
    /// The member that is this many entries from the start, and what was read
    /// of it under its own name.
    File(usize, Rc<NameRules>),
    /// A directory, a device or a symbolic link: nothing to read.
    Other,
}

/// The names that a tar has given so far, as far as extracting it would.
#[derive(Debug, Default)]
pub(super) struct Links {
    at: BTreeMap<String, At>,
    /// Links to a name that did not exist yet: the link and its target.
    open: Vec<(String, String)>,
    pub again: Again,
    /// Links that are not told apart any more: the names take too much memory.
    pub over: usize,
    /// Bytes of names kept, by this and by the tars before it.
    pub bytes: usize,
}

impl Links {
    pub(super) fn new(bytes: usize) -> Links {
        Links { bytes, ..Links::default() }
    }

    fn room(&mut self, bytes: usize) -> bool {
        let room = self.bytes < oci::MAX_EFFECT_BYTES;
        self.bytes += if room { bytes + 64 } else { 0 };
        room
    }

    /// The entry `n` is at `path`: a file, or something without content.
    pub(super) fn entry(&mut self, n: usize, path: &str, file: bool) {
        if !path.is_empty() && self.room(path.len()) {
            self.at.insert(path.to_string(), if file { At::File(n, Rc::new(NameRules::of(path))) } else { At::Other });
        }
    }

    /// The entry at `path` is a hard link to one of `targets`: to more than
    /// one where readers differ.
    pub(super) fn link(&mut self, path: &str, targets: &[String]) {
        let mut own = None;
        for target in targets {
            match self.at.get(target).cloned() {
                Some(at) => {
                    self.add(&at, path, None);
                    own = own.or(Some(at));
                }
                None if self.room(path.len() + target.len()) => self.open.push((path.to_string(), target.clone())),
                None => self.over += 1,
            }
        }
        // A link to this one is a link to the same file.
        match own.filter(|_| self.room(path.len())) {
            Some(at) => _ = self.at.insert(path.to_string(), at),
            // What was there before is gone.
            None => _ = self.at.remove(path),
        }
    }

    fn add(&mut self, at: &At, path: &str, layer: Option<&str>) {
        let At::File(n, rules) = at else { return };
        let other = NameRules::of(path);
        if other != **rules {
            let name = || OtherName { path: path.to_string(), layer: layer.map(str::to_string) };
            self.again.entry(*n).or_default().entry(other).or_insert_with(name);
        }
    }

    /// At the end of the tar: the links to files that came later. Returns
    /// those whose target is not in it, with that target.
    pub(super) fn close(&mut self) -> Vec<(String, String)> {
        // Links to links that were open are followed too, one step a round;
        // no writer makes such chains, so there are few rounds.
        let mut open = std::mem::take(&mut self.open);
        for _ in 0..4 {
            let before = open.len();
            open.retain(|(path, target)| {
                let Some(at) = self.at.get(target).cloned() else { return true };
                self.add(&at, path, None);
                self.at.entry(path.clone()).or_insert(at);
                false
            });
            if open.len() == before {
                break;
            }
        }
        open
    }

    /// The names of the links that are open.
    pub(super) fn early(&self) -> Vec<String> {
        self.open.iter().map(|(path, _)| path.clone()).collect()
    }

    /// Which entry `path` is, if it is a file.
    pub(super) fn file(&self, path: &str) -> Option<usize> {
        match self.at.get(path)? {
            At::File(n, _) => Some(*n),
            At::Other => None,
        }
    }
}

/// Look up in all `layers` of an image the targets of the links that their
/// own layer does not have (`absent`, by layer). Which layers are below which
/// is not asked: the one more that this may read is no harm. Returns how many
/// links are to nothing.
pub(super) fn across<'a>(absent: &[(String, Vec<(String, String)>)], layers: impl Iterator<Item = &'a mut Links>) -> usize {
    // Links that lead to the same rules are one, or 50,000 of them to one file
    // of every layer would take as many looks as they are times the layers.
    let mut asked: BTreeMap<&str, BTreeMap<NameRules, (&str, &str)>> = BTreeMap::new();
    for (layer, links) in absent {
        for (path, target) in links {
            asked.entry(target).or_default().entry(NameRules::of(path)).or_insert((path, layer));
        }
    }
    if asked.is_empty() {
        return 0;
    }
    let mut met = BTreeSet::new();
    for links in layers {
        let here: Vec<(&str, At)> =
            links.at.iter().filter_map(|(path, at)| Some((*asked.get_key_value(path.as_str())?.0, at.clone()))).collect();
        for (target, at) in here {
            met.insert(target);
            for (path, layer) in asked[target].values() {
                links.add(&at, path, Some(layer));
            }
        }
    }
    absent.iter().flat_map(|(_, links)| links).filter(|(_, target)| !met.contains(target.as_str())).count()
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
}
