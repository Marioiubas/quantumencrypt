//! What a CBOM says beside the name of an algorithm. AegisQ writes
//! `RSA-1024` and `AES-128-GCM`; other tools write `RSA` or `AES` and give
//! the size, the curve and the mode in fields of their own, as CycloneDX
//! means it. A rule names an algorithm in the first way, so it has to see
//! the name that the fields make as well (GX-1), and a waiver for a name is
//! none for the size that stands beside it (GX-2).

use aegisq_core::recognised::named;
use aegisq_core::{Algorithm, Family};

/// Whether the words and numbers of `part` stand in `name` one after the
/// other: `P-256` in `ECDSA-P256`, but not `56` in `AES-256`.
pub fn says(name: &str, part: &str) -> bool {
    fn words(s: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut last = None;
        for c in s.chars() {
            let kind = c.is_alphanumeric().then(|| c.is_ascii_digit());
            if kind.is_some() && kind != last {
                out.push(String::new());
            }
            if let (Some(_), Some(word)) = (kind, out.last_mut()) {
                word.push(c.to_ascii_lowercase());
            }
            last = kind;
        }
        out
    }
    let (name, part) = (words(name), words(part));
    !part.is_empty() && name.windows(part.len()).any(|w| w == part)
}

/// The longest field that is read as a part of a name.
const MAX_FIELD: usize = 64;

/// What the fields of an algorithm add to its name.
#[derive(Debug, Default)]
pub struct Beside {
    /// The name with the fields after it: `AES-128-gcm`, `RSA-4096-1024`.
    pub text: String,
    /// The algorithms that name and fields give together and the name alone
    /// does not: `AES-128-GCM`; RSA-1024 for `RSA-4096` with 1024. Empty when
    /// nothing in them is understood.
    pub algorithms: Vec<Algorithm>,
    /// The name is that of one algorithm and says less than the fields, all
    /// of which are understood: `AES` with 128 and `gcm` is `AES-128-GCM`,
    /// and nothing is left to say of `AES`.
    pub whole: bool,
    /// Every field is in one of `algorithms`.
    pub understood: bool,
}

/// The size, the curve and the mode. `nist/P-256`: the group that a curve is
/// from is no part of its name.
fn fields_of(a: &Algorithm) -> [Option<&str>; 3] {
    let curve = a.curve.as_deref().map(|c| c.rsplit('/').next().unwrap_or_default());
    [a.parameter_set.as_deref(), curve, a.mode.as_deref()]
}

/// What stands beside the name of `a` and not in it. `None` when the name
/// says it all, as every name of AegisQ's own does.
pub fn beside(a: &Algorithm) -> Option<Beside> {
    let by_name = named(&a.name);
    let lead = by_name.first();
    let own = lead.map(fields_of).unwrap_or_default();
    let fields = fields_of(a);
    let mut text = a.name.clone();
    // Each field that says more, with what the name has in its place.
    let mut more: [Option<&str>; 3] = [None; 3];
    for (i, field) in fields.iter().enumerate() {
        let field = field.map(str::trim).unwrap_or_default();
        let silent = field.is_empty() || (i == 2 && ["other", "unknown"].iter().any(|s| s.eq_ignore_ascii_case(field)));
        if silent || own[i].is_some_and(|o| o.eq_ignore_ascii_case(field)) || says(&text, field) {
            continue;
        }
        let end = field.char_indices().nth(MAX_FIELD).map_or(field.len(), |(at, _)| at);
        more[i] = Some(&field[..end]);
        text.push(if i == 1 { ' ' } else { '-' });
        text.push_str(&field[..end]);
    }
    if more.iter().all(Option::is_none) {
        return None;
    }
    let mut found = named(&text);
    // `ML-KEM-768` as the parameter set of `MLKEM` is a whole name.
    if let (Some(set), Some(l)) = (more[0].filter(|s| s.contains(char::is_alphabetic)), lead) {
        found.extend(named(set).into_iter().filter(|r| r.family == l.family));
    }
    // Another value than the name has: `RSA-4096` with 1024. The name built
    // from the family says what the fields alone would.
    let another = (0..3).any(|i| more[i].is_some() && own[i].is_some_and(|o| !o.is_empty() && !(i == 2 && o == "other")));
    if let (true, Some(l)) = (another, lead) {
        let mut rebuilt = plain_name(l.family).to_string();
        for i in 0..3 {
            if let Some(value) = more[i].or(own[i]) {
                rebuilt.push(if i == 1 { ' ' } else { '-' });
                rebuilt.push_str(value);
            }
        }
        found.extend(named(&rebuilt).into_iter().filter(|r| r.family == l.family));
    }
    let known = |f: &Algorithm| by_name.iter().any(|n| n.family == f.family && n.name == f.name);
    let mut algorithms: Vec<Algorithm> = Vec::new();
    for f in found {
        if !known(&f) && !algorithms.iter().any(|x| x.family == f.family && x.name == f.name) {
            algorithms.push(f);
        }
    }
    let read = |i: usize, f: &Algorithm| {
        let now = fields_of(f)[i];
        more[i].is_none_or(|m| says(&f.name, m) || now.is_some() && now != own[i])
    };
    let understood = (0..3).all(|i| algorithms.iter().any(|f| read(i, f)));
    let whole = understood && !another && by_name.len() <= 1 && algorithms.len() == 1;
    Some(Beside { text, algorithms, whole, understood })
}

/// A name of the family that says no size, curve or mode.
fn plain_name(f: Family) -> &'static str {
    match f {
        Family::Rsa => "RSA",
        Family::Dsa => "DSA",
        Family::Dh => "DH",
        Family::Ecdsa => "ECDSA",
        Family::Ecdh => "ECDH",
        Family::Aes => "AES",
        Family::MlKem => "ML-KEM",
        Family::MlDsa => "ML-DSA",
        Family::SlhDsa => "SLH-DSA",
        Family::Sha2 => "SHA-2",
        Family::Sha3 => "SHA-3",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(name: &str, set: Option<&str>, curve: Option<&str>, mode: Option<&str>) -> Algorithm {
        let mut a = named(name).into_iter().next().unwrap_or_else(|| aegisq_core::algorithm::rsa(None));
        let text = |v: Option<&str>| v.map(str::to_string);
        (a.name, a.parameter_set, a.curve, a.mode) = (name.to_string(), text(set), text(curve), text(mode));
        a
    }

    /// A native report and a CBOM of AegisQ give rules what they did before:
    /// the names of this taxonomy have in them what their fields say.
    #[test]
    fn a_name_of_this_taxonomy_says_all_of_its_fields() {
        let table = include_str!("../../aegisq-core/tests/snapshots/classification.txt");
        let mut seen = 0;
        for name in table.lines().filter_map(|l| l.split(" | ").next()).filter(|n| !n.starts_with('#')) {
            for a in named(name) {
                seen += 1;
                assert!(beside(&a).is_none(), "{name}: {a:?} {:?}", beside(&a));
            }
        }
        assert!(seen > 200, "{seen}");
    }

    #[test]
    fn the_fields_complete_a_name() {
        for (a, want) in [
            (with("AES", Some("128"), None, Some("gcm")), "AES-128-GCM"),
            (with("aes", None, None, Some("ecb")), "AES-ECB"),
            (with("RSA", Some("1024"), None, None), "RSA-1024"),
            (with("ECDSA", None, Some("nist/P-256"), None), "ECDSA-P256"),
            (with("ML-KEM", Some("512"), None, None), "ML-KEM-512"),
            (with("ML-DSA", Some("ML-DSA-65"), None, None), "ML-DSA-65"),
            (with("SHA-2", Some("256"), None, None), "SHA-256"),
        ] {
            let b = beside(&a).unwrap_or_else(|| panic!("{want}"));
            assert!(b.whole && b.understood && b.algorithms.len() == 1 && b.algorithms[0].name == want, "{want}: {b:?}");
        }
        // Another value than the name has: both count.
        let b = beside(&with("RSA-4096", Some("1024"), None, None)).unwrap();
        assert!(!b.whole && b.algorithms.iter().any(|a| a.name == "RSA-1024"), "{b:?}");
        // What is not understood is kept as a text, and cut.
        let b = beside(&with("RSA", Some(&"\u{e9}".repeat(5000)), None, None)).unwrap();
        assert!(!b.whole && !b.understood && b.text.chars().count() < 80, "{b:?}");
        for (a, why) in [
            (with("AES-128-GCM", Some("128"), None, Some("gcm")), "the same again"),
            (with("AES", Some(" "), Some(""), Some("other")), "nothing"),
            (with("ECDSA-P256", None, Some("P-256"), None), "another spelling"),
        ] {
            assert!(beside(&a).is_none(), "{why}: {:?}", beside(&a));
        }
    }

    #[test]
    fn a_part_is_whole_words() {
        for (name, part, want) in [
            ("ECDSA-P256", "P-256", true),
            ("AES-256", "56", false),
            ("AES-256", "2", false),
            ("AES-256-GCM", "gcm", true),
            ("RSA", "", false),
            ("RSA", " - ", false),
            ("RSA\u{3000}2048", "2048", true),
        ] {
            assert_eq!(says(name, part), want, "{name} {part}");
        }
    }
}
