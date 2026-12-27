//! What a CBOM says beside the name of an algorithm. AegisQ writes
//! `RSA-1024` and `AES-128-GCM`; other tools write `RSA` or `AES` and give
//! the size, the curve and the mode in fields of their own, as CycloneDX
//! means it. A rule names an algorithm in the first way, so it has to see
//! the name that the fields make as well (GX-1), and a waiver for a name is
//! none for the size that stands beside it (GX-2).

use aegisq_core::algorithm::{aes, curve_alone, dh, dsa, ecdh, ecdsa, eddsa, rsa, xdh};
use aegisq_core::recognised::{named, oid_algorithms, recognised, Recognised};
use aegisq_core::untrusted::MAX_NAME;
use aegisq_core::{Algorithm, Family, QuantumStatus};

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
    /// Every field is read to its end, has one value, and is in one of
    /// `algorithms`, and the OID is of the same family as the name.
    pub understood: bool,
}

/// The groups that CycloneDX names curves by (`nist/P-256`).
const GROUPS: [&str; 15] =
    ["anssi", "bls", "bn", "brainpool", "gost", "mnt", "nist", "nums", "oscaa", "other", "secg", "wtls", "x962", "x963", "certicom"];

/// `curve` without the group it is from, which is no part of its name:
/// `P-256` for `nist/P-256`. `P-192/P-256` is two curves and stays (U9B-3).
pub fn without_group(curve: &str) -> &str {
    match curve.split_once('/') {
        Some((group, name)) if GROUPS.iter().any(|g| g.eq_ignore_ascii_case(group.trim())) => name,
        _ => curve,
    }
}

/// `field` as it stands in a name: a curve that is given by its OID, by its
/// name (X4-5), also with `urn:oid:` before the OID.
pub fn as_in_a_name(field: &str) -> &str {
    let field = field.trim();
    let curve = oid_algorithms(field).and_then(|found| found.iter().find_map(|a| a.curve.as_deref().and_then(curve_alone)));
    curve.unwrap_or(field)
}

/// Whether `a`, which `name` was read as, has a size that the name leaves open:
/// `SHA-3` is read as SHA3-256, the common one, and 512 beside it is its size
/// and no contradiction.
pub fn leaves_size_open(name: &str, a: &Algorithm) -> bool {
    let sha3 = matches!(a.family, Family::Sha3 | Family::Hmac | Family::Kdf) && says(name, "sha3");
    sha3 && a.parameter_set.as_deref().is_some_and(|size| !name.contains(size))
}

/// The size, the curve and the mode.
fn fields_of(a: &Algorithm) -> [Option<&str>; 3] {
    [a.parameter_set.as_deref(), a.curve.as_deref().map(without_group), a.mode.as_deref()]
}

/// The size of a key that `field` is and nothing else: `1024`, `1024 bits`.
/// Below 256 and above 16384 it is none of a modulus, and outside 100 to 1024
/// none of an elliptic curve.
pub fn key_size(field: &str) -> Option<u32> {
    let field = field.trim();
    let rest = field.trim_start_matches(|c: char| c.is_ascii_digit());
    let unit = rest.trim_start_matches([' ', '-', '_']).to_ascii_lowercase();
    if !matches!(unit.as_str(), "" | "bit" | "bits") {
        return None;
    }
    field[..field.len() - rest.len()].parse().ok().filter(|n| (100..=16384).contains(n))
}

/// The algorithm of a family whose keys have any size, with a key of `size`
/// bits. The family decides and not the spelling: `rsaEncryption` and
/// `RSASSA-PSS` are RSA as `RSA` is (U89A-1). An elliptic curve is not guessed
/// from its size: 192 bits are `ECDSA-192`, which can be P-192 or another one.
pub fn sized(family: Family, size: u32) -> Option<Algorithm> {
    let plain = match family {
        Family::Rsa => return Some(rsa(Some(size))),
        Family::Dh => return Some(dh(Some(size))),
        Family::Dsa => return Some(dsa(Some(size))),
        Family::Ecdsa => ecdsa(None),
        Family::Ecdh => ecdh(None),
        Family::EdDsa => eddsa(),
        Family::Xdh => xdh(),
        _ => return None,
    };
    // SP 800-57 Part 1 Rev. 5 Table 2, but for the keys of X25519 and X448,
    // whose size is given as 253 to 256 and as 448 or 456.
    let bits = match size {
        0..=159 => size as u16 / 2,
        160..=223 => 80,
        224..=249 => 112,
        250..=383 => 128,
        384..=439 => 192,
        440..=511 => 224,
        _ => 256,
    };
    // Below 224 bits a curve is disallowed like RSA-1024 (SP 800-131A Rev. 2).
    let status = if size < 224 { QuantumStatus::ClassicallyBroken } else { plain.status };
    Some(Algorithm {
        name: format!("{}-{size}", plain.name),
        parameter_set: Some(size.to_string()),
        classical_bits: Some(bits),
        status,
        ..plain
    })
}

/// [`sized`] for each family of `known` when `field` gives the size of a key and
/// none of `known` or `found` has it.
pub fn sized_by(field: &str, known: &[Algorithm], found: &[Algorithm]) -> Vec<Algorithm> {
    // `1024 SHA-256`: the size stands first where there is more.
    let first = field.split_whitespace().next().unwrap_or_default();
    let mut out: Vec<Algorithm> = Vec::new();
    // 128 beside `AES-GCM`, `AES/CBC/PKCS5Padding` or `Rijndael`: `AES-GCM-128` is
    // no name that a table has (XP-2). Also each number of `128,256`.
    if let Some(a) = known.iter().find(|a| a.family == Family::Aes && a.parameter_set.is_none()) {
        // CycloneDX has `other` for XTS and the key wrap, and the name says which.
        let own = a.name.strip_prefix("AES-").map(str::to_ascii_lowercase);
        let mode = a.mode.as_deref().filter(|m| *m != "other").or(own.as_deref());
        let numbers = |bits: u16| field.split(|c: char| !c.is_ascii_digit()).any(|n| n.trim_start_matches('0') == bits.to_string());
        for bits in [128, 192, 256].into_iter().filter(|bits| numbers(*bits)) {
            let text = bits.to_string();
            if !known.iter().chain(found).any(|a| a.family == Family::Aes && a.parameter_set.as_deref() == Some(&text)) {
                out.push(aes(Some(bits), mode));
            }
        }
    }
    let Some(size) = key_size(field).or_else(|| key_size(first)) else { return out };
    // Each family once: a long name can have a hundred algorithms of one.
    for family in [Family::Rsa, Family::Dh, Family::Dsa, Family::Ecdsa, Family::Ecdh, Family::EdDsa, Family::Xdh] {
        if known.iter().all(|a| a.family != family) {
            continue;
        }
        let modulus = matches!(family, Family::Rsa | Family::Dh | Family::Dsa);
        if !(if modulus { 256..=16384 } else { 100..=1024 }).contains(&size) {
            continue;
        }
        let text = size.to_string();
        // The 521 of P-521 stands in the name of the curve.
        let has = |a: &Algorithm| {
            let curve = || a.curve.as_deref().is_some_and(|c| says(c, &text)) || says(&a.name, &text);
            a.family == family && (a.parameter_set.as_deref() == Some(&text) || !modulus && curve())
        };
        if !known.iter().chain(found).chain(&out).any(has) {
            out.extend(sized(family, size));
        }
    }
    out
}

/// Whether `a` has all of `field` at the place `i` of [`fields_of`], and
/// `field` nothing else.
fn reads(a: &Algorithm, i: usize, field: &str) -> bool {
    // `<`, `!` and `,` say something that no name has.
    if !field.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | ' ' | '.' | '/')) {
        return false;
    }
    let letters = |s: &str| s.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect::<String>();
    let numbers = |s: &str| s.split(|c: char| !c.is_ascii_digit()).filter(|n| !n.is_empty()).map(str::to_string).collect::<Vec<_>>();
    let same = |s: &str| letters(s) == letters(field) && numbers(s) == numbers(field);
    let value = fields_of(a)[i];
    // `2048 bits`; `group14` and `modp2048`, which name one group.
    let size = || key_size(field).is_some_and(|n| a.parameter_set.as_deref() == Some(&n.to_string()));
    let group = || {
        let word = letters(field);
        let number = word.trim_start_matches(|c: char| c.is_ascii_alphabetic());
        a.family == Family::Dh
            && a.parameter_set.is_some()
            && !number.is_empty()
            && number.bytes().all(|b| b.is_ascii_digit())
            && numbers(field).len() == 1
            && matches!(&word[..word.len() - number.len()], "group" | "modp" | "ffdhe")
    };
    let curve = || curve_alone(field).is_some_and(|c| a.curve.as_deref().map(without_group).and_then(curve_alone) == Some(c));
    same(&a.name) || says(&a.name, field) || value.is_some_and(same) || i == 0 && (size() || group()) || i < 2 && curve()
}

/// What stands beside the name of `a` and not in it. `None` when the name
/// says it all, as every name of AegisQ's own does.
pub fn beside(a: &Algorithm) -> Option<Beside> {
    let Recognised { by_name, by_oid } = recognised(a);
    // The OID says what the fields belong to when the name says nothing.
    let lead = by_name.first().or(by_oid.first());
    let own = lead.map(fields_of).unwrap_or_default();
    let fields = fields_of(a);
    let mut text = a.name.clone();
    // The same with a name that says what the algorithm is.
    let mut full = lead.filter(|_| by_name.is_empty()).map_or_else(|| a.name.clone(), |l| l.name.clone());
    // Each field that says more, with what the name has in its place.
    let mut more: [Option<&str>; 3] = [None; 3];
    let mut cut = false;
    for (i, field) in fields.iter().enumerate() {
        let field = field.map(str::trim).unwrap_or_default();
        let silent = field.is_empty() || (i == 2 && ["other", "unknown"].iter().any(|s| s.eq_ignore_ascii_case(field)));
        let end = field.char_indices().nth(MAX_FIELD).map_or(field.len(), |(at, _)| at);
        // A native report has fields of any length, and this takes the time of
        // both together (XP-3).
        let said = || end == field.len() && says(&full[..full.char_indices().nth(MAX_NAME).map_or(full.len(), |(at, _)| at)], field);
        if silent || own[i].is_some_and(|o| o.eq_ignore_ascii_case(field)) || said() {
            continue;
        }
        cut |= end < field.len();
        let value = if i < 2 { as_in_a_name(&field[..end]) } else { &field[..end] };
        more[i] = Some(value);
        for (name, part) in [(&mut text, &field[..end]), (&mut full, value)] {
            name.push(if i == 1 { ' ' } else { '-' });
            name.push_str(part);
        }
    }
    if more.iter().all(Option::is_none) {
        return None;
    }
    // Of a longer name only the start is read, and the fields are at its end.
    let long = full.chars().nth(MAX_NAME).is_some();
    let mut found = named(&full);
    // `ML-KEM-768` as the parameter set of `MLKEM` is a whole name.
    if let (Some(set), Some(l)) = (more[0].filter(|s| s.contains(char::is_alphabetic)), lead) {
        found.extend(named(set).into_iter().filter(|r| r.family == l.family));
    }
    // Another value than the name has: `RSA-4096` with 1024. The name built
    // from the family says what the fields alone would.
    let open = |i: usize| i == 0 && lead.is_some_and(|l| leaves_size_open(&full, l));
    let another = (0..3).any(|i| more[i].is_some() && !open(i) && own[i].is_some_and(|o| !o.is_empty() && !(i == 2 && o == "other")));
    if let (true, Some(l)) = (another || long, lead) {
        let mut rebuilt = plain_name(l.family).to_string();
        for i in 0..3 {
            if let Some(value) = more[i].or(own[i]) {
                rebuilt.push(if i == 1 { ' ' } else { '-' });
                rebuilt.push_str(value);
            }
        }
        found.extend(named(&rebuilt).into_iter().filter(|r| r.family == l.family));
    }
    let known: Vec<Algorithm> = by_name.iter().chain(&by_oid).cloned().collect();
    if let Some(set) = more[0] {
        found.extend(sized_by(set, &known, &found));
    }
    let mut algorithms: Vec<Algorithm> = Vec::new();
    let alone = if by_name.is_empty() { &by_oid } else { &by_name };
    for f in found {
        if !alone.iter().chain(&algorithms).any(|x| x.family == f.family && x.name == f.name) {
            algorithms.push(f);
        }
    }
    // A waiver for what the name and the fields say is none for what an OID
    // of something else says (U9B-1). That of EC keys is one of ECDH as well.
    let elliptic = |f: Family| matches!(f, Family::Ecdsa | Family::Ecdh | Family::Xdh | Family::EdDsa);
    let agree =
        by_name.is_empty() || by_oid.iter().all(|o| by_name.iter().any(|n| n.family == o.family || o.name == "EC" && elliptic(n.family)));
    let understood = !cut && !long && agree && (0..3).all(|i| more[i].is_none_or(|field| algorithms.iter().any(|f| reads(f, i, field))));
    let whole = understood
        && !another
        && by_name.len() == 1
        && matches!(algorithms.as_slice(), [one] if lead.is_some_and(|l| l.family == one.family || elliptic(l.family) && elliptic(one.family)));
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

    /// U89A-1, X4-2: the family decides which size a number is.
    #[test]
    fn a_number_is_the_size_that_the_family_has() {
        let sizes = |name: &str, field: &str| -> Vec<String> {
            let known = named(name);
            sized_by(field, &known, &[]).into_iter().map(|a| a.name).collect()
        };
        for (name, field, want) in [
            ("rsaEncryption", "512", &["RSA-512"][..]),
            ("rsaEncryption", " 768 bits ", &["RSA-768"]),
            ("SHA1withRSA", "1024", &["RSA-1024"]),
            ("RSASSA-PSS", "1024 SHA-256", &["RSA-1024"]),
            ("dsaEncryption", "1024", &["DSA-1024"]),
            ("ECDSA", "192", &["ECDSA-192"]),
            ("ECDH", "160bit", &["ECDH-160"]),
            // The name says it.
            ("RSA-1024", "1024", &[]),
            ("ECDSA-P521", "521", &[]),
            // No size of such a key.
            ("rsaEncryption", "255", &[]),
            ("rsaEncryption", "16385", &[]),
            ("rsaEncryption", "4294967297", &[]),
            ("rsaEncryption", "1024x", &[]),
            ("rsaEncryption", "\u{661}024", &[]),
            ("rsaEncryption", "", &[]),
            ("ECDSA", "2048", &[]),
            ("AES", "256", &["AES-256"]),
            ("AES-GCM", "128,256", &["AES-128-GCM", "AES-256-GCM"]),
            ("AES-XTS", "128", &["AES-128-XTS"]),
            ("AES-KW", "128", &["AES-128-KW"]),
            ("AES-SIV", "0256 bits", &["AES-256-SIV"]),
            ("AES-128-GCM", "256", &[]),
            ("ML-KEM", "768", &[]),
        ] {
            assert_eq!(sizes(name, field), want, "{name} {field:?}");
        }
        for size in [0, 1, 159, 160, 223, 224, 255, 521, u32::MAX] {
            let broken = sized(Family::Ecdsa, size).unwrap().status == QuantumStatus::ClassicallyBroken;
            assert_eq!(broken, size < 224, "{size}");
        }
    }

    /// A curve by its OID, in every way that docs/POLICY.md names.
    #[test]
    fn a_curve_is_read_from_its_oid() {
        for mark in ["", "urn:oid:", "URN:OID:", "oid:", "oid: ", "OID."] {
            for (oid, want) in [("1.2.840.10045.3.1.1", "ECDSA-P192"), ("1.3.132.0.34", "ECDSA-P384")] {
                let field = format!(" {mark}{oid} ");
                for a in [with("ECDSA", None, Some(&field), None), with("ECDSA", Some(&field), None, None)] {
                    let b = beside(&a).unwrap_or_else(|| panic!("{field}"));
                    assert!(b.whole && b.understood && b.algorithms.len() == 1 && b.algorithms[0].name == want, "{field}: {b:?}");
                }
            }
        }
        // The OID of something else, of nothing, and no OID.
        for field in ["1.2.840.113549.1.1.1", "urn:oid:1.2.3", "urn:oid:P-256x", "oid:", "P-256", "256"] {
            assert_eq!(as_in_a_name(field), field);
        }
    }

    /// `SHA-3` is read as SHA3-256: another size beside it is no contradiction.
    #[test]
    fn a_size_that_the_name_leaves_open_is_the_one_beside_it() {
        for name in ["SHA-3", "SHA3", "sha3"] {
            for size in ["224", "384", "512", "SHA3-512"] {
                let b = beside(&with(name, Some(size), None, None)).unwrap_or_else(|| panic!("{name} {size}"));
                let want = format!("SHA3-{}", size.trim_start_matches("SHA3-"));
                assert!(b.whole && b.algorithms.len() == 1 && b.algorithms[0].name == want, "{name} {size}: {b:?}");
            }
            assert!(beside(&with(name, Some("256"), None, None)).is_none(), "{name}");
        }
        for name in ["SHA3-256", "SHA-3-256", "RSA-4096"] {
            assert!(!beside(&with(name, Some("512"), None, None)).unwrap().whole, "{name}");
        }
    }

    #[test]
    fn only_a_group_is_cut_from_a_curve() {
        for (curve, want) in [
            ("nist/P-256", "P-256"),
            ("SECG/secp256k1", "secp256k1"),
            ("P-256", "P-256"),
            ("P-192/P-256", "P-192/P-256"),
            ("nist/P-192/P-256", "P-192/P-256"),
            ("/P-256", "/P-256"),
        ] {
            assert_eq!(without_group(curve), want);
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
