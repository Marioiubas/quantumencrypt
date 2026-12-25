//! Whether a JSON document has one reading. RFC 8259 leaves open what an
//! object with two equal keys means: `serde_json` keeps the last or skips
//! both unread, other tools keep the first. Whoever accepts a document that
//! somebody else also reads (a signed report, a provider's answer) checks it
//! here first.

use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use std::collections::{HashMap, HashSet};
use std::fmt;

/// Why a document has no single reading. Nothing of it is quoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoReading {
    NotJson,
    /// Nested deeper than `serde_json` reads: it may be JSON.
    TooDeep,
    RepeatedKey,
    /// Two keys of an object, or a key and a field that is read, differ only
    /// in case ([`check_any_case`]).
    Case,
}

impl fmt::Display for NoReading {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NoReading::NotJson => "it is not JSON",
            NoReading::TooDeep => TOO_DEEP,
            NoReading::RepeatedKey => REPEATED,
            NoReading::Case => CASE,
        })
    }
}

const REPEATED: &str = "a key is repeated in an object, so readers may disagree about what it says";
const CASE: &str = "two keys of an object, or a key and a field that is read, differ only in case, \
                    so readers may disagree about what it says";
const TOO_DEEP: &str = "its JSON is nested too deeply to be read";

fn too_deep(e: &serde_json::Error) -> bool {
    e.to_string().starts_with("recursion limit exceeded")
}

/// `document` is JSON (and so UTF-8) in which no object, at any depth, has a
/// key twice, however it is escaped. Holds only the keys of the objects that
/// are open at one time.
pub fn check(document: &[u8]) -> Result<(), NoReading> {
    read(document, None)
}

/// [`check`], also for a reader that ignores the case of keys ([`folded`]):
/// no two keys of an object differ only in case, and no key is one of
/// `fields` but for its case, wherever it stands. For a document that
/// somebody signed: it must say the same to everybody.
pub fn check_any_case<'a>(document: &[u8], fields: impl IntoIterator<Item = &'a str>) -> Result<(), NoReading> {
    read(document, Some(&fields.into_iter().map(|f| (folded(f), f)).collect()))
}

/// The fields that are read, by what they are when the case is ignored.
type Fields<'a> = HashMap<String, &'a str>;

fn read(document: &[u8], fields: Option<&Fields>) -> Result<(), NoReading> {
    // `serde_json` does not check strings that it skips.
    let text = std::str::from_utf8(document).map_err(|_| NoReading::NotJson)?;
    let mut json = serde_json::Deserializer::from_str(text);
    match Keys(fields).deserialize(&mut json).and_then(|()| json.end()) {
        Ok(()) => Ok(()),
        Err(e) if e.to_string().starts_with(REPEATED) => Err(NoReading::RepeatedKey),
        Err(e) if e.to_string().starts_with(CASE) => Err(NoReading::Case),
        Err(e) if too_deep(&e) => Err(NoReading::TooDeep),
        Err(_) => Err(NoReading::NotJson),
    }
}

/// `key` as a reader sees it that ignores case, as Go's `encoding/json` does
/// for the fields of a struct. It uses Unicode's simple folding, in which two
/// characters outside ASCII equal an ASCII letter.
pub fn folded(key: &str) -> String {
    let ascii = |c| match c {
        '\u{17f}' => 's',
        '\u{212a}' => 'k',
        c => c,
    };
    key.chars().map(ascii).flat_map(char::to_lowercase).collect()
}

/// With the fields that are read, when the case of keys counts as well.
#[derive(Clone, Copy)]
struct Keys<'a>(Option<&'a Fields<'a>>);

impl<'de> DeserializeSeed<'de> for Keys<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Keys<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        while a.next_element_seed(self)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        let (mut seen, mut seen_folded) = (HashSet::new(), HashSet::new());
        while let Some(key) = a.next_key::<String>()? {
            let by_case = self.0.is_some_and(|fields| {
                let f = folded(&key);
                let field = fields.get(&f).is_some_and(|name| *name != key);
                field || !seen_folded.insert(f)
            });
            if !seen.insert(key) {
                return Err(A::Error::custom(REPEATED));
            }
            if by_case {
                return Err(A::Error::custom(CASE));
            }
            a.next_value_seed(self)?;
        }
        Ok(())
    }
}

/// Whether `document`, if it is JSON, is an object. A derived reader takes an
/// array with the fields in order as well.
pub fn is_object(document: &[u8]) -> bool {
    document.trim_ascii_start().first() == Some(&b'{')
}

/// `e` without anything of the document. serde quotes the value it did not
/// expect, in full: in a CBOM that can be key material in the wrong field.
/// What it expected instead, and the names of fields, are AegisQ's own words.
pub fn json_error(e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let text = e.to_string();
    let ours = ["missing field `", "duplicate field `"].iter().any(|p| text.starts_with(p));
    let what = match e.classify() {
        _ if ours => return text,
        Category::Io => "it could not be read".to_string(),
        Category::Eof => "the JSON ends too early".to_string(),
        _ if too_deep(e) => return TOO_DEEP.to_string(),
        Category::Syntax => "it is not valid JSON".to_string(),
        _ if text.starts_with("unknown field `") => "a field that the format does not define".to_string(),
        // The last ", expected " is serde's: the value it quotes comes first.
        Category::Data => match text.rsplit_once(", expected ") {
            Some((_, tail)) => {
                let tail = tail.split(" at line ").next().unwrap_or_default();
                format!("a value of another kind stands where {tail} is expected")
            }
            None => "a value is not of the expected kind".to_string(),
        },
    };
    if e.line() == 0 {
        return what;
    }
    format!("{what} at line {} column {}", e.line(), e.column())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repeated_key_at_any_depth_has_no_reading() {
        for ok in ["{}", "[]", "1", "\"a\"", "null", r#"{"a": 1, "A": 2}"#, r#"[{"a": 1}, {"a": 1}]"#, r#"{"a": {"a": {"a": 1.5}}} "#] {
            assert_eq!(check(ok.as_bytes()), Ok(()), "{ok}");
        }
        for twice in [r#"{"a": 1, "a": 1}"#, r#"{"a": 1, "\u0061": 2}"#, r#"[[{"x": {"b": [], "b": []}}]]"#] {
            assert_eq!(check(twice.as_bytes()), Err(NoReading::RepeatedKey), "{twice}");
        }
        for bad in ["", "{", "{} {}", "NaN", "{'a': 1}"] {
            assert_eq!(check(bad.as_bytes()), Err(NoReading::NotJson), "{bad}");
        }
        assert_eq!(check(b"\"\xff\""), Err(NoReading::NotJson));
        // V5-4: it may well be JSON.
        let deep = "[".repeat(100_000);
        assert_eq!(check(deep.as_bytes()), Err(NoReading::TooDeep));
        let e = serde_json::from_str::<serde_json::Value>(&deep).unwrap_err();
        assert_eq!(json_error(&e), NoReading::TooDeep.to_string());
        assert!(is_object(b" {}") && !is_object(b"[]"));
    }

    /// V5-2: one reading also for those who ignore case.
    #[test]
    fn keys_that_differ_only_in_case_have_no_reading() {
        let check = |d: &str| check_any_case(d.as_bytes(), ["findings", "bomFormat"]);
        for ok in ["{}", "[1]", r#"{"findings": [{"a": 1}, {"A": 1}], "bomFormat": 1, "Other": {"other": 1}}"#] {
            assert_eq!(check(ok), Ok(()), "{ok}");
        }
        for case in [
            r#"{"findings": [], "Findings": []}"#,
            r#"{"x": [{"a": 1, "A": 2}]}"#,
            r#"{"Findings": []}"#,
            r#"{"x": {"finding\u017f": []}}"#,
            r#"{"bomformat": 1}"#,
        ] {
            assert_eq!(check(case), Err(NoReading::Case), "{case}");
        }
        assert_eq!(check(r#"{"a": 1, "a": 2}"#), Err(NoReading::RepeatedKey));
    }

    #[test]
    fn keys_fold_as_in_go() {
        for key in ["subject", "Subject", "SUBJECT", "\u{17f}ubject"] {
            assert_eq!(folded(key), "subject");
        }
        assert_eq!(folded("to\u{212a}en"), "token");
        assert_ne!(folded("sub ject"), "subject");
    }
}
