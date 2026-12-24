//! Whether a JSON document has one reading. RFC 8259 leaves open what an
//! object with two equal keys means: `serde_json` keeps the last or skips
//! both unread, other tools keep the first. Whoever accepts a document that
//! somebody else also reads (a signed report, a provider's answer) checks it
//! here first.

use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use std::collections::HashSet;
use std::fmt;

/// Why a document has no single reading. Nothing of it is quoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoReading {
    NotJson,
    RepeatedKey,
}

impl fmt::Display for NoReading {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NoReading::NotJson => "it is not JSON",
            NoReading::RepeatedKey => REPEATED,
        })
    }
}

const REPEATED: &str = "a key is repeated in an object, so readers may disagree about what it says";

/// `document` is JSON (and so UTF-8) in which no object, at any depth, has a
/// key twice, however it is escaped. Holds only the keys of the objects that
/// are open at one time.
pub fn check(document: &[u8]) -> Result<(), NoReading> {
    // `serde_json` does not check strings that it skips.
    let text = std::str::from_utf8(document).map_err(|_| NoReading::NotJson)?;
    let mut json = serde_json::Deserializer::from_str(text);
    match Keys.deserialize(&mut json).and_then(|()| json.end()) {
        Ok(()) => Ok(()),
        Err(e) if e.to_string().starts_with(REPEATED) => Err(NoReading::RepeatedKey),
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

struct Keys;

impl<'de> DeserializeSeed<'de> for Keys {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Keys {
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
        while a.next_element_seed(Keys)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        let mut seen = HashSet::new();
        while let Some(key) = a.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(A::Error::custom(REPEATED));
            }
            a.next_value_seed(Keys)?;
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
        assert_eq!(check("[".repeat(100_000).as_bytes()), Err(NoReading::NotJson));
        assert!(is_object(b" {}") && !is_object(b"[]"));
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
