//! What the readers of JSON reports and CBOMs share: an object is read only
//! from an object, and an error names a place, never a value.

use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::marker::PhantomData;
use std::ops::Deref;

/// A `T` read from a JSON object. A derived `Deserialize` also accepts an
/// array with the fields in order, so a list in the wrong place would be
/// read, and shown, as the fields it does not name.
pub(crate) struct Obj<T>(pub(crate) T);

impl<T> Deref for Obj<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Obj<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = Obj<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Obj<T>, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Obj)
            }
        }
        d.deserialize_map(V(PhantomData))
    }
}

/// `e` without anything of the document. serde quotes the value it did not
/// expect, in full: in a CBOM that can be key material in the wrong field.
/// What it expected instead, and the names of fields, are AegisQ's own words.
pub fn json_error(e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let text = e.to_string();
    let ours = ["missing field `", "duplicate field `", crate::diff::UNSUPPORTED_SCHEMA].iter().any(|p| text.starts_with(p));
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

    #[derive(Debug, Deserialize)]
    struct T {
        #[allow(dead_code)]
        a: Option<u32>,
        #[allow(dead_code)]
        b: u32,
    }

    #[test]
    fn an_object_is_read_only_from_an_object() {
        assert_eq!(serde_json::from_str::<Obj<T>>(r#"{"a": 1, "b": 2}"#).ok().map(|t| t.b), Some(2));
        assert_eq!(serde_json::from_str::<T>("[1, 2]").unwrap().b, 2, "what a derived reader accepts");
        assert!(serde_json::from_str::<Obj<T>>("[1, 2]").is_err());
        assert!(serde_json::from_str::<Vec<Option<Obj<T>>>>(r#"[null, {"b": 2}]"#).is_ok());
    }

    #[test]
    fn an_error_never_quotes_the_document() {
        let error = |s: &str| json_error(&serde_json::from_str::<Obj<T>>(s).err().unwrap());
        for bad in [
            r#"{"a": "MARKER, expected MARKER at line 9", "b": 1}"#,
            r#""MARKER""#,
            r#"["MARKER"]"#,
            r#"{"b": "MARKER"}"#,
            r#"{"MARKER": 1, "b": MARKER}"#,
            r#"{"MARKER"#,
        ] {
            let e = error(bad);
            assert!(!e.contains("MARKER"), "{e}");
        }
        assert_eq!(error("{\n \"a\": \"x\"}"), "a value of another kind stands where u32 is expected at line 2 column 9");
        assert!(error("{}").starts_with("missing field `b`"));
    }
}
