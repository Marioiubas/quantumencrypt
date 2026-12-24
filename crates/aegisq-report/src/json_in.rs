//! What the readers of JSON reports and CBOMs share: an object is read only
//! from an object, and an error names a place, never a value.

use aegisq_core::one_reading;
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

/// [`one_reading::json_error`], which lets nothing of the document through,
/// and the one error of this crate that has no place in it.
pub fn json_error(e: &serde_json::Error) -> String {
    match e.to_string() {
        ours if ours == crate::diff::UNSUPPORTED_SCHEMA => ours,
        _ => one_reading::json_error(e),
    }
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
