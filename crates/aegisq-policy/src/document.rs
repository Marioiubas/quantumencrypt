//! Which kind of report a JSON document is. `aegisq diff`, `attest`,
//! `verify` and `policy check` all ask here: when two of them decide it for
//! themselves, a document can be one kind for the check and another for the
//! reader, and what the check looks for is not what is read (CB-1).

use serde::de::{Deserializer, Error, IgnoredAny, MapAccess, Visitor};
use serde::Deserialize;
use std::fmt;

/// How a document is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Document {
    /// It has a top-level `bomFormat`, whatever else it has and whatever that
    /// says: read as a CycloneDX CBOM, or refused as one.
    Cbom,
    /// Any other object: read as a native report, or refused as one.
    Native,
}

impl Document {
    /// The kind of `bytes`. An error if it is no JSON object, or has the
    /// deciding member twice. A `bomFormat` of null is none.
    pub fn of(bytes: &[u8]) -> Result<Document, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

impl<'de> Deserialize<'de> for Document {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Document;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Document, A::Error> {
                let mut bom_format: Option<Option<IgnoredAny>> = None;
                while let Some(key) = map.next_key::<std::borrow::Cow<str>>()? {
                    if key != "bomFormat" {
                        map.next_value::<IgnoredAny>()?;
                    } else if bom_format.replace(map.next_value()?).is_some() {
                        return Err(A::Error::duplicate_field("bomFormat"));
                    }
                }
                Ok(if bom_format.flatten().is_some() { Document::Cbom } else { Document::Native })
            }
        }
        d.deserialize_map(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_bom_format_decides() {
        for (doc, want) in [
            ("{}", Document::Native),
            (r#"{"runs": [], "BomFormat": "CycloneDX"}"#, Document::Native),
            (r#"{"bomFormat": null, "components": []}"#, Document::Native),
            (r#"{"a": {"bomFormat": 1}, "findings": []}"#, Document::Native),
            (r#"{"tool": "aegisq", "findings": [], "bomFormat": 1}"#, Document::Cbom),
            (r#"{"runs": [], "bom\u0046ormat": "x"}"#, Document::Cbom),
        ] {
            assert_eq!(Document::of(doc.as_bytes()).unwrap(), want, "{doc}");
        }
        for bad in ["[]", "1", "", "{", r#"{"bomFormat": null, "bomFormat": 1}"#, r#"{"bomFormat": 1, "bomFormat": null}"#] {
            assert!(Document::of(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
