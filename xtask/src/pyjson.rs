//! JSON as Python's `json` module reads and writes it: objects keep their key
//! order (a repeated key keeps its first place and takes its last value), and
//! output matches `json.dumps` byte for byte for the separators, indentation,
//! `sort_keys` and `ensure_ascii` the ported scripts used.
//!
//! Integers are kept exactly (as 64-bit values). Other numbers are 64-bit
//! floats, written as Python's `repr` writes them (the shortest digits that
//! read back to the same value, `1e-05` and `1e+16` past Python's limits, and
//! `.0` on an integral value).

use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

#[derive(Clone, Debug, Default, PartialEq)]
pub enum J {
    #[default]
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    pub fn get(&self, key: &str) -> Option<&J> {
        match self {
            J::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut J> {
        match self {
            J::Obj(m) => m.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Set `key`, keeping its place if it is already there (Python `d[k] = v`).
    pub fn set(&mut self, key: &str, value: J) {
        if let J::Obj(m) = self {
            match m.iter_mut().find(|(k, _)| k == key) {
                Some(slot) => slot.1 = value,
                None => m.push((key.to_string(), value)),
            }
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&Vec<J>> {
        match self {
            J::Arr(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_i128(&self) -> Option<i128> {
        match self {
            J::Int(i) => Some(i128::from(*i)),
            J::UInt(u) => Some(i128::from(*u)),
            _ => None,
        }
    }

    /// Python truthiness.
    pub fn truthy(&self) -> bool {
        match self {
            J::Null | J::Bool(false) => false,
            J::Bool(true) => true,
            J::Int(i) => *i != 0,
            J::UInt(u) => *u != 0,
            J::Float(f) => *f != 0.0,
            J::Str(s) => !s.is_empty(),
            J::Arr(a) => !a.is_empty(),
            J::Obj(o) => !o.is_empty(),
        }
    }
}

impl<'de> Deserialize<'de> for J {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = J;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON")
            }
            fn visit_unit<E>(self) -> Result<J, E> {
                Ok(J::Null)
            }
            fn visit_bool<E>(self, b: bool) -> Result<J, E> {
                Ok(J::Bool(b))
            }
            fn visit_i64<E>(self, i: i64) -> Result<J, E> {
                Ok(J::Int(i))
            }
            fn visit_u64<E>(self, u: u64) -> Result<J, E> {
                Ok(i64::try_from(u).map(J::Int).unwrap_or(J::UInt(u)))
            }
            fn visit_f64<E>(self, f: f64) -> Result<J, E> {
                Ok(J::Float(f))
            }
            fn visit_str<E>(self, s: &str) -> Result<J, E> {
                Ok(J::Str(s.to_string()))
            }
            fn visit_string<E>(self, s: String) -> Result<J, E> {
                Ok(J::Str(s))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<J, A::Error> {
                let mut v = Vec::new();
                while let Some(x) = seq.next_element()? {
                    v.push(x);
                }
                Ok(J::Arr(v))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<J, A::Error> {
                let mut obj = J::Obj(Vec::new());
                while let Some((k, v)) = map.next_entry::<String, J>()? {
                    obj.set(&k, v);
                }
                Ok(obj)
            }
        }
        d.deserialize_any(V)
    }
}

pub fn parse(bytes: &[u8]) -> Result<J, String> {
    serde_json::from_slice(bytes).map_err(|e| e.to_string())
}

/// A float as Python's `repr` (and so `json.dumps`) writes it.
pub fn float_repr(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    // Rust's `{:e}` gives the shortest round-tripping digits, as Python does.
    let sci = format!("{:e}", f.abs());
    let (mant, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    let sign = if f < 0.0 { "-" } else { "" };
    if !(-4..16).contains(&exp) {
        let (head, tail) = digits.split_at(1);
        let frac = if tail.is_empty() { String::new() } else { format!(".{tail}") };
        let esign = if exp < 0 { '-' } else { '+' };
        return format!("{sign}{head}{frac}e{esign}{:02}", exp.abs());
    }
    let n = digits.len() as i32;
    let body = if exp < 0 {
        format!("0.{}{digits}", "0".repeat((-exp - 1) as usize))
    } else if exp + 1 >= n {
        format!("{digits}{}.0", "0".repeat((exp + 1 - n) as usize))
    } else {
        let (a, b) = digits.split_at((exp + 1) as usize);
        format!("{a}.{b}")
    };
    format!("{sign}{body}")
}

/// A string as Python writes it with `ensure_ascii=True` (or False).
fn quote(s: &str, ascii: bool, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (ascii && (c as u32) > 0x7e) => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The `json.dumps` options the ported scripts used.
#[derive(Clone, Copy)]
pub struct Style {
    /// `indent=` (None: everything on one line).
    pub indent: Option<usize>,
    /// The item separator, `", "` or `","` (with an indent, Python ends the
    /// line after it and drops its trailing space).
    pub item: &'static str,
    /// The key separator, `": "` or `":"`.
    pub key: &'static str,
    pub sort_keys: bool,
    /// `ensure_ascii=` (False: only `"`, `\\` and control characters are escaped).
    pub ascii: bool,
}

/// `json.dumps(v)`.
pub const DEFAULT: Style = Style { indent: None, item: ", ", key: ": ", sort_keys: false, ascii: true };
/// `json.dumps(v, separators=(",", ":"))`.
pub const COMPACT: Style = Style { indent: None, item: ",", key: ":", sort_keys: false, ascii: true };

pub fn dumps(v: &J, style: Style) -> String {
    let mut out = String::new();
    write(v, style, 0, &mut out);
    out
}

fn write(v: &J, st: Style, depth: usize, out: &mut String) {
    let newline = |out: &mut String, depth: usize| {
        if let Some(n) = st.indent {
            out.push('\n');
            out.push_str(&" ".repeat(n * depth));
        }
    };
    let item = if st.indent.is_some() { st.item.trim_end() } else { st.item };
    match v {
        J::Null => out.push_str("null"),
        J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        J::Int(i) => out.push_str(&i.to_string()),
        J::UInt(u) => out.push_str(&u.to_string()),
        J::Float(f) => out.push_str(&float_repr(*f)),
        J::Str(s) => quote(s, st.ascii, out),
        J::Arr(a) if a.is_empty() => out.push_str("[]"),
        J::Obj(o) if o.is_empty() => out.push_str("{}"),
        J::Arr(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(item);
                }
                newline(out, depth + 1);
                write(x, st, depth + 1, out);
            }
            newline(out, depth);
            out.push(']');
        }
        J::Obj(o) => {
            let mut entries: Vec<&(String, J)> = o.iter().collect();
            if st.sort_keys {
                entries.sort_by(|a, b| a.0.cmp(&b.0));
            }
            out.push('{');
            for (i, (k, x)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(item);
                }
                newline(out, depth + 1);
                quote(k, st.ascii, out);
                out.push_str(st.key);
                write(x, st, depth + 1, out);
            }
            newline(out, depth);
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_keep_their_order_and_a_repeated_key_its_first_place() {
        let v = parse(br#"{"b": 1, "a": [true, null, "x"], "b": 2}"#).unwrap();
        assert_eq!(dumps(&v, COMPACT), r#"{"b":2,"a":[true,null,"x"]}"#);
        assert_eq!(dumps(&v, DEFAULT), r#"{"b": 2, "a": [true, null, "x"]}"#);
        assert_eq!(dumps(&v, Style { sort_keys: true, ..DEFAULT }), r#"{"a": [true, null, "x"], "b": 2}"#);
    }

    #[test]
    fn ensure_ascii_false_escapes_only_quotes_backslashes_and_controls() {
        let v = J::Str("a\"\\\n\u{1}\u{7f}é€😀".into());
        assert_eq!(dumps(&v, Style { ascii: false, ..DEFAULT }), "\"a\\\"\\\\\\n\\u0001\u{7f}é€😀\"");
    }

    #[test]
    fn indentation_is_pythons() {
        let v = parse(br#"{"a": {"b": [1, 2], "c": {}, "d": []}, "e": "f"}"#).unwrap();
        assert_eq!(
            dumps(&v, Style { indent: Some(1), ..DEFAULT }),
            "{\n \"a\": {\n  \"b\": [\n   1,\n   2\n  ],\n  \"c\": {},\n  \"d\": []\n },\n \"e\": \"f\"\n}"
        );
    }

    #[test]
    fn strings_are_ascii_escaped_as_python_does() {
        let v = J::Str("a\"\\\n\r\t\u{8}\u{c}\u{1}\u{7f}é€😀".into());
        assert_eq!(dumps(&v, DEFAULT), r#""a\"\\\n\r\t\b\f\u0001\u007f\u00e9\u20ac\ud83d\ude00""#);
    }

    #[test]
    fn integers_are_exact() {
        let v = parse(b"[-9223372036854775808, 18446744073709551615, 0]").unwrap();
        assert_eq!(dumps(&v, COMPACT), "[-9223372036854775808,18446744073709551615,0]");
    }

    #[test]
    fn floats_are_written_as_python_repr_writes_them() {
        // Each pair: the value, and Python 3's repr(float(value)).
        let cases = [
            (1.5, "1.5"),
            (1e3, "1000.0"),
            (0.1, "0.1"),
            (1.0 / 3.0, "0.3333333333333333"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (0.000012345, "1.2345e-05"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (1.5e16, "1.5e+16"),
            (123456789012345.6, "123456789012345.6"),
            (1e300, "1e+300"),
            (5e-324, "5e-324"),
            (-2.5, "-2.5"),
            (-0.0, "-0.0"),
            (0.0, "0.0"),
            (0.857143, "0.857143"),
            (f64::INFINITY, "Infinity"),
            (f64::NAN, "NaN"),
        ];
        for (v, want) in cases {
            assert_eq!(float_repr(v), want, "{v:e}");
        }
        let v = parse(b"[0.5, 1e-7, 2.0]").unwrap();
        assert_eq!(dumps(&v, COMPACT), "[0.5,1e-07,2.0]");
    }
}
