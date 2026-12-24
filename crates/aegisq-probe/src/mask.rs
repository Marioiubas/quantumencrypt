//! Keeps a proxy's credentials out of reports. They are sent to the proxy in
//! clear text, so a server or a proxy that echoes them would bring them into
//! a banner, an error text or an algorithm name, where no general rule for
//! secrets can recognise them (U6-F9).
//!
//! What is masked: both values in full, and any part of at least [`PIECE`]
//! characters, whatever the case. An encoded, reversed or otherwise changed
//! copy is not recognised, nor is a shorter part, unless the text was cut off
//! in the middle of the value and says so with `…` or `...`. A text cut
//! without that mark, such as an SSH banner at its 256 bytes, can show up to
//! seven characters of a value.

use crate::socks::{self, Credentials};
use aegisq_core::untrusted::{is_unsafe_char, REDACTED};

/// A part of a value this long is masked, too.
const PIECE: usize = 8;
/// A value shorter than this is masked only as a word of its own: `svc` in
/// `svcs` is chance.
const SHORT: usize = 4;

/// The username and password sent to a target's proxy, or nothing.
#[derive(Default)]
pub(crate) struct Credential(Vec<Vec<char>>);

/// As two texts are compared: case aside, and with every character the
/// probe's readers replace by a space already replaced.
fn fold(c: char) -> char {
    if is_unsafe_char(c) {
        ' '
    } else {
        c.to_ascii_lowercase()
    }
}

impl Credential {
    /// Read back from the request that carries them (RFC 1929), the only
    /// place [`Credentials`] shows its values.
    pub(crate) fn of(c: Option<&Credentials>) -> Self {
        let Some(c) = c else { return Self::default() };
        let request = socks::auth_request(c);
        let field = |b: &[u8]| {
            let (&n, rest) = b.split_first()?;
            rest.split_at_checked(usize::from(n)).map(|(v, rest)| (v.to_vec(), rest.to_vec()))
        };
        let mut values = Vec::new();
        if let Some((user, rest)) = request.get(1..).and_then(field) {
            values.push(user);
            values.extend(field(&rest).map(|(pass, _)| pass));
        }
        Credential(
            values
                .iter()
                .map(|v| String::from_utf8_lossy(v).trim().chars().map(fold).collect())
                .filter(|v: &Vec<char>| !v.is_empty())
                .collect(),
        )
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `s` with [`REDACTED`] in place of the values and their parts.
    pub(crate) fn hide(&self, s: &str) -> String {
        if self.is_empty() {
            return s.to_string();
        }
        let text: Vec<char> = s.chars().collect();
        let folded: Vec<char> = text.iter().copied().map(fold).collect();
        let mut hidden = vec![false; text.len()];
        for value in &self.0 {
            mark(&folded, value, &mut hidden);
        }
        let mut out = String::with_capacity(s.len());
        for (i, c) in text.iter().enumerate() {
            if !hidden[i] {
                out.push(*c);
            } else if i == 0 || !hidden[i - 1] {
                out.push_str(REDACTED);
            }
        }
        out
    }
}

/// Mark in `hidden` where `text` holds `value` or a part of it.
fn mark(text: &[char], value: &[char], hidden: &mut [bool]) {
    let least = value.len().min(PIECE);
    let word = |i: Option<&char>| i.is_some_and(|c| c.is_alphanumeric());
    // run[j]: how many characters before and at `text[i]` equal those before
    // and at `value[j]`.
    let mut run = vec![0usize; value.len()];
    for (i, c) in text.iter().enumerate() {
        for j in (0..value.len()).rev() {
            let before = if j == 0 { 0 } else { run[j - 1] };
            run[j] = if value[j] == *c { before + 1 } else { 0 };
            if run[j] < least {
                continue;
            }
            let from = i + 1 - least;
            let alone = !word(from.checked_sub(1).and_then(|p| text.get(p))) && !word(text.get(i + 1));
            if value.len() >= SHORT || alone {
                hidden[from..=i].fill(true);
            }
        }
    }
    // A text cut to its limit may end in the first characters of the value.
    for i in 0..text.len() {
        if text[i] != '…' && !text[i..].starts_with(&['.', '.', '.']) {
            continue;
        }
        if let Some(n) = (SHORT - 1..value.len().min(i + 1)).rev().find(|n| text[i - n..i] == value[..*n]) {
            hidden[i - n..i].fill(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds(user: &str, pass: &str) -> Credential {
        Credential::of(Some(&Credentials::new(user, pass).unwrap()))
    }

    #[test]
    fn values_and_their_parts_are_masked() {
        let c = creds("bastion-reader", "tiger lily 42!");
        for (said, shown) in [
            ("535 bad login bastion-reader:tiger lily 42!", "535 bad login [REDACTED]:[REDACTED]"),
            ("SSH-2.0-BASTION-READER", "SSH-2.0-[REDACTED]"),
            ("the end of it: ger lily 42", "the end of it: [REDACTED]"),
            ("cut: bastio...", "cut: [REDACTED]..."),
            ("cut: tige…", "cut: [REDACTED]…"),
            ("a tiger, a lily and a bastion", "a tiger, a lily and a bastion"),
            ("nothing here…", "nothing here…"),
        ] {
            assert_eq!(c.hide(said), shown, "{said}");
        }
    }

    #[test]
    fn a_short_value_is_masked_as_a_word() {
        let c = creds("svc", "pw");
        assert_eq!(c.hide("user svc: pwd pw svcs"), "user [REDACTED]: pwd [REDACTED] svcs");
    }

    #[test]
    fn values_with_control_or_other_bytes_are_found_in_the_cleaned_text() {
        let c = Credential::of(Some(&Credentials::new("a\tuser\u{202e}name", vec![b'p', 0xff, b'a', b's', b's']).unwrap()));
        assert_eq!(c.hide("a user name"), "[REDACTED]");
        assert_eq!(c.hide(&String::from_utf8_lossy(b"x p\xffass")), "x [REDACTED]");
    }

    #[test]
    fn without_credentials_text_is_unchanged() {
        assert_eq!(Credential::of(None).hide("a: b"), "a: b");
    }
}
