//! No text ends the program because a character of more than one byte stands
//! at an unlucky place: code that steps "one byte on" from a character, or
//! counts bytes from the end of a text, cuts such a character in two, which
//! is a panic. Each input here is read again with such a character at every
//! place, instead of every character, and around every word.

use aegisq_core::algorithm::identify_all;
use aegisq_core::untrusted::{markdown_text, redact, safe_message};

/// `s` with `c` put in at every place, in place of every character, and
/// around every word and every pair of neighbouring words.
fn variants(s: &str, c: char) -> Vec<String> {
    let mut out = Vec::new();
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    for (at, ch) in s.char_indices() {
        let next = at + ch.len_utf8();
        out.push(format!("{}{c}{}", &s[..at], &s[at..]));
        out.push(format!("{}{c}{}", &s[..at], &s[next..]));
        if !word(ch) || s[..at].ends_with(word) {
            continue;
        }
        let end = |from: usize| s[from..].find(|ch| !word(ch)).map_or(s.len(), |i| from + i);
        let first = end(at);
        out.push(format!("{}{c}{}{c}{}", &s[..at], &s[at..first], &s[first..]));
        if let Some(gap) = s[first..].find(word) {
            let second = end(first + gap);
            out.push(format!("{}{c}{}{c}{}", &s[..at], &s[at..second], &s[second..]));
        }
    }
    out.push(format!("{s}{c}"));
    out
}

const TEXTS: &[&str] = &[
    r#"if (password.equals("abc")) { h.update(token.compareTo("x")); }"#,
    r#"k = password.eq("abc", y)"#,
    r#"h = hashlib.md5(os.getenv("AUTH_TOKEN", "a1b2c3d4e5f6a7b8"))"#,
    r#"const c = createCipheriv("aes-256-gcm", Buffer.from("00112233445566778899aabbccddeeff", 'hex'), iv);"#,
    r#"new SecretKeySpec("0123456789abcdef".getBytes(), "AES"); mac.init(new Key(secret));"#,
    r#"postgres://user:hunter2@db.example.org:5432/x?sslmode=require&password=abc#frag"#,
    "-----BEGIN RSA PRIVATE KEY-----\\nMIIEpAIBAAKCAQEA\\n-----END RSA PRIVATE KEY-----",
    r#"{"password": "abc", "api_key": 'sk-abcdef0123456789abcdef', key: `v${ secret }`}"#,
    "export DB_PASSWORD=\"abc def\" ; mysql --password=abc -u root --api-key 'x y'",
    "Authorization: Bearer abcdef0123456789abcdef0123456789",
    r##"let k = r#"token"#; x = format!("{password}"); m = b"0011\x00\u0041"; // secret: abc"##,
    "$secret ?? 'abc'; $pw .= 'def'; f('k' => 'v', :key => \"w\")",
    "ssl_ciphers 'ECDHE-RSA-AES128-SHA:!RC4:@STRENGTH'; ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAA u@h",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, RSA-2048, HMAC-SHA-256, ML-KEM-768+X25519",
];

#[test]
fn a_character_of_several_bytes_may_stand_anywhere() {
    let mut read = 0;
    for text in TEXTS {
        for c in ['\u{20ac}', '\u{e9}', '\u{fffd}', '\u{1f511}'] {
            for v in variants(text, c) {
                let shown = redact(&v);
                assert!(shown.chars().count() <= v.chars().count() + 400);
                std::hint::black_box((markdown_text(&v), safe_message(&v), identify_all(&v)));
                read += 1;
            }
        }
    }
    assert!(read > 8_000, "{read}");
}

/// The input that a fuzzing run found, and what it shows: the name of the
/// receiver is the one before the method, wherever other characters stand.
#[test]
fn the_receiver_of_a_comparison_is_found_between_other_characters() {
    for call in ["password.equals", "password.\u{20ac}equals\u{20ac}", "password.equals\u{20ac}", "\u{fffd}password.eq\u{fffd}"] {
        let shown = redact(&format!("if ({call}(\"plainword\")) {{ md5(x); }}"));
        assert!(!shown.contains("plainword"), "{shown}");
    }
    assert!(redact("if (label.equals(\"plainword\")) { md5(x); }").contains("plainword"));
}
