//! Calls that end early, in every language: after each of its characters, and
//! with every short row of signs behind it. The scan catches a panic. It
//! counts the file as not read, or, for one in the syntax analysis, as read by
//! line rules only, so the counts show it. Tests check arithmetic, which a
//! release build does not.
//!
//! Found by fuzzing: a quotation mark alone as the argument of a call without
//! brackets in Ruby.

use aegisq_discovery::{scan_bytes_with, ScanStats};

/// Signs that open, close or part something in one of the languages, and a
/// character of two bytes.
const SIGNS: [&str; 22] =
    ["'", "\"", "`", "(", ")", "[", "]", "{", "}", ",", ";", ":", "=", ".", "*", "/", "\\", "#", "$", " ", "\n", "\u{e9}"];

/// A file and calls in it, each with an argument that can be left out.
const CALLS: [(&str, &str, &[&str]); 11] = [
    (
        "a.rb",
        "require 'openssl'\n",
        &[
            "OpenSSL::Digest.new 'MD5'",
            "OpenSSL::Digest.new('MD5')",
            "OpenSSL::HMAC.new k, 'MD5' if x",
            "OpenSSL::HMAC.digest 'MD5', k, d",
            "OpenSSL::PKey.generate_key \"RSA\", rsa_keygen_bits: 1024",
            "OpenSSL::PKey::RSA.new 1024",
            "Digest::MD5.hexdigest \"#{x}\"",
        ],
    ),
    (
        "a.py",
        "import hashlib, jwt\nfrom Crypto.Cipher import AES\n",
        &[
            "hashlib.new(name='md5')",
            "hashlib.new(f\"md{n}\")",
            "AES.new(k, AES.MODE_ECB)",
            "jwt.encode(p, k, algorithm='RS256')",
            "hashlib.md5(b'''x''')",
        ],
    ),
    (
        "A.java",
        "import java.security.*;\n",
        &[
            "Cipher.getInstance(\"DES/ECB/PKCS5Padding\");",
            "KeyPairGenerator.getInstance(\"RSA\").initialize(1024);",
            "MessageDigest.getInstance(\"\"\"\nMD5\"\"\");",
        ],
    ),
    ("a.kt", "import java.security.*\n", &["val d = MessageDigest.getInstance(\"MD${n}\")", "val c = Cipher.getInstance(\"DES\")"]),
    (
        "a.js",
        "const crypto = require('crypto');\n",
        &[
            "crypto.createHash('md5')",
            "crypto.createHash(`md${n}`)",
            "crypto.subtle.importKey('raw', k, { name: 'HMAC', hash: 'SHA-1' }, 1)",
            "crypto.generateKeyPairSync('rsa', { modulusLength: 1024 })",
        ],
    ),
    ("a.ts", "import { createHash as h } from 'crypto';\n", &["h('md5').update(x as string)", "h<string>(`md5`)"]),
    (
        "a.c",
        "#include <openssl/evp.h>\n",
        &["EVP_get_digestbyname(\"MD5\");", "EVP_MD_fetch(NULL, \"MD5\", NULL);", "RSA_generate_key_ex(r, 1024, e, 0);"],
    ),
    (
        "A.cs",
        "using System.Security.Cryptography;\n",
        &[
            "HashAlgorithm.Create(\"MD5\");",
            "HashAlgorithm.Create($@\"MD{n}\");",
            "CryptoConfig.CreateFromName(\"\"\"MD5\"\"\");",
            "RSA.Create(1024);",
            "#if A\nMD5.Create();\n#endif",
        ],
    ),
    (
        "a.php",
        "<?php\n",
        &["hash('md5', $d);", "hash(\"md$n\", $d);", "openssl_encrypt($d, 'des-ede3-cbc', $k);", "hash(<<<A\nmd5\nA, $d);"],
    ),
    ("a.go", "package a\nimport \"crypto/md5\"\n", &["var x = md5.New()", "k, _ := rsa.GenerateKey(rand.Reader, 1024)", "h := `md5`"]),
    ("a.rs", "use md5::Md5;\n", &["let h = Md5::new();", "RsaPrivateKey::new(&mut rng, 1024)", "Hasher::new(r#\"md5\"#)"]),
];

/// The calls that failed, of `text` as it is and with a line after it.
fn failing(path: &str, text: &str, out: &mut Vec<String>) -> usize {
    let mut scans = 0;
    for text in [text.to_string(), format!("{text}\nx = 1\n")] {
        for syntax in [true, false] {
            let mut stats = ScanStats::default();
            scan_bytes_with(path, text.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, syntax, &mut stats);
            scans += 1;
            if stats.skipped_unreadable > 0 || stats.syntax_fallbacks > 0 {
                out.push(format!("{path}, syntax analysis {syntax}: {text:?}"));
            }
        }
    }
    scans
}

/// Every row of up to `most` signs.
fn rows(most: u32) -> Vec<String> {
    let mut all = vec![String::new()];
    let mut from = 0;
    for _ in 0..most {
        let to = all.len();
        for n in from..to {
            all.extend(SIGNS.iter().map(|s| format!("{}{s}", all[n])).collect::<Vec<_>>());
        }
        from = to;
    }
    all
}

fn check(most: u32) {
    let rows = rows(most);
    let threads: Vec<_> = CALLS
        .iter()
        .map(|&(path, head, calls)| {
            let rows = rows.clone();
            std::thread::spawn(move || {
                let (mut out, mut scans) = (Vec::new(), 0);
                for call in calls {
                    // A row of signs behind each place where a sign or a word ends.
                    for (end, _) in call.char_indices().chain([(call.len(), ' ')]) {
                        let word = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
                        let within = word(call[..end].chars().next_back()) && word(call[end..].chars().next());
                        for row in rows.iter().take(if within { 1 } else { usize::MAX }) {
                            scans += failing(path, &format!("{head}{}{row}", &call[..end]), &mut out);
                        }
                    }
                }
                (out, scans)
            })
        })
        .collect();
    let (mut out, mut scans) = (Vec::new(), 0);
    for t in threads {
        let (o, s) = t.join().expect("no panic leaves the scan");
        out.extend(o);
        scans += s;
    }
    assert!(scans > 10_000, "{scans}");
    println!("{scans} scans, {} failed", out.len());
    assert!(out.is_empty(), "{} of {scans} scans failed, such as\n{}", out.len(), out[..out.len().min(40)].join("\n"));
}

/// Rows of one sign, or of as many as `AEGISQ_CUT_SHORT` says: two take under
/// a minute, three about a quarter of an hour.
#[test]
fn a_call_that_ends_early_is_no_fault() {
    check(std::env::var("AEGISQ_CUT_SHORT").ok().and_then(|n| n.parse().ok()).unwrap_or(1));
}

/// Every input that is kept for the fuzz target that reads one file as a scan
/// does, of all kinds: each cut off where a word or a sign ends, with one sign
/// behind it. With `AEGISQ_CUT_SHORT` set, at every byte, and also with the rest
/// after the sign. The input that found the quotation mark is one of them.
#[test]
fn a_file_of_any_kind_that_ends_early_is_no_fault() {
    let deep = std::env::var_os("AEGISQ_CUT_SHORT").is_some();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/scan_file");
    let mut inputs: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .expect("the corpus is there")
        .map(|e| e.expect("an entry"))
        .map(|e| (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).expect("an input")))
        .collect();
    inputs.sort();
    assert!(inputs.iter().any(|(name, _)| name == "regression-quotation-mark-alone") && inputs.len() > 25, "{}", inputs.len());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failed = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|threads| {
        for _ in 0..4 {
            threads.spawn(|| {
                while let Some((name, input)) = inputs.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                    let word = |c: Option<&u8>| c.is_some_and(u8::is_ascii_alphanumeric);
                    for end in (1..=input.len()).filter(|end| deep || !(word(input.get(end - 1)) && word(input.get(*end)))) {
                        for sign in [""].into_iter().chain(SIGNS) {
                            for rest in if deep { vec![&b""[..], &input[end..]] } else { vec![&b""[..]] } {
                                let data = [&input[..end], sign.as_bytes(), rest].concat();
                                if std::panic::catch_unwind(|| aegisq_discovery::fuzz::fuzz_scan_file(&data)).is_err() {
                                    failed
                                        .lock()
                                        .expect("no panic with it")
                                        .push(format!("{name} at {end}, {sign:?}, {} more", rest.len()));
                                }
                            }
                        }
                    }
                }
            });
        }
    });
    let failed = failed.into_inner().expect("no panic with it");
    assert!(failed.is_empty(), "{} failed, such as\n{}", failed.len(), failed[..failed.len().min(40)].join("\n"));
}
