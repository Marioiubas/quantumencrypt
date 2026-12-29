use super::*;

mod eighteenth;
mod eleventh;
mod fifteenth;
mod forms;
mod fourteenth;
mod languages;
mod settings;
mod seventeenth;
mod shapes;
mod sixteenth;
mod tenth;
mod thirteenth;
mod twelfth;

/// Lines with a secret in them, and the secret. Every value is made up; the
/// long ones say so where their alphabet allows it.
fn secret_lines() -> Vec<(String, Vec<String>)> {
    let b64 = "QUVHSVNRLUZBS0UtS0VZLUJPRFktTk9ULUEtS0VZ+x9/Qm8=";
    let url = "xG-93_kQvT0pZr7-WmYb2_Ls8Hd4Nf6Jc1Ua5Ee9Ig";
    let hex = "4d1f9ac07be25d8836b1c4e97a02f35d";
    let colons = "4d:1f:9a:c0:7b:e2:5d:88:36:b1:c4:e9:7a:02:f3:5d";
    let one = |line: String, secret: &str| (line, vec![secret.to_string()]);
    let mut v = vec![
        one(format!("key = \"{b64}\""), b64),
        one(format!("blob = '{url}'"), url),
        one(format!("var x = \"{hex}\";"), hex),
        one(format!("cipher = AES.new(bytes.fromhex(\"{hex}\"), AES.MODE_GCM)"), hex),
        one(format!("fp {colons} md5"), colons),
        one(format!("{{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"{url}\"}}"), url),
        one("{\"kty\":\"oct\",\"k\":\"abc\"}".into(), "\"abc\""),
        one(format!("-----BEGIN PRIVATE KEY-----{b64}"), b64),
        one(format!("k = \"-----BEGIN RSA PRIVATE KEY-----\\n{b64}\\n-----END RSA PRIVATE KEY-----\""), b64),
        one("hashlib.md5(x); password = \"hunter2\"".into(), "hunter2"),
        one("DB_PASSWORD=correcthorse".into(), "correcthorse"),
        one("password: correcthorse".into(), "correcthorse"),
        one("cfg['client_secret'] = 'tiger-lily'".into(), "tiger-lily"),
        one("hmac.new(b\"tiger-lily\", msg, hashlib.md5)".into(), "tiger-lily"),
        one("crypto.createHmac('sha1', 'tiger-lily').update(x)".into(), "tiger-lily"),
        one("jwt.sign(claims, 'tiger-lily', { algorithm: 'HS256' })".into(), "tiger-lily"),
        one("new SecretKeySpec(\"tiger-lily\".getBytes(), \"DES\")".into(), "tiger-lily"),
        one("redis://user:tigerlily@db.internal/0".into(), "tigerlily"),
        one("const API_KEY: &str = \"tiger-lily\";".into(), "tiger-lily"),
        one("const signingKey: string = 'tiger-lily'".into(), "tiger-lily"),
        one("var hmacKey []byte = []byte(\"tiger-lily\")".into(), "tiger-lily"),
        one("static const char key[] = \"tiger-lily\";".into(), "tiger-lily"),
        one("'app_key' => 'tiger-lily',".into(), "tiger-lily"),
        one("code k3xq-97zt-pw4m-zz81-qq0d ok".into(), "k3xq-97zt-pw4m-zz81-qq0d"),
        one(format!("url = https://{url}@git.internal/x"), url),
        one("Authorization: Bearer abcdef0123456789zz".into(), "abcdef0123456789zz"),
    ];
    for prefix in
        ["sk-proj-", "sk-ant-api03-", "ghp_", "github_pat_", "glpat-", "xoxb-", "AIza", "hf_", "gsk_", "npm_", "sk_live_", "whsec_"]
    {
        let body = "Zq7k3m9x2wFAKEc0T4vB8nJ5hL1sD6gR2pYx";
        v.push((format!("client({prefix}{body}) # md5"), vec![body.to_string()]));
    }
    v.push(one("id = AKIAZQ7K3M9X2WFAKEC0".into(), "ZQ7K3M9X2WFAKEC0"));
    v.push((
        format!("t = eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlLXVzZXIifQ.{url}"),
        vec!["eyJhbGciOiJIUzI1NiJ9".into(), "eyJzdWIiOiJmYWtlLXVzZXIifQ".into(), url.into()],
    ));
    // Split by quotes, concatenation and escaped line ends: every part goes.
    for (join, close) in [("\" + \"", ""), ("\" \"", ""), ("\\n", ""), ("\" .\n \"", ""), ("\", \"", "")] {
        let parts: Vec<&str> = [&b64[..12], &b64[12..24], &b64[24..36]].to_vec();
        v.push((format!("x = \"{}\"{close}", parts.join(join)), parts.iter().map(ToString::to_string).collect()));
    }
    v.push(one("static k[] = {0x4d,0x1f,0x9a,0xc0,0x7b,0xe2,0x5d,0x88,0x36};".into(), "0x4d,0x1f,0x9a"));
    v.push(one("k := []byte{77, 31, 154, 192, 123, 226, 93, 136, 54}".into(), "77, 31, 154"));
    v.push(one("k = b\"\\x4d\\x1f\\x9a\\xc0\\x7b\\xe2\\x5d\\x88\\x36\"".into(), "\\x4d\\x1f"));
    v
}

/// No secret, and no 8 characters of one.
fn assert_gone(out: &str, secret: &str, from: &str) {
    let pieces = if secret.len() < 8 { vec![secret] } else { (0..=secret.len() - 8).map(|i| &secret[i..i + 8]).collect() };
    for p in pieces {
        assert!(!out.contains(p), "{p:?} of the secret is left in {out:?}, from {from:?}");
    }
}

#[test]
fn no_secret_shape_survives_an_excerpt_a_name_or_a_message() {
    for (line, secrets) in secret_lines() {
        for out in [redact(&line), safe_name(&line), safe_message(&line), safe_warning(&format!("a/b.py: {line}"))] {
            for s in &secrets {
                assert_gone(&out, s, &line);
            }
            assert!(out.contains(REDACTED), "{line:?} gave {out:?}");
        }
    }
}

#[test]
fn algorithms_and_code_stay_readable() {
    let mut changed = Vec::new();
    for line in [
        "rsa.generate_private_key(public_exponent=65537, key_size=2048)",
        "Cipher.getInstance(\"AES/ECB/PKCS5Padding\")",
        "Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\", \"SunJCE\")",
        "Signature.getInstance(\"SHA256withECDSA\", \"BouncyCastle\")",
        "crypto.createCipheriv('aes-256-gcm', key, iv)",
        "crypto.createHmac('sha256', key).digest('hex')",
        "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:!aNULL:!eNULL:!MD5;",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1;",
        "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256@libssh.org",
        "HostKeyAlgorithms ecdsa-sha2-nistp256-cert-v01@openssh.com,rsa-sha2-512",
        "Ciphers chacha20-poly1305@openssh.com,aes256-ctr",
        "from cryptography.hazmat.primitives.asymmetric import ec, padding",
        "SECP256R1",
        "brainpoolP256r1",
        "id-ecPublicKey",
        "sha512-256WithRSAEncryption",
        "key_algorithm = \"RSA\"",
        "token_signing_alg = \"HS256\"",
        "password_hash = hashlib.md5(password).hexdigest()",
        "secret = os.environ[\"X\"]",
        "key customer-token-signing: kty = \"EC\", crv = \"P-256K\"",
        "customer_master_key_spec = \"ECC_NIST_P256\"",
        "key: \"AES\"",
        "const jwt = require('jsonwebtoken'); jwt.sign(claims, key, { algorithm: 'RS256' })",
        "KeyPairGenerator.getInstance(\"EC\").initialize(new ECGenParameterSpec(\"secp256k1\"))",
        "node_modules/crypto-js/sha256.js",
        "RSA_generate_key_ex(rsa, 1024, e, NULL);",
        "EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048)",
        "EVP_aes_256_cbc_hmac_sha256()",
        "ClassicMcEliece6688128f",
        "SLH-DSA-SHAKE-256s",
        "SPHINCS+-SHA2-128f-simple",
        "1.2.840.113549.1.1.11",
        "serial 12:34:56:78:9a:bc",
        "2026-12-23 10:11:12",
        "arn:aws:kms:eu-central-1:111122223333:key/1c2d3e4f-0000-4000-8000-000000000001",
        "https://example.org/docs/key-management",
        "kty-spec sk-ssh-ed25519@openssh.com",
        "const X509_R_KEY_TYPE_MISMATCH: i32 = 115;",
        "pub type X509PrivateKeyUsageFlags = i32;",
        "sources: \"crypto/fipsmodule/aes/asm/aesv8-gcm-armv8.pl\"",
        "fn test_stream_cipher(cipher: &'static CipherRef) {",
        "TLS_DHE_RSA_WITH_SEED_CBC_SHA => 0x009a,",
        "crypto.subtle.importKey(\"jwk\", jwk, { name: \"ECDSA\" }, false, [\"verify\"]);",
        "`azurerm_key_vault_key`: `RSA-HSM` 2048",
        "static final String KEY = \"-----BEGIN PRIVATE KEY-----\\n\"",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN ... PRIVATE KEY-----",
    ] {
        if redact(line) != line {
            changed.push((line, redact(line)));
        }
    }
    assert!(changed.is_empty(), "changed by the excerpt rules: {changed:#?}");
}

#[test]
fn algorithm_text_is_names_and_sizes_only() {
    for s in ["AES/GCM/NoPadding", "SHA256withECDSA", "P-256", "2048", "65537", "1.3.132.0.34", "ES256", "x25519", "ECDHE+AESGCM:!aNULL"] {
        assert!(is_algorithm_text(s), "{s}");
    }
    for s in ["", "tiger-lily", "482913", "a b c d", "AES-tigerlily", "Zq7k3m9x2wF", "p4ssw0rd", "MD5 \u{202e}"] {
        assert!(!is_algorithm_text(s), "{s}");
    }
}

#[test]
fn a_message_keeps_a_digest_and_an_excerpt_does_not() {
    let d = "sha256:9513247648b49a6aa22cd4a4e284e6ca381518d074b406f0c414adf4353fd51e";
    assert_eq!(safe_message(d), d);
    assert_eq!(safe_warning(&format!("img.tar: layer {d} not read")), format!("img.tar: layer {d} not read"));
    assert!(redact(d).contains(REDACTED));
}

#[test]
fn an_excerpt_that_starts_inside_a_secret_shows_none_of_it() {
    let s = "k = \"QUVHSVNRLUZBS0UtS0VZLUJPRFktTk9ULUEtS0VZ\"; md5(x)";
    for start in 0..s.len() {
        let out = redact_from(s, start);
        assert_gone(&out, "QUVHSVNRLUZBS0UtS0VZLUJPRFktTk9ULUEtS0VZ", s);
    }
    assert_eq!(redact("key mrk-0123456789abcdef0123456789abcdef: SM2"), "key mrk-[REDACTED]: SM2");
    // And one that is cut inside a secret.
    let long = format!("{} {}", "x ".repeat(2020), "QUVHSVNRLUZBS0UtS0VZLUJPRFktTk9ULUEtS0VZ".repeat(8));
    assert!(!redact_from(&long, 3900).contains("QUVH"));
}

#[test]
fn a_long_line_is_read_once() {
    for unit in [
        "A",
        "\"a\" + ",
        "a:",
        "=",
        "\\",
        "-----BEGIN PRIVATE KEY-----",
        "://",
        "0x1f,",
        "(",
        "password=\"",
        "hmac(\"x\", ",
        "Zq7k3m9x2wF",
        "é\u{202e}",
        "eyJ.",
        "'",
        "secret=",
        "PRIVATE KEY----",
        "password=a ",
    ] {
        let line = unit.repeat((1 << 20) / unit.len());
        let t = std::time::Instant::now();
        for _ in 0..20 {
            assert!(redact(&line).chars().count() <= MAX_EXCERPT);
        }
        assert!(t.elapsed().as_secs_f32() < 2.0, "{unit:?}: 20 excerpts took {:?}", t.elapsed());
        let (name, message) = (safe_name(&line), safe_message(&line));
        assert!(name.chars().count() <= MAX_NAME && message.chars().count() <= MAX_MESSAGE);
        // Without a cut, the rules themselves are linear too.
        let t = std::time::Instant::now();
        let _ = mask_secrets(&line[..boundary(&line, line.len() / 4)]);
        assert!(t.elapsed().as_secs_f32() < 10.0, "{unit:?}: 256 KiB took {:?}", t.elapsed());
    }
}

#[test]
fn no_control_or_bidirectional_character_survives() {
    let hostile = "a\u{1b}[2J\u{9b}31m\u{7f}\r\nb\u{202e}c\u{2066}d\u{200b}e\u{2028}f\u{feff}g\0h\u{e0041}";
    for out in [
        redact(hostile),
        safe_name(hostile),
        safe_text(hostile, 100),
        safe_message(hostile),
        safe_warning(&format!("{hostile}: {hostile}")),
        markdown_text(hostile),
        markdown_code(hostile),
        sarif_text(hostile),
    ] {
        assert!(!out.contains(is_unsafe_char), "{out:?}");
        assert!(out.contains('a') && out.contains('h'), "{out:?}");
    }
    let doc = terminal_document(format!("{hostile}\nnext"));
    assert!(!doc.contains(|c| c != '\n' && is_unsafe_char(c)) && doc.ends_with("\nnext"));
}

#[test]
fn names_are_bounded() {
    let n = safe_name(&"née ".repeat(5000));
    assert_eq!(n.chars().count(), MAX_NAME);
    assert!(n.ends_with('…'));
    assert_eq!(safe_name("Example Root CA"), "Example Root CA");
    assert_eq!(safe_text("abcd", 4), "abcd");
}

#[test]
fn markdown_text_has_no_live_link_and_no_html() {
    assert_eq!(markdown_text("[x](https://evil.example)"), "\\[x\\]\\(https\\://evil.example\\)");
    assert_eq!(markdown_text("<img src=x>|&amp;`"), "\\<img src=x\\>\\|\\&amp;\\`");
    assert_eq!(markdown_text("www.evil.example WWW.evil"), "www\\.evil.example WWW\\.evil");
    assert_eq!(markdown_text("a@evil.example"), "a`@`evil.example");
    assert_eq!(markdown_text("@@name`@\\"), "`@@`name\\``@`\\\\");
    assert_eq!(markdown_text("ratio 1:2, v1.2"), "ratio 1:2, v1.2");
}

#[test]
fn markdown_code_cannot_be_closed_from_inside() {
    assert_eq!(markdown_code("src/a.rs"), "`src/a.rs`");
    assert_eq!(markdown_code("a|b"), "`a\\|b`");
    assert_eq!(markdown_code("a`<img>"), "`` a`<img> ``");
    assert_eq!(markdown_code("``"), "``` `` ```");
    assert_eq!(markdown_code(""), "");
}

#[test]
fn sarif_text_has_no_link() {
    assert_eq!(sarif_text("[x](https://evil.example)\\"), "\\[x\\](https://evil.example)\\\\");
}

#[test]
fn a_json_document_keeps_its_meaning() {
    let value = "a\u{202e}b\u{9b}c\u{7f}é\u{e0041}";
    let doc = json_document(serde_json::to_string(value).unwrap());
    assert!(!doc.contains(is_unsafe_char), "{doc:?}");
    assert!(doc.contains('é'));
    assert_eq!(serde_json::from_str::<String>(&doc).unwrap(), value);
}

/// Random text of the usual alphabets is masked. The bounds are what the
/// thresholds of `is_random` reach, with some room.
#[test]
fn random_text_is_recognised() {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 16) as usize
    };
    let lower = "abcdefghijklmnopqrstuvwxyz";
    let upper = lower.to_uppercase();
    let b64 = format!("{upper}{lower}0123456789+/");
    let url = format!("{upper}{lower}0123456789-_");
    let b32 = format!("{upper}234567");
    for (name, alphabet, len, missed_per_mille) in [
        ("base64", b64.as_str(), 22, 15),
        ("base64", b64.as_str(), 43, 1),
        ("base64url", url.as_str(), 22, 15),
        ("base64url", url.as_str(), 43, 1),
        ("base32", b32.as_str(), 32, 30),
        ("hex", "0123456789abcdef", 32, 0),
        ("hex", "0123456789ABCDEF", 64, 0),
    ] {
        let chars: Vec<char> = alphabet.chars().collect();
        let missed = (0..4000).filter(|_| !is_random(&(0..len).map(|_| chars[next() % chars.len()]).collect::<String>())).count();
        assert!(missed <= 4 * missed_per_mille, "{name} of {len}: {missed} of 4000 not recognised");
    }
}

/// A key was looked for after the first eight slashes only, and not after a
/// backslash when its prefix starts like an escaped line end (`\r8_`).
#[test]
fn a_key_deep_in_a_path_or_after_a_backslash_is_masked() {
    let body = "Q7mZ2vK9pL4xR8nW3tB6yH1cJ5dF0gS9wE4uT";
    for before in ["a/b/c/d/e/f/g/h/i/j/k/", "1+2+3+4+5+6+7+8+9+10+", "C:\\x\\"] {
        for prefix in ["sk-ant-", "hf_", "r8_", "npm_"] {
            let out = mask_secrets(&format!("{before}{prefix}{body}")).into_owned();
            assert!(!out.contains(&body[..8]), "{before}{prefix}: {out}");
        }
    }
    // The cost stays linear.
    for piece in ["/eyJ", "+sk-", "/a", "\\r8_", "/eyJabcdefgh"] {
        let text = piece.repeat(1 << 18);
        let started = std::time::Instant::now();
        mask_secrets(&text);
        assert!(started.elapsed() < std::time::Duration::from_secs(20), "{piece}: {:?}", started.elapsed());
    }
}

/// An invisible character is left out before the rules read a text, and is a
/// space in the excerpt: what follows it is masked if either reading asks for
/// it. Found by fuzzing.
#[test]
fn a_run_after_an_invisible_character_is_also_read_alone() {
    for c in ['\u{feff}', '\u{200b}', '\u{ad}'] {
        let text = format!("H{c}S256haIDENTIFIED BY");
        let shown = redact(&text);
        assert!(!shown.contains("S256haIDENTIFIED"), "{shown:?}");
        assert_eq!(redact(&shown), shown, "masking the excerpt again changes nothing");
        // As before, the character does not hide a token in two parts.
        let token = format!("x ghp_16C7e42F29{c}2c6912E7710c838347Ae178B4a y");
        assert!(!redact(&token).contains("16C7e42F29"), "{:?}", redact(&token));
    }
}
