use super::*;
use crate::ScanStats;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use std::time::{Duration, Instant};

const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

fn scan(name: &str, bytes: &[u8]) -> (Vec<Finding>, ScanStats) {
    let mut stats = ScanStats::default();
    let f = crate::scan_bytes(name, bytes, NOW, &mut stats);
    (f, stats)
}

fn is_private(f: &Finding) -> bool {
    matches!(f.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. })
}

/// `n` bytes that are no key: a counter, spread out.
fn fake(n: usize) -> Vec<u8> {
    (0..n as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect()
}

/// A tag, a length and the parts.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag];
    match body.len() {
        n @ 0..=0x7f => out.push(n as u8),
        n @ 0x80..=0xff => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(body);
    out
}

/// A key blob of Windows of 1024 bits: type 7 is a private key, 6 a public one.
fn windows_blob(kind: u8, algorithm: u32, magic: &[u8; 4]) -> Vec<u8> {
    let rest = if magic == b"DSS2" { fake(320) } else { [&[1, 0, 1, 0][..], &fake(576)].concat() };
    [&[kind, 2, 0, 0][..], &algorithm.to_le_bytes(), magic, &1024u32.to_le_bytes(), &rest].concat()
}

/// A PVK file with that blob and 8 bytes of salt.
fn pvk(encrypted: u8, blob: &[u8]) -> Vec<u8> {
    let length = (blob.len() as u32).to_le_bytes();
    [&[0x1e, 0xf1, 0xb5, 0xb0, 0, 0, 0, 0, 1, 0, 0, 0, encrypted, 0, 0, 0, 8, 0, 0, 0][..], &length, &[7; 8], blob].concat()
}

const RSA_ID: &[u8] = &[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 5, 0];

fn number(n: usize) -> Vec<u8> {
    der(2, &[&[0x5a], &fake(n - 1)])
}

/// Private keys in DER with values that are none, by format.
fn fake_der() -> [(&'static str, Vec<u8>); 6] {
    let half = number(128);
    let rsa = der(0x30, &[&[2, 1, 0], &number(256), &[2, 3, 1, 0, 1], &number(256), &half, &half, &half, &half, &half]);
    let dsa = der(0x30, &[&[2, 1, 0], &number(257), &number(32), &number(256), &number(256), &number(32)]);
    let pbes2 = [6u8, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 5, 13];
    [
        ("PKCS#8", der(0x30, &[&[2, 1, 0], &der(0x30, &[RSA_ID]), &der(4, &[&rsa])])),
        ("PKCS#8", der(0x30, &[&[2, 1, 0], &der(0x30, &[&[6, 3, 0x2b, 0x65, 0x70]]), &der(4, &[&der(4, &[&fake(32)])])])),
        ("PKCS#8 (encrypted)", der(0x30, &[&der(0x30, &[&pbes2, &der(0x30, &[&fake(60)])]), &der(4, &[&fake(200)])])),
        ("SEC1 EC", der(0x30, &[&[2, 1, 1], &der(4, &[&fake(32)]), &der(0xa0, &[&[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]])])),
        ("PKCS#1 RSA", rsa),
        ("DSA", dsa),
    ]
}

fn pem(label: &str, body: &[u8]) -> String {
    let lines: Vec<String> = STANDARD.encode(body).as_bytes().chunks(64).map(|c| String::from_utf8_lossy(c).into()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

fn spki() -> Vec<u8> {
    let key = der(0x30, &[&number(256), &[2, 3, 1, 0, 1]]);
    der(0x30, &[&der(0x30, &[RSA_ID]), &der(3, &[&[0], &key])])
}

/// A file, its content, and the names of the private keys to be found in it.
fn private_forms() -> Vec<(&'static str, Vec<u8>, Vec<String>)> {
    let (b64, url) = (|n| STANDARD.encode(fake(n)), |n| URL_SAFE_NO_PAD.encode(fake(n)));
    let (d, n) = (url(32), url(256));
    let one = |format: &str| vec![format!("private key ({format})")];
    let bech32 =
        |n: usize| -> String { fake(n).iter().map(|b| char::from(b"QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"[usize::from(b % 32)])).collect() };
    let pkcs8 = &fake_der()[0].1;
    let key_pem = pem("PRIVATE KEY", pkcs8);
    let secret = STANDARD.encode(&key_pem);
    let folded: String = secret.as_bytes().chunks(76).map(|c| format!("    {}\n", String::from_utf8_lossy(c))).collect();
    let bundle = STANDARD.encode(format!("{}{key_pem}", pem("PUBLIC KEY", &spki())));
    let packet = |ty: u8, body: &[u8]| [&[0x80 | ty << 2 | 1, (body.len() >> 8) as u8, body.len() as u8], body].concat();
    let rsa_secret = |n| packet(5, &[&[4, 0x68, 1, 2, 3, 1, 8, 0], &fake(n)[..]].concat());
    let user = packet(13, b"test key");
    let mut out = vec![
        ("k.jwk", format!(r#"{{"kty":"EC","crv":"P-256","x":"{d}","y":"{d}","d":"{d}"}}"#), one("JWK, EC")),
        ("k.json", format!(r#"{{"d": "{d}", "e": "AQAB", "n": "{n}", "kty": "RSA"}}"#), one("JWK, RSA")),
        ("k.json", format!(r#"{{"kty":"OKP","crv":"Ed25519","d":"{d}","x":"{d}"}}"#), one("JWK, OKP")),
        ("k.json", format!(r#"{{"kty":"AKP","alg":"ML-DSA-65","pub":"{n}","priv":"{d}"}}"#), one("JWK, AKP")),
        ("k.json", format!(r#"{{"kty":"oct","alg":"HS256","k":"{d}"}}"#), one("JWK, oct")),
        // A set, a key in a string, in a program, and one cut off.
        (
            "jwks.json",
            format!(r#"{{"keys":[{{"kty":"EC","x":"{d}"}},{{"kty":"EC","d":"{d}"}},{{"kty":"RSA","oth":{{"a":1}},"d":"{n}"}}]}}"#),
            vec!["private key (JWK, EC)".into(), "private key (JWK, RSA)".into()],
        ),
        (".env", format!(r#"JWK="{{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"{d}\"}}""#), one("JWK, EC")),
        ("k.js", format!("const k = {{ kty: 'EC', crv: 'P-256', d: '{d}' }};\n"), one("JWK, EC")),
        ("k.rb", format!("k = {{ 'kty' => 'EC', 'd' => '{d}' }}\n"), one("JWK, EC")),
        ("k.json", format!(r#"{{"kty":"EC","d":"{d}","#), one("JWK, EC")),
        // V1-8: other ways to write the same members, and a bracket in a text.
        ("k.cs", format!(r#"var k = @"{{""kty"":""EC"",""crv"":""P-256"",""d"":""{d}""}}";"#), one("JWK, EC")),
        ("k.cs", format!(r#"var k = new JsonWebKey {{ Kty = "EC", Crv = "P-256", D = "{d}" }};"#), one("JWK, EC")),
        ("k.py", format!("k = dict(kty='EC', crv='P-256', d='{d}')\n"), one("JWK, EC")),
        ("k.py", format!("k = JWK(kty=\"oct\", k=\"{d}\")\n"), one("JWK, oct")),
        ("k.php", format!("$k = ['kty' => 'EC', 'd' => '{d}'];\n"), one("JWK, EC")),
        ("K.java", format!("var k = Map.of(\"kty\", \"EC\", \"d\", \"{d}\");\n"), one("JWK, EC")),
        ("k.kt", format!("val k = mapOf(\"kty\" to \"EC\", \"d\" to \"{d}\")\n"), one("JWK, EC")),
        ("k.json", format!(r#"{{"kty":"EC","kid":"a (b","key_ops":["sign"],"d":"{d}"}}"#), one("JWK, EC")),
        ("k.json", format!(r#"{{"kid":"a) b] [","kty":"EC","d":"{d}"}}"#), one("JWK, EC")),
        ("k.txt", format!(r#"{{"kty":"EC","kid":"a (b","d":"{d}","#), one("JWK, EC")),
        // U1A-1: a bracket in a comment or in a text, with an outer one open.
        ("k.js", format!("addKey({{\n  // 1) the signing key\n  kty: \"EC\", crv: \"P-256\",\n  d: \"{d}\",\n}});\n"), one("JWK, EC")),
        ("k.js", format!("add([{{\n  /* a] b) c}} */\n  kty: \"EC\",\n  d: \"{d}\",\n}}]);\n"), one("JWK, EC")),
        ("k.js", format!("add([{{\n  // a}} it's\n  kty: \"EC\",\n  d: \"{d}\",\n}}]);\n"), one("JWK, EC")),
        ("k.js", format!(r#"load({{"kty":"EC","kid":"prod :)","d":"{d}"}});"#), one("JWK, EC")),
        ("k.js", format!(r#"x = [{{"kty":"EC","kid":"prod ]","d":"{d}"}}];"#), one("JWK, EC")),
        ("k.json", format!(r#"[{{"kty":"EC","kid":"prod ]","d":"{d}"}}]"#), one("JWK, EC")),
        ("k.json", format!(r#"[{{"kty":"EC","kid":"prod }}","d":"{d}"}}]"#), one("JWK, EC")),
        ("k.json", format!(r#"[{{"kty":"EC","kid":"it's a }}","d":"{d}"}}]"#), one("JWK, EC")),
        ("k.js", format!(r#"f("{{\"kty\":\"EC\",\"kid\":\"a )}}]\",\"d\":\"{d}\"}}")"#), one("JWK, EC")),
        ("k.cs", format!(r#"F(@"{{""kty"":""EC"",""kid"":""a )}}]"",""d"":""{d}""}}");"#), one("JWK, EC")),
        ("k.php", format!("f(['kty' => 'EC', 'kid' => 'a ]', 'd' => '{d}']);\n"), one("JWK, EC")),
        ("k.py", format!("f(dict(kty='EC', kid=':)', d='{d}'))\n"), one("JWK, EC")),
        ("k.py", format!("f({{\n  # 1) it's here\n  'kty': 'EC',\n  'd': '{d}',\n}})\n"), one("JWK, EC")),
        ("k.js", format!("// {{ kty: 'EC', d: '{d}' }}\n"), one("JWK, EC")),
        ("k.js", format!("a = {{kty: 'EC', d: '{d}'}}; {} x();", "{".repeat(80)), one("JWK, EC")),
        ("k.js", format!("a = {{kty: 'EC', d: '{d}', {} x();", "{".repeat(80)), one("JWK, EC")),
        // U1A-5: backticks and bytes.
        ("k.js", format!("k = {{kty: `EC`, crv: `P-256`, d: `{d}`}};\n"), one("JWK, EC")),
        ("k.py", format!("k = {{'kty': 'oct', 'k': b'{d}'}}\n"), one("JWK, oct")),
        // U1X-4: a member on each line.
        ("k.yaml", format!("jwk:\n  kty: 'OKP'\n  crv: 'Ed25519'\n  d: '{d}'\n"), one("JWK, OKP")),
        ("k.yaml", format!("\u{feff}kty: EC\r\ncrv: P-256 # the curve\r\n\r\n# a\r\nd: {d}\r\n"), one("JWK, EC")),
        (
            "k.yaml",
            format!("keys:\n- kty: EC\n  x: {d}\n- kty: RSA\n  key_ops:\n    - sign\n  \"d\": \"{n}\"\n- d: {d}\n- alg: HS256\n  k: {d}\n  kty: oct\n"),
            vec!["private key (JWK, RSA)".into(), "private key (JWK, oct)".into()],
        ),
        ("k.yaml", format!("k:\n  kty: EC\n  d: >-\n    {d}\n  use: sig\n"), one("JWK, EC")),
        ("k.yaml", format!("k:\n  d:\n    \"{d}\"\n  kty: EC\n"), one("JWK, EC")),
        ("k.toml", format!("[jwk]\nkty = \"EC\"\ncrv = \"P-256\"\nd = \"{d}\"\n[x]\na = 1\n"), one("JWK, EC")),
        ("k.tf", format!("k = {{\n  kty = \"EC\"\n  d   = \"{d}\"\n}}\n"), one("JWK, EC")),
        ("app.properties", format!("jwk.kty=EC\njwk.crv=P-256\njwk.d={d}\n"), one("JWK, EC")),
        // U1X-6: a whole WireGuard file in a string.
        ("k.json", format!(r#"{{"wg":"[Interface]\nPrivateKey = {}\nListenPort = 1\n"}}"#, b64(32)), one("WireGuard")),
        ("k.c", format!("char *c = \"[Interface]\\n\"\n  \"PrivateKey={}\\n\";\n", b64(32)), one("WireGuard")),
        // Kubernetes: in one line, in a block, a certificate and a key in one
        // value; a kubeconfig; a value with a line end first.
        ("s.yaml", format!("kind: Secret\ndata:\n  tls.key: {secret}\n"), one("PKCS#8, base64")),
        ("s.yaml", format!("kind: Secret\ndata:\n  tls.key: |\n{folded}  x: y\n"), one("PKCS#8, base64")),
        ("s.json", format!(r#"{{"data":{{"tls.pem":"{bundle}"}}}}"#), one("PKCS#8, base64")),
        ("config", format!("users:\n- user:\n    client-key-data: {secret}\n"), one("PKCS#8, base64")),
        ("s.yaml", format!("k: {}\n", STANDARD.encode(format!("\n{}", pem("EC PRIVATE KEY", &fake(100))))), one("SEC1 EC, base64")),
        ("s.yaml", format!("k: {}\n", STANDARD.encode(format!("\r\n{}", pem("OPENSSH PRIVATE KEY", &fake(100))))), one("OpenSSH, base64")),
        (
            "p12.yaml",
            format!("k: {}\n", STANDARD.encode(der(0x30, &[&[2, 1, 3], &der(0x30, &[&fake(90)])]))),
            one("PKCS#12 key store, base64"),
        ),
        (
            "jks.yaml",
            format!("k: {}\n", STANDARD.encode([&[0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2, 0, 0, 0, 1][..], &fake(90)].concat())),
            one("Java key store (JKS), base64"),
        ),
        (
            "k.xml",
            format!("<RSAKeyValue><Modulus>{0}</Modulus><Exponent>AQAB</Exponent><P>{1}</P><D>{0}</D></RSAKeyValue>", b64(256), b64(128)),
            one("XML"),
        ),
        ("k.cs", format!(r#"var x = "<RSAKeyValue><Modulus>{0}</Modulus><D>{0}</D></RSAKeyValue>";"#, b64(256)), one("XML")),
        ("web.config", format!("&lt;RSAKeyValue&gt;&lt;D&gt;{}&lt;/D&gt;&lt;/RSAKeyValue&gt;", b64(256)), one("XML")),
        ("key.txt", format!("# created: 2026-12-24\n# public key: age1xyz\nAGE-SECRET-KEY-1{}\n", bech32(58)), one("age")),
        ("deploy.sh", format!("export SOPS_AGE_KEY=AGE-SECRET-KEY-1{}\n", bech32(58)), one("age")),
        ("key.txt", format!("AGE-SECRET-KEY-PQ-1{}\n", bech32(58)), one("age")),
        ("wg0.conf", format!("[Interface]\nPrivateKey = {}\nListenPort = 51820\n", b64(32)), one("WireGuard")),
        // V1-4: with a comment after the value, and other white space.
        ("wg0.conf", format!("[Interface]\nPrivateKey = {} # alice\nListenPort = 1\n", b64(32)), one("WireGuard")),
        ("wg0.conf", format!("[Interface]\r\nprivatekey={}#alice's = key\r\nListenPort = 1\r\n", b64(32)), one("WireGuard")),
        ("wg0.conf", format!("[Interface]\n\t# PrivateKey\t=\t{}\t;\n", b64(32)), one("WireGuard")),
        ("wg0.conf", format!("[Interface]\nPrivateKey = {} #", b64(32)), one("WireGuard")),
        ("Kexample.private", format!("Private-key-format: v1.3\nAlgorithm: 13\nPrivateKey: {}\n", b64(32)), one("DNSSEC")),
        ("k.txt", "Created: 20261224T000000\nKey: (private-key (ecc (curve Ed25519)(q #40#)(d #00#)))\n".into(), one("GnuPG")),
        // PuTTY where a line does not start with it (U1b-11).
        ("k.json", r#"{"k":"PuTTY-User-Key-File-3: ssh-ed25519\r\nEncryption: none\r\n"}"#.into(), one("PuTTY")),
        ("k.yaml", "k: \"PuTTY-User-Key-File-2: ssh-rsa\\nEncryption: none\\n\"\n".into(), one("PuTTY")),
        ("k.py", "# PuTTY-User-Key-File-2: ssh-rsa\n# Encryption: none\n".into(), one("PuTTY")),
        ("k.ppk", "\u{feff}PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\n".into(), one("PuTTY")),
        ("k.json", r#"{"k":"---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nTESTONLY"}"#.into(), one("ssh.com")),
    ]
    .into_iter()
    .map(|(name, text, want)| (name, text.into_bytes(), want))
    .collect::<Vec<_>>();
    for (format, key) in fake_der() {
        let run = STANDARD.encode(&key);
        let want = one(&format!("{format}, base64 without a PEM header"));
        out.push((".env", format!("A=1\nJWT_KEY={run}\n").into_bytes(), want.clone()));
        out.push(("app.properties", format!("certificate=x\nkey={run}\n").into_bytes(), want.clone()));
        let lines: Vec<_> = run.as_bytes().chunks(64).map(|c| String::from_utf8_lossy(c)).collect();
        out.push(("server.key", format!("{}\n", lines.join("\n")).into_bytes(), want));
    }
    let new_format = [&[0xc5, 0xc1, 0x08, 6, 0x68, 1, 2, 3, 27, 0, 0, 0, 32][..], &fake(0x1c8 - 10)].concat();
    // U1X-5: the key files of Windows, whatever they are called.
    for (algorithm, magic) in [(0xa400u32, b"RSA2"), (0x2400, b"RSA2"), (0x2200, b"DSS2")] {
        let blob = windows_blob(7, algorithm, magic);
        for name in ["k.snk", "k.bin", "k.dat", "k"] {
            out.push((name, blob.clone(), one("MSBLOB")));
        }
        out.push(("k.pvk", pvk(0, &blob), one("PVK")));
        out.push(("k", pvk(1, &blob), one("PVK (encrypted)")));
    }
    out.push(("secring.gpg", [rsa_secret(900), user.clone()].concat(), one("OpenPGP, binary")));
    out.push(("k.gpg", new_format, one("OpenPGP, binary")));
    out.push(("two.gpg", [rsa_secret(900), user, rsa_secret(300)].concat(), [one("OpenPGP, binary"), one("OpenPGP, binary")].concat()));
    out.push(("0A.key", [b"(21:protected-private-key(3:rsa(1:n257:".as_slice(), &fake(300)].concat(), one("GnuPG")));
    out
}

/// U1b-10: every one of these gave no finding and a complete scan. The
/// evidence and the notes hold no piece of the value.
#[test]
fn private_keys_without_a_pem_header_are_found_and_not_shown() {
    let wide = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    for (name, bytes, want) in private_forms() {
        let text = wide(&bytes);
        let (f, stats) = scan(name, &bytes);
        let got: Vec<String> = f.iter().filter(|f| is_private(f)).map(Finding::name).collect();
        assert_eq!(got, want, "{name}: {}", &text[..boundary(&text, 160)]);
        assert_eq!(stats.skipped_unreadable, 0, "{name}: {got:?}");
        assert_eq!(stats.files_scanned, 1, "{name}");
        for f in f.iter().filter(|f| is_private(f)) {
            let shown = serde_json::to_string(f).unwrap();
            // Fourteen characters in a row of the file, except those of its
            // header or of a member's name.
            let chars: Vec<char> = text.chars().collect();
            for w in chars.windows(14) {
                let w: String = w.iter().collect();
                let key = w.chars().any(|c| c.is_ascii_digit()) && w.chars().all(|c| c.is_ascii_alphanumeric() || "+/_-".contains(c));
                assert!(!key || w.to_ascii_lowercase().contains("-key-") || !shown.contains(&w), "{name}: {w} in {shown}");
            }
            assert!(f.notes.iter().any(|n| n == NOT_READ), "{shown}");
            assert_eq!(f.detector, "pem.private-key");
        }
    }
}

#[test]
fn the_algorithm_and_the_line_of_a_key_are_given_where_its_shape_says_them() {
    let of = |name: &str, bytes: &[u8]| {
        let (f, _) = scan(name, bytes);
        (f[0].algorithm.as_ref().map(|a| a.name.clone()).unwrap_or_default(), f[0].location.line)
    };
    let d = URL_SAFE_NO_PAD.encode(fake(32));
    assert_eq!(of("k.json", format!("{{\n\n\"kty\":\"EC\",\"crv\":\"P-384\",\"d\":\"{d}\"}}").as_bytes()), ("ECDSA-P384".into(), Some(3)));
    assert_eq!(of("k.json", format!(r#"{{"kty":"OKP","crv":"X25519","d":"{d}"}}"#).as_bytes()), ("X25519".into(), Some(1)));
    assert_eq!(of("k.json", format!(r#"{{"kty":"AKP","alg":"ML-DSA-65","priv":"{d}"}}"#).as_bytes()), ("ML-DSA-65".into(), Some(1)));
    // No free text as an algorithm.
    assert_eq!(of("k.json", format!(r#"{{"kty":"OKP","crv":"RSA","d":"{d}"}}"#).as_bytes()), (String::new(), Some(1)));
    assert_eq!(of("k.yaml", format!("a:\n  crv: P-384\n  kty: EC\n  d: {d}\n").as_bytes()), ("ECDSA-P384".into(), Some(3)));
    assert_eq!(of("k.js", format!("f({{crv: 'P-384', kid: 'a }}',\nkty: 'EC', d: '{d}'}})").as_bytes()), ("ECDSA-P384".into(), Some(2)));
    assert_eq!(of("k.snk", &windows_blob(7, 0x2400, b"RSA2")), ("RSA-1024".into(), Some(1)));
    assert_eq!(of("k.bin", &windows_blob(7, 0x2200, b"DSS2")), ("DSA-1024".into(), Some(1)));
    let wg = format!("[Interface]\nPrivateKey = {}\n", STANDARD.encode(fake(32)));
    assert_eq!(of("wg0.conf", wg.as_bytes()), ("X25519".into(), Some(2)));
}

/// The public half of each form, a placeholder, words about it and a pattern
/// for it.
#[test]
fn public_forms_and_words_about_keys_are_no_private_keys() {
    let (d, n) = (URL_SAFE_NO_PAD.encode(fake(32)), URL_SAFE_NO_PAD.encode(fake(256)));
    let b64 = |n| STANDARD.encode(fake(n));
    let public = pem("PUBLIC KEY", &spki());
    let packet = [&[0x99, 1, 13, 4, 0x68, 1, 2, 3, 1, 8, 0][..], &fake(261)].concat();
    for (name, text) in [
        ("k.jwk", format!(r#"{{"kty":"EC","crv":"P-256","x":"{d}","y":"{d}"}}"#)),
        ("jwks.json", format!(r#"{{"keys":[{{"kty":"RSA","e":"AQAB","n":"{n}","kid":"{d}"}}],"d":"{d}"}}"#)),
        ("jwks.json", format!(r#"{{"keys":[{{"kty":"RSA","n":"{n}"}},{{"d":"{d}"}}]}}"#)),
        ("k.json", r#"{"kty":"EC","d":"..."}"#.into()),
        ("k.py", format!("k = dict(kty='EC', crv='P-256', x='{d}')\nj = dict(d='{d}')\n")),
        ("k.cs", format!(r#"var k = @"{{""kty"":""EC"",""x"":""{d}""}}";"#)),
        ("k.json", format!(r#"{{"required":["kty","d"],"a":{{"kty":"EC"}},"b":["d","{d}"]}}"#)),
        ("k.json", r#"{"kty":"EC","d":"<your private key>"}"#.into()),
        ("k.md", r#"The member `d` of a key with "kty": "EC" is private."#.into()),
        ("s.yaml", format!("kind: Secret\ndata:\n  pub: {}\n", STANDARD.encode(&public))),
        ("s.py", "HEADER = 'LS0tLS1CRUdJTi'\nif 'LS0tLS1CRUdJTiBQUklWQVRF' in text: pass\n".into()),
        ("k.txt", format!("AAAA {}\n", STANDARD.encode(spki()))),
        ("k.xml", format!("<RSAKeyValue><Modulus>{}</Modulus><Exponent>AQAB</Exponent></RSAKeyValue><D>{}</D>", b64(256), b64(256))),
        ("k.xml", "<RSAKeyValue><Modulus/><D></D></RSAKeyValue>".into()),
        ("k.txt", "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kudzx2testonly\nAGE-SECRET-KEY-1...\n".into()),
        ("wg0.conf", format!("[Peer]\nPublicKey = {}\n", b64(32))),
        ("wg0.conf", "[Interface]\nPrivateKey = <key>\n".into()),
        ("k.md", "The first line is `PuTTY-User-Key-File-2: ssh-rsa` in the old format.\n".into()),
        ("k.md", "A file with ---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ---- is one of ssh.com.\n".into()),
        ("k.go", "type PrivateKey = ed25519.PrivateKey\n".into()),
        ("k.txt", format!("{}\n", STANDARD.encode(der(0x30, &[&fake(120)])))),
        // The members of two keys, and names in a program.
        ("k.yaml", format!("keys:\n- kty: EC\n  x: {d}\n- d: {d}\n")),
        ("k.yaml", format!("a:\n  kty: EC\nb:\n  d: {d}\n")),
        ("k.yaml", format!("a:\n  kty: EC\n  b:\n    d: {d}\n")),
        ("k.toml", format!("[a]\nkty = \"EC\"\n[b]\nd = \"{d}\"\n")),
        ("k.properties", format!("a.kty=EC\nb.d={d}\n")),
        ("k.yaml", "kty: EC\nd: <43 characters>\n".into()),
        ("k.py", "kty = RSA\nd = private_exponent_of_the_key\n".into()),
        ("k.js", format!("f({{ // 1) x\n kty: 'EC', x: '{d}' }}, {{ d: '{d}' }})")),
        ("k.json", format!(r#"{{"wg":"[Peer]\nPublicKey = {}\n"}}"#, b64(32))),
    ] {
        let (f, _) = scan(name, text.as_bytes());
        assert!(!f.iter().any(is_private), "{name} {text}: {f:?}");
    }
    for bytes in [&packet[..], &[&packet[..], &packet].concat()] {
        assert!(!scan("pubring.gpg", bytes).0.iter().any(is_private));
    }
    // U1X-5: a public blob is no private key, and its name says that it is a
    // key: it counts as not read. So does a list of Kerberos keys.
    for (name, bytes) in
        [("k.snk", windows_blob(6, 0x2400, b"RSA1")), ("k.pvk", vec![0; 90]), ("krb5.keytab", [&[5, 2][..], &fake(90)].concat())]
    {
        let (f, stats) = scan(name, &bytes);
        assert_eq!((f.len(), stats.skipped_unreadable), (0, 1), "{name}: {f:?}");
    }
    for bytes in [
        &b"\x07\x02\0\0"[..],
        b"\x07\x02\0\0\0\x24\0\0RSA1\0\x04\0\0",
        b"\x1e\xf1\xb5\xb0\0\0\0\0",
        &[0x1e, 0xf1, 0xb5, 0xb0, 0, 0, 0, 0, 255, 255, 255, 255, 1, 0, 0, 0, 255, 255, 255, 255],
    ] {
        assert!(read_windows_key("k", bytes).is_none());
    }
    // What is behind a key is not hidden by it.
    let blob = windows_blob(7, 0x2400, b"RSA2");
    for key in [blob.clone(), pvk(1, &blob)] {
        assert_eq!(read_windows_key("k", &key).map(|r| (r.findings.len(), r.unread)), Some((1, 0)));
        let (f, stats) = scan("k.bin", &[&key[..], b"PK\x03\x04"].concat());
        assert_eq!((f.len(), stats.skipped_unreadable), (1, 1));
    }
    // Bytes that start as such a packet does, and are none.
    let mut other = fake(4000);
    other[0] = 0x95;
    assert!(read_openpgp("x.bin", &other).is_none());
    // After a key that was read, a damaged one counts as not read.
    let key = [0x95, 0, 8, 4, 0, 0, 0, 0, 1, 0, 0];
    let read = |damaged: &[u8]| read_openpgp("k.gpg", &[&key[..], damaged].concat()).map(|r| (r.findings.len(), r.unread));
    assert_eq!(read(&[]), Some((1, 0)));
    assert_eq!(read(&[0x95, 0, 2, 9, 9]), Some((1, 1)));
    assert_eq!(read(&[0x95, 0, 8, 4, 0, 0, 0, 0, 99, 0, 0]), Some((1, 1)));
}

/// PEM text as base64 that is public is read as in a PEM file, and what can
/// not be read is counted.
#[test]
fn public_pem_text_as_base64_is_read_or_counted() {
    let value = |label: &str, body: &[u8]| format!("a: 1\nk: {}\nz: 2\n", STANDARD.encode(pem(label, body)));
    let (f, stats) = scan("s.yaml", value("PUBLIC KEY", &spki()).as_bytes());
    assert_eq!((f.len(), stats.skipped_unreadable), (1, 0));
    assert_eq!((f[0].name().as_str(), f[0].location.line), ("public key (SPKI (PEM))", Some(2)));
    assert_eq!(f[0].algorithm.as_ref().unwrap().name, "RSA-2047");
    assert!(f[0].notes.iter().any(|n| n == SECRET_NOTE));
    for (label, body) in [("PUBLIC KEY", fake(300)), ("CERTIFICATE REQUEST", spki())] {
        let (f, stats) = scan("s.yaml", value(label, &body).as_bytes());
        assert_eq!((f.len(), stats.skipped_unreadable), (0, 1), "{label}");
    }
}

/// The body of a PEM block is no second key.
#[test]
fn a_key_with_a_header_is_found_once() {
    for (_, key) in fake_der() {
        let text = pem("PRIVATE KEY", &key);
        let escaped = text.replace('\n', "\\n");
        for (name, text) in [
            ("k.pem", text.clone()),
            ("k.txt", text.replace('\n', "\r\n")),
            ("k.json", format!("{{\"k\":\"{escaped}\"}}")),
            ("k.py", text.lines().map(|l| format!("  \"{l}\\n\" +\n")).collect()),
            ("k.txt", text.replace('\n', "\\u000a")),
        ] {
            assert_eq!(scan(name, text.as_bytes()).0.iter().filter(|f| is_private(f)).count(), 1, "{name} {text}");
        }
    }
}

#[test]
fn keys_past_the_limit_are_counted() {
    let d = URL_SAFE_NO_PAD.encode(fake(32));
    let one = format!("{{\"kty\":\"EC\",\"d\":\"{d}\"}}\n");
    let (f, stats) = scan("k.json", one.repeat(MAX_FINDINGS + 5).as_bytes());
    assert_eq!((f.len(), stats.skipped_unreadable), (MAX_FINDINGS, 1));
}

/// Pieces of a JWK and of a header that are cheap alone, mixed.
#[test]
fn mixed_pieces_of_a_key_form_are_read_in_linear_time() {
    let pieces = [
        "{",
        "}",
        "(",
        ")",
        "[",
        "]",
        "\"kty\":\"EC\",",
        "d='",
        "PrivateKey = ",
        " ",
        "\n",
        "# ",
        "private-key",
        "\\",
        "\"",
        "BEGIN ",
        "'",
        "`",
        "//",
        "/*",
        "*/",
        "- ",
        "d: \n",
        "kty: EC\n",
        "a.d=1\n",
        "\"\"",
    ];
    // One input for all that goes with a piece: many short runs would measure
    // the other work of the machine.
    for first in pieces {
        let pair = |second: &str, n: usize| {
            let mixed = format!("{first}{second}").repeat(n / (first.len() + second.len()));
            format!("{}{}kty {mixed}", first.repeat(n / first.len()), second.repeat(n / second.len()))
        };
        crate::growth::assert_linear(
            &format!("{first:?} and the others"),
            2 << 10,
            |n| pieces.iter().filter(|p| **p != first).map(|second| pair(second, n)).collect::<String>(),
            |text| {
                read_other_keys("many.txt", text, NOW);
            },
        );
    }
}

/// 2 MiB of one piece: of a header, a brace, a key, base64.
#[test]
fn two_mebibytes_of_a_key_form_are_read_in_linear_time() {
    let d = URL_SAFE_NO_PAD.encode(fake(32));
    let run = STANDARD.encode(&fake_der()[1].1);
    let public = STANDARD.encode(pem("PUBLIC KEY", &fake(40)));
    let shapes = [
        "{\"kty\":".to_string(),
        "kty{".into(),
        "}kty".into(),
        "\"d\":\"".into(),
        format!("{{\"kty\":\"EC\",\"d\":\"{d}\"}}"),
        "PuTTY-User-Key-File-2: ssh-rsa ".into(),
        "PuTTY-User-Key-File-2: x\n".into(),
        "PrivateKey = ".into(),
        "privatekey\n".into(),
        "AGE-SECRET-KEY-1".into(),
        "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQ".into(),
        "(private-key (".into(),
        "<RSAKeyValue>".into(),
        "<RSAKeyValue><D>".into(),
        "LS0tLS1CRUdJTi".into(),
        "LS0tLS1CRUdJTiBQUklWQVRF".into(),
        "0tLS0tQkVHSU4g".into(),
        format!("{public} "),
        format!("{run}\n"),
        "MIIE".into(),
        format!("M{} ", "A".repeat(63)),
        "-----BEGIN PRIVATE KEY-----MIIE".into(),
        "-----\"  \"BEGIN".into(),
        "-----BEGIN \"+\"".into(),
        "-----BEGIN \u{dc} PRIVATE KEY-----".into(),
        "\\u002d".into(),
        "&#45;".into(),
    ];
    for shape in shapes {
        let text = shape.repeat((2 << 20) / shape.len());
        let started = Instant::now();
        read_other_keys("many.txt", &text, NOW);
        read_pem_text("many.txt", &text, NOW);
        let took = started.elapsed();
        assert!(took < Duration::from_secs(8), "{shape}: {took:?}");
    }
    let packets = [0x95, 0, 8, 4, 0, 0, 0, 0, 1, 0, 0].repeat((2 << 20) / 11);
    let started = Instant::now();
    assert_eq!(read_openpgp("k.gpg", &packets).unwrap().findings.len(), MAX_FINDINGS);
    assert!(started.elapsed() < Duration::from_secs(8));
}

/// A character of several bytes at any place, white space among them.
#[test]
fn a_key_may_have_any_character_anywhere() {
    let d = URL_SAFE_NO_PAD.encode(fake(32));
    let wg = STANDARD.encode(fake(32));
    let texts = [
        format!("f({{ // a)\n kty: 'EC', \"kid\": `x ]`, /* }} */ d: '{d}' }})"),
        format!("\u{feff}a:\n- kty: EC\n  d: >-\n    {d}\n- k: {d} # x\nj.kty=oct\n"),
        format!(r#"x = "{{\"kty\":\"EC\",\"d\":\"{d}\"}}" "PrivateKey = {wg}\n""#),
        format!(r#"@"{{""kty"":""EC"",""d"":""{d}""}}""#),
    ];
    for text in texts {
        for c in ['\u{20ac}', '\u{85}', '\u{a0}', '\u{2003}', '\u{3000}'] {
            for (at, old) in text.char_indices() {
                read_other_keys("k", &format!("{}{c}{}", &text[..at], &text[at..]), NOW);
                read_other_keys("k", &format!("{}{c}{}", &text[..at], &text[at + old.len_utf8()..]), NOW);
            }
        }
    }
}
