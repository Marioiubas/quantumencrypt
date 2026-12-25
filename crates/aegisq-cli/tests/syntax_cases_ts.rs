//! End-to-end: TypeScript, TSX and JavaScript syntax rules on
//! examples/syntax-cases/ts and examples/syntax-cases/js. With syntax
//! analysis every case file produces exactly the listed findings: multi-line
//! calls and object literals are matched as one logical line, constants are
//! resolved within the file (also as object-literal property values), and
//! nothing is found in strings, template literals, regular expressions, JSX
//! text or comments. Line rules alone (`--no-syntax`) get several of these
//! wrong, which the second half of each test pins down.
#![cfg(feature = "ast")]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

type Found = Vec<(String, usize, String)>;

fn cases(dir: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/syntax-cases").join(dir)
}

fn scan(dir: &Path, extra: &[&str]) -> Value {
    let mut args = vec!["scan", dir.to_str().unwrap(), "-f", "json"];
    args.extend_from_slice(extra);
    let out = Command::new(env!("CARGO_BIN_EXE_aegisq")).args(&args).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

fn findings(dir: &Path, extra: &[&str]) -> Found {
    let r = scan(dir, extra);
    let mut v: Found = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["location"]["path"].as_str().unwrap().to_string(),
                f["location"]["line"].as_u64().unwrap() as usize,
                f["algorithm"]["name"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    v.sort();
    v
}

fn expect(rows: &[(&str, usize, &str)]) -> Found {
    let mut v: Found = rows.iter().map(|(p, l, n)| (p.to_string(), *l, n.to_string())).collect();
    v.sort();
    v
}

fn in_file(v: &Found, path: &str) -> Found {
    v.iter().filter(|(p, _, _)| p == path).cloned().collect()
}

#[test]
fn typescript_cases_produce_exactly_the_expected_findings() {
    let ast = findings(&cases("ts"), &[]);
    assert_eq!(
        ast,
        expect(&[
            // Fingerprint.tsx: the JSX attribute and text name MD5; only line 4 is code.
            ("Fingerprint.tsx", 4, "SHA-1"),
            // node-crypto.ts
            ("node-crypto.ts", 9, "RSA-1024"),    // generateKeyPairSync("rsa", {\n modulusLength: RSA_BITS
            ("node-crypto.ts", 17, "ECDSA-P256"), // generateKeyPairSync("ec", { namedCurve: "P-256" })
            ("node-crypto.ts", 21, "RSA"),        // createSign(\n "RSA-SHA1",\n)
            ("node-crypto.ts", 21, "SHA-1"),
            ("node-crypto.ts", 27, "3DES"),           // createCipheriv(CIPHER, …)
            ("node-crypto.ts", 31, "ECDH-secp256k1"), // createECDH(CURVE), CURVE = "secp256k1" as const
            ("node-crypto.ts", 35, "SHA-1"),          // createHash("sha1")\n.update()\n.digest()
            ("node-crypto.ts", 41, "MD5"),            // code inside a template substitution
            // webcrypto.ts
            ("webcrypto.ts", 6, "RSA-1024"),   // subtle.generateKey(\n{\n name, modulusLength: LEGACY_MODULUS
            ("webcrypto.ts", 6, "SHA-1"),      //   hash: "SHA-1"
            ("webcrypto.ts", 19, "ECDH-P256"), // { name: "ECDH", namedCurve: "P-256" }
            ("webcrypto.ts", 23, "ECDSA-P384"), // { name: "ECDSA", namedCurve: SIGNING_CURVE }
            ("webcrypto.ts", 26, "RSA-2048"),  // an object literal outside a call, over five lines
            ("webcrypto.ts", 26, "SHA-256"),
            ("webcrypto.ts", 34, "SHA-1"),   // subtle.digest("SHA-1", data)
            ("webcrypto.ts", 41, "SHA-384"), // and not the SHA-1 in its trailing comment
        ])
    );

    let lines = findings(&cases("ts"), &["--no-syntax"]);
    let has = |path: &str, line: usize, name: &str| lines.iter().any(|(p, l, n)| p == path && *l == line && n == name);
    // Line rules report names in strings, template literals, regular expressions, JSX and comments.
    assert!(has("Fingerprint.tsx", 5, "MD5"));
    assert!(has("webcrypto.ts", 38, "SHA-1"));
    assert!(has("webcrypto.ts", 39, "RSA-1024"));
    assert!(has("webcrypto.ts", 40, "RSA"));
    assert!(has("webcrypto.ts", 41, "SHA-1"));
    assert!(has("node-crypto.ts", 53, "SHA-1"));
    // They cannot resolve constants or see objects split over lines.
    let node = in_file(&lines, "node-crypto.ts");
    assert!(has("node-crypto.ts", 9, "RSA") && !node.iter().any(|(_, _, n)| n == "RSA-1024" || n == "3DES" || n == "ECDH-secp256k1"));
    assert!(has("webcrypto.ts", 8, "RSA") && has("webcrypto.ts", 11, "SHA-1"));
    assert!(has("webcrypto.ts", 27, "RSA") && has("webcrypto.ts", 28, "RSA-2048"));
    assert!(has("webcrypto.ts", 23, "ECDSA") && !has("webcrypto.ts", 23, "ECDSA-P384"));
    // A call whose argument is on the next line is read as one.
    assert!(has("node-crypto.ts", 21, "RSA") && has("node-crypto.ts", 21, "SHA-1"));
    assert!(node.iter().all(|(_, l, _)| *l != 22));
}

#[test]
fn javascript_cases_produce_exactly_the_expected_findings() {
    let ast = findings(&cases("js"), &[]);
    assert_eq!(
        ast,
        expect(&[
            ("forge.js", 7, "RSA-1024"),      // forge.pki.rsa.generateKeyPair({\n bits: KEY_BITS
            ("forge.js", 14, "MD5"),          // forge.md.md5.create()
            ("forge.js", 21, "RSA-1536"),     // generateKeyPairSync("rsa", { modulusLength }), a shorthand property
            ("jose.mjs", 4, "RSA"),           // const ALG = "RS256", a whole literal (identifier vocabulary)
            ("jose.mjs", 7, "ECDSA-P256"),    // jose.generateKeyPair("ES256")
            ("jose.mjs", 8, "RSA"),           // .setProtectedHeader({ alg: ALG }) in a chain starting on line 8
            ("jose.mjs", 15, "HMAC-SHA-256"), // jwt.sign(…, {\n algorithm: "HS256"
            ("jose.mjs", 22, "RSA"),          // jose.importSPKI(pem, "PS384")
        ])
    );

    let lines = findings(&cases("js"), &["--no-syntax"]);
    let has = |path: &str, line: usize, name: &str| lines.iter().any(|(p, l, n)| p == path && *l == line && n == name);
    assert!(has("forge.js", 24, "SHA-1"), "{lines:?}");
    assert!(has("forge.js", 25, "RSA-512"));
    assert!(has("jose.mjs", 25, "RSA"));
    assert!(has("forge.js", 21, "RSA") && !has("forge.js", 21, "RSA-1536"));
    assert!(has("forge.js", 7, "RSA") && !has("forge.js", 7, "RSA-1024"));
    assert!(in_file(&lines, "forge.js").iter().all(|(_, l, _)| *l != 8));
    assert!(has("jose.mjs", 16, "HMAC-SHA-256") && !has("jose.mjs", 15, "HMAC-SHA-256"));
}

/// Findings that relied on a constant say so, and each object-literal
/// property is reported once, on the logical line that matched it.
#[test]
fn resolved_constants_are_noted_and_properties_are_not_reported_twice() {
    let r = scan(&cases("ts"), &[]);
    let notes = |path: &str, line: u64| -> Vec<String> {
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["location"]["path"] == path && f["location"]["line"] == line)
            .flat_map(|f| f["notes"].as_array().cloned().unwrap_or_default())
            .map(|n| n.as_str().unwrap().to_string())
            .collect()
    };
    assert!(
        notes("webcrypto.ts", 6).iter().any(|n| n == "syntax analysis resolved LEGACY_MODULUS = 1024 (line 2)"),
        "{:?}",
        notes("webcrypto.ts", 6)
    );
    assert!(notes("node-crypto.ts", 31).iter().any(|n| n.contains("CURVE = \"secp256k1\" (line 4)")));
    let ast = findings(&cases("ts"), &[]);
    for line in 7..=15 {
        assert!(!ast.iter().any(|(p, l, _)| p == "webcrypto.ts" && *l == line), "webcrypto.ts:{line} reported twice: {ast:?}");
    }
}

/// 2 MB adversarial inputs for the parser (deep nesting of calls, objects
/// and template literals, and random bytes): syntax analysis gives up or
/// finishes in under 2 s, and the file still gets line rules either way.
///
/// This times the analysis itself, through the library: in this debug build
/// the line rules alone take about 2 s on the 50 000 short lines of the
/// random input. A release build scans each file, line rules included, in
/// under 1 s.
#[test]
fn adversarial_two_megabyte_inputs_finish_quickly_and_fall_back_to_line_rules() {
    use aegisq_discovery::ast::{analyze, Grammar};
    let call = "const h = crypto.createHash('md5');\n";
    let size = 2 * 1024 * 1024 - call.len() - 1;
    let half = size / 2;
    let calls = format!("{}{}\n{call}", "f(".repeat(half / 2), ")".repeat(half / 2));
    let objects = format!("{}{}\n{call}", "{a:[".repeat(half / 4), "]}".repeat(half / 4));
    let templates = format!("{}\n{call}", "`${".repeat(size / 3 - 1));
    // Deterministic pseudo-random bytes from the characters that matter to the grammars.
    const ALPHABET: &[u8] = b" \n(){}[]'\"`/*.,:;=+-<>$\\abcdefgh0123456789";
    let mut x: u32 = 0x9e37_79b9;
    let random: String = (0..size)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            char::from(ALPHABET[x as usize % ALPHABET.len()])
        })
        .collect::<String>()
        + "\n"
        + call;
    let inputs = [("calls.ts", &calls), ("objects.js", &objects), ("templates.tsx", &templates), ("random.ts", &random)];
    for (name, body) in inputs {
        assert!(body.len() <= 2 * 1024 * 1024, "{name}: {} bytes", body.len());
        let ext = name.rsplit('.').next().unwrap();
        let grammar = Grammar::for_extension(ext).unwrap();
        assert!(grammar.is_enabled(), "{name}");

        let started = Instant::now();
        let analysis = analyze(grammar, body);
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(2), "{name}: syntax analysis took {elapsed:?}");
        eprintln!("{name}: {elapsed:?}, {}", if analysis.is_some() { "analysed" } else { "fell back to line rules" });

        let mut stats = aegisq_discovery::ScanStats::default();
        let found = aegisq_discovery::scan_bytes_with(name, body.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, true, &mut stats);
        assert_eq!(stats.syntax_analysed + stats.syntax_fallbacks, 1, "{name}");
        let names: Vec<String> = found.into_iter().filter_map(|f| f.algorithm.map(|a| a.name)).collect();
        assert!(names.iter().any(|n| n == "MD5"), "{name}: {names:?}");
    }
}
