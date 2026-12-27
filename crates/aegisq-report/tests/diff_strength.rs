//! The direction of a change in `aegisq diff`, over the product of names,
//! sizes, curves, levels, versions and suites that CBOMs of other tools have.
//!
//! Every table here lists values from the weakest to the strongest. Of each
//! pair of them the weaker one in the later CBOM is "worsened", the stronger
//! one never is, and the same one is "unchanged". A rule for one spelling or
//! one family that breaks another shows here.

use aegisq_report::diff::{self, Change, Snapshot};
use serde_json::{json, Value};
use std::collections::HashMap;

/// Assets in two CBOMs: many comparisons in one `diff`.
#[derive(Default)]
struct Pairs {
    before: Vec<Value>,
    after: Vec<Value>,
    what: Vec<(String, Want)>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Want {
    Worse,
    Same,
    NotWorse,
}

fn asset(r: &str, name: &str, crypto: Value) -> Value {
    json!({"type": "cryptographic-asset", "bom-ref": r, "name": name, "cryptoProperties": crypto})
}

/// An algorithm with the `fields` that are no null.
fn algorithm(r: &str, name: &str, fields: &Value) -> Value {
    let given = fields.as_object().unwrap().iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), v.clone()));
    asset(r, name, json!({"assetType": "algorithm", "algorithmProperties": given.collect::<serde_json::Map<_, _>>()}))
}

fn key(r: &str, name: &str, size: u32) -> Vec<Value> {
    let m = json!({"type": "public-key", "algorithmRef": format!("{r}-alg"), "size": size});
    vec![
        algorithm(&format!("{r}-alg"), name, &json!({})),
        asset(r, "k", json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m})),
    ]
}

fn protocol(r: &str, version: &str, suites: &[&str]) -> Vec<Value> {
    let suites: Vec<Value> = suites.iter().map(|s| json!({"name": s})).collect();
    let p = json!({"type": "tls", "version": version, "cipherSuites": suites});
    vec![asset(r, "p", json!({"assetType": "protocol", "protocolProperties": p}))]
}

impl Pairs {
    fn add(&mut self, what: String, want: Want, before: impl Fn(&str) -> Vec<Value>, after: impl Fn(&str) -> Vec<Value>) {
        let r = format!("r{}", self.what.len());
        self.before.extend(before(&r));
        self.after.extend(after(&r));
        self.what.push((what, want));
    }

    /// Every pair of `ladder`, from the weakest to the strongest, both ways.
    fn ladder<T>(&mut self, what: &str, ladder: &[T], of: impl Fn(&str, &T) -> Vec<Value>, text: impl Fn(&T) -> String) {
        for (i, before) in ladder.iter().enumerate() {
            for (j, after) in ladder.iter().enumerate() {
                let want = match j.cmp(&i) {
                    std::cmp::Ordering::Less => Want::Worse,
                    std::cmp::Ordering::Equal => Want::Same,
                    std::cmp::Ordering::Greater => Want::NotWorse,
                };
                self.add(format!("{what}: {} -> {}", text(before), text(after)), want, |r| of(r, before), |r| of(r, after));
            }
        }
    }

    fn check(self) {
        let read = |c: &[Value]| {
            let bom = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": c});
            Snapshot::from_bytes(&serde_json::to_vec(&bom).unwrap()).unwrap()
        };
        let mut wrong = Vec::new();
        let d = diff::diff(&read(&self.before), &read(&self.after), true);
        let mut found: HashMap<&str, Vec<Change>> = HashMap::new();
        for e in &d.entries {
            found.entry(e.location.as_str()).or_default().push(e.change);
        }
        for (i, (what, want)) in self.what.iter().enumerate() {
            let got = found.get(format!("bom-ref:r{i}").as_str()).map(Vec::as_slice).unwrap_or_default();
            // `RSA` with a key of 1024 bits is called RSA-1024, and one of 2048
            // bits is a new finding: that fails a build as well.
            let renamed = got == [Change::New, Change::Resolved];
            // Of a key that also refers to something, that is unchanged.
            let own = got == [Change::New, Change::Resolved, Change::Unchanged];
            let only = |of: &[Change]| !got.is_empty() && got.iter().all(|c| of.contains(c));
            let ok = match want {
                Want::Worse | Want::NotWorse if renamed => what.starts_with("key of"),
                Want::Worse | Want::NotWorse if own => what.starts_with("name of"),
                // A key can have two findings: by its reference and by its name.
                Want::Worse => got.contains(&Change::Worsened) && only(&[Change::Worsened, Change::Unchanged]),
                Want::Same => only(&[Change::Unchanged]),
                Want::NotWorse => only(&[Change::Unchanged, Change::Improved]),
            };
            if !ok {
                wrong.push(format!("{what}: {got:?}, not {want:?}"));
            }
        }
        assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), self.what.len(), wrong[..wrong.len().min(60)].join("\n"));
    }
}

const MODULUS: &[&str] = &[
    "RSA",
    "rsa",
    "rsaEncryption",
    "RSASSA-PSS",
    "RSAES-OAEP",
    "RSASSA-PKCS1-v1_5",
    "SHA256withRSA",
    "SHA1withRSA",
    "rsaEncryption (1.2.840.113549.1.1.1)",
    "RSA 1.2.840.113549.1.1.1",
    "RSA (RFC 8017)",
    "RSA-OAEP (RFC 3447)",
    "rsa-signing-key-2023",
    "RSA FIPS 186-5",
    "RSA ANSI X9.31-1998",
    "RSA (ISO/IEC 18033-2:2006)",
    "RSA NIST SP 800-56B",
    "rsa-2023-01-15",
    "DH",
    "FFDH",
    "dhKeyAgreement",
    "DSA",
    "dsaWithSHA1",
];
const CURVE: &[&str] = &["ECDSA", "ECDH", "EC", "id-ecPublicKey", "SHA256withECDSA", "SHA384withECDSA", "ecdsa-with-SHA1", "ECIES"];

/// The names of one kind and the sizes that they can have.
const SIZES: &[(&[&str], &[&str])] = &[
    (MODULUS, &["512", "768", "1024", "1536", "2048", "3072", "4096", "8192"]),
    (MODULUS, &["1024 bits", "2048 bits", "4096 bits"]),
    (MODULUS, &["1024 SHA-256", "2048 SHA-256", "4096 SHA-256"]),
    (CURVE, &["112", "160", "192", "224", "256", "384", "521"]),
    (CURVE, &["secp112r1", "secp160r1", "P-192", "P-224", "P-256", "P-384", "P-521"]),
    (&["AES", "aes", "AES-GCM", "AES-CBC", "Camellia", "ARIA", "Rijndael"], &["128", "192", "256"]),
    (&["AES"], &["AES-128", "AES-192", "AES-256"]),
    (&["3DES", "TripleDES", "DESede"], &["56", "112", "168"]),
    (&["RC4", "RC2", "Blowfish", "CAST5"], &["40", "56", "64", "128"]),
    (&["SHA-2", "SHA2", "SHA-3", "SHA3", "SHA", "HMAC-SHA3", "HMAC-SHA2", "BLAKE2b"], &["224", "256", "384", "512"]),
    (&["SHA-2", "HMAC", "HKDF", "PBKDF2"], &["SHA-224", "SHA-256", "SHA-384", "SHA-512"]),
    (&["SHA-2"], &["SHA2-224", "SHA-512/256", "SHA2-384", "SHA2-512"]),
    (&["SHA-3", "HMAC-SHA3"], &["SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"]),
    (&["ML-KEM", "MLKEM", "Kyber"], &["512", "768", "1024"]),
    (&["ML-KEM"], &["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]),
    (&["ML-DSA"], &["44", "65", "87"]),
    (&["Dilithium"], &["2", "3", "5"]),
    (&["SLH-DSA", "SPHINCS+"], &["SHA2-128s", "SHAKE-192f", "SHA2-256s"]),
    (&["FN-DSA", "Falcon"], &["512", "1024"]),
    (&["HQC", "Foo"], &["128", "192", "256"]),
];

#[test]
fn a_smaller_size_is_worse_in_every_family() {
    let mut pairs = Pairs::default();
    for (names, sizes) in SIZES {
        for name in *names {
            // The level that the CBOM states stays the same.
            for level in [None, Some(128), Some(256)] {
                let of = |r: &str, set: &&str| {
                    vec![algorithm(r, name, &json!({"parameterSetIdentifier": set, "classicalSecurityLevel": level}))]
                };
                pairs.ladder(&format!("{name}, level {level:?}"), sizes, of, |s| s.to_string());
            }
        }
    }
    pairs.check();
}

#[test]
fn a_smaller_key_is_worse_under_every_name() {
    let mut pairs = Pairs::default();
    let modulus: &[u32] = &[512, 768, 1000, 1024, 2048, 3072, 4096, 8192];
    for (names, sizes) in
        [(MODULUS, modulus), (&["RSA-1024", "RSA-2048", "RSA-2023", "FFDH-2048"], modulus), (CURVE, &[160, 192, 224, 256, 384, 521])]
    {
        for name in names {
            pairs.ladder(&format!("key of {name}"), sizes, |r, size| key(r, name, *size), u32::to_string);
        }
    }
    pairs.check();
}

/// In every way to write a curve, from one way to another.
#[test]
fn a_weaker_curve_is_worse_however_it_is_written() {
    let mut pairs = Pairs::default();
    let curves = [
        ("P-192", "secp192r1", "1.2.840.10045.3.1.1"),
        ("P-224", "secp224r1", "1.3.132.0.33"),
        ("P-256", "prime256v1", "1.2.840.10045.3.1.7"),
        ("P-384", "secp384r1", "1.3.132.0.34"),
        ("P-521", "secp521r1", "1.3.132.0.35"),
    ];
    let forms: [&dyn Fn(usize) -> String; 7] = [
        &|i| curves[i].0.into(),
        &|i| format!("nist/{}", curves[i].0),
        &|i| curves[i].1.into(),
        &|i| curves[i].2.into(),
        &|i| format!("urn:oid:{}", curves[i].2),
        &|i| format!("oid:{}", curves[i].2),
        &|i| format!("OID.{}", curves[i].2),
    ];
    for name in CURVE {
        for field in ["curve", "parameterSetIdentifier"] {
            for one in &forms {
                for other in &forms {
                    for i in 0..curves.len() {
                        for j in 0..curves.len() {
                            let (before, after) = (one(i), other(j));
                            let want = if j < i { Want::Worse } else { Want::NotWorse };
                            let of = |r: &str, value: &str| vec![algorithm(r, name, &json!({field: value}))];
                            pairs.add(format!("{name} {field}: {before} -> {after}"), want, |r| of(r, &before), |r| of(r, &after));
                        }
                    }
                }
            }
        }
    }
    pairs.check();
}

#[test]
fn a_lower_level_is_worse_beside_every_name() {
    let mut pairs = Pairs::default();
    for name in
        ["RSA", "rsaEncryption", "DH", "ECDSA", "ECDH", "AES", "AES-256", "AES-256-GCM", "SHA-512", "SHA-3", "HMAC", "ML-KEM-1024", "Foo"]
    {
        let of = |r: &str, level: &u32| vec![algorithm(r, name, &json!({"classicalSecurityLevel": level}))];
        pairs.ladder(&format!("level of {name}"), &[64, 80, 112, 128, 192, 256], of, u32::to_string);
    }
    for (name, set) in [("RSA", "2048"), ("ECDSA", "P-521"), ("AES", "256"), ("SHA-2", "512"), ("SHA-3", "512"), ("ML-KEM", "1024")] {
        let of = |r: &str, level: &u32| vec![algorithm(r, name, &json!({"parameterSetIdentifier": set, "classicalSecurityLevel": level}))];
        pairs.ladder(&format!("level of {name} {set}"), &[64, 80, 112, 128, 192, 256], of, u32::to_string);
    }
    // PB-2, PA-1, XP-7: the other level that CycloneDX has. Of what AegisQ cannot
    // rate, such as `AES` without a size, no such claim is kept.
    for name in ["ML-KEM", "ML-KEM-1024", "ML-DSA", "ML-DSA-87", "AES-256", "AES-256-GCM", "HMAC-SHA256"] {
        let of = |r: &str, level: &u32| vec![algorithm(r, name, &json!({"nistQuantumSecurityLevel": level}))];
        // 0 of a name that stands for no level counts as none given.
        for (before, after) in [(5, 1), (5, 2), (5, 3), (3, 1)] {
            pairs.add(format!("NIST level of {name}: {before} -> {after}"), Want::Worse, |r| of(r, &before), |r| of(r, &after));
            pairs.add(format!("NIST level of {name}: {after} -> {before}"), Want::NotWorse, |r| of(r, &after), |r| of(r, &before));
        }
    }
    pairs.check();
}

const WEAK_SUITES: &[&str] = &[
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    "TLS_RSA_WITH_RC4_128_MD5",
    "TLS_RSA_WITH_NULL_SHA256",
    "SSL_RSA_WITH_DES_CBC_SHA",
    "SSL_CK_DES_192_EDE3_CBC_WITH_MD5",
];

#[test]
fn a_broken_version_or_suite_more_is_worse() {
    let mut pairs = Pairs::default();
    // By the oldest version that is allowed, in more than one spelling each.
    let versions: [&[&str]; 6] = [
        &["SSLv2", "SSL 2.0", "SSLv2, SSLv3"],
        &["SSLv3", "SSL 3.0", "SSLv3, TLSv1.2", "SSLv3, 1.0"],
        &["TLSv1.0", "1.0", "TLSv1", "TLS 1.0, 1.2"],
        &["TLSv1.1", "1.1", "TLS 1.1, 1.2"],
        &["TLSv1.2", "1.2"],
        &["TLSv1.3", "1.3"],
    ];
    let suites: [&[&str]; 4] = [&[], &["TLS_AES_128_GCM_SHA256"], &WEAK_SUITES[..1], &WEAK_SUITES[1..3]];
    for (i, before) in versions.iter().enumerate() {
        for (j, after) in versions.iter().enumerate() {
            for (b, a) in before.iter().flat_map(|b| after.iter().map(move |a| (b, a))) {
                for s in suites {
                    // Below TLS 1.2 the oldest one decides.
                    let want = match (i, j) {
                        _ if a == b => Want::Same,
                        _ if j < i && j < 4 => Want::Worse,
                        _ if i == j && i < 4 => continue,
                        _ => Want::NotWorse,
                    };
                    pairs.add(format!("{b} -> {a} with {s:?}"), want, |r| protocol(r, b, s), |r| protocol(r, a, s));
                }
            }
        }
    }
    // One more version, whatever else is there.
    for (few, more) in [
        ("SSLv3", "SSLv3, TLSv1.0"),
        ("1.0", "1.0, 1.1"),
        ("1.2", "1.1, 1.2"),
        ("SSLv3, 1.1", "SSLv3, 1.0, 1.1"),
        ("SSLv3", "SSLv2, SSLv3"),
    ] {
        for s in suites {
            pairs.add(format!("{few} -> {more} with {s:?}"), Want::Worse, |r| protocol(r, few, s), |r| protocol(r, more, s));
            pairs.add(format!("{more} -> {few} with {s:?}"), Want::NotWorse, |r| protocol(r, more, s), |r| protocol(r, few, s));
        }
    }
    // One of a suite beside each version: 3DES is no SSLv3 (and SSLv3 no 3DES).
    for version in ["SSLv3", "TLSv1.0", "1.1", "TLSv1.2", "TLSv1.3"] {
        for suite in WEAK_SUITES {
            let safe = ["TLS_AES_128_GCM_SHA256"];
            let both = [safe[0], suite];
            pairs.add(format!("{version} + {suite}"), Want::Worse, |r| protocol(r, version, &safe), |r| protocol(r, version, &both));
            pairs.add(format!("{version} - {suite}"), Want::NotWorse, |r| protocol(r, version, &both), |r| protocol(r, version, &safe));
            pairs.add(format!("{version} = {suite}"), Want::Same, |r| protocol(r, version, &both), |r| protocol(r, version, &both));
            let older = format!("SSLv2, {version}");
            pairs.add(format!("{suite} + SSLv2, {version}"), Want::Worse, |r| protocol(r, version, &both), |r| protocol(r, &older, &both));
            pairs.add(
                format!("SSLv2 for {suite}, {version}"),
                Want::Worse,
                |r| protocol(r, version, &both),
                |r| protocol(r, &older, &safe),
            );
        }
    }
    // What comes after many others is seen too.
    let many: Vec<String> = (0..100).map(|n| format!("RSA-{}", 512 + n)).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).chain([WEAK_SUITES[0]]).collect();
    pairs.add("the last of many".into(), Want::Worse, |r| protocol(r, "1.2", &many[..100]), |r| protocol(r, "1.2", &many));
    pairs.check();
}

/// The key and the signature of a certificate can become those of another
/// family: by the bits of security.
#[test]
fn a_certificate_is_worse_by_its_weaker_part() {
    let certificate = |r: &str, signature: &str, name: &str, size: u32| {
        let (sig, k) = (format!("{r}-sig"), format!("{r}-key"));
        let mut out = key(&k, name, size);
        out.push(algorithm(&sig, signature, &json!({})));
        out.push(asset(
            r,
            "c",
            json!({"assetType": "certificate", "certificateProperties": {"signatureAlgorithmRef": sig, "subjectPublicKeyRef": k}}),
        ));
        out
    };
    let mut pairs = Pairs::default();
    let keys = [("RSA", 1024), ("RSA", 2048), ("EC", 256), ("rsaEncryption (1.2.840.113549.1.1.1)", 4096), ("ECDSA", 384), ("EC", 521)];
    for signature in ["SHA256withRSA", "SHA1withRSA", "SHA384withECDSA", "Ed25519"] {
        let of = |r: &str, (name, size): &(&str, u32)| certificate(r, signature, name, *size);
        pairs.ladder(&format!("key of a certificate, {signature}"), &keys, of, |k| format!("{k:?}"));
    }
    for signatures in [
        ["MD5withRSA", "SHA1withRSA", "SHA256withRSA"],
        ["SHA1withRSA", "SHA256withECDSA", "SLH-DSA-SHA2-128s"],
        ["RSA-1024", "RSA-2048", "ML-DSA-65"],
        ["ECDSA-P192", "ECDSA-P256", "ECDSA-P521"],
    ] {
        let of = |r: &str, s: &&str| certificate(r, s, "RSA", 2048);
        pairs.ladder("signature of a certificate", &signatures, of, |s| s.to_string());
    }
    pairs.check();
}

/// PA-2: two curves that are not known go by the numbers in their names.
#[test]
fn curves_that_are_not_known_are_compared_by_their_numbers() {
    let mut pairs = Pairs::default();
    let of = |r: &str, set: &&str| vec![algorithm(r, "ECDSA", &json!({"parameterSetIdentifier": set}))];
    pairs.ladder("curve", &["numsp256t1", "numsp384t1", "numsp512t1"], of, |s| s.to_string());
    pairs.check();
}

/// XP-1, PB-4: what is no longer said is no improvement.
#[test]
fn a_size_that_is_no_longer_given_is_worse() {
    let mut pairs = Pairs::default();
    for name in ["RSA", "rsaEncryption", "SHA256withRSA", "DH", "DSA", "ECDSA"] {
        for size in ["192", "1024", "4096"].into_iter().filter(|s| (*s == "192") == (name == "ECDSA")) {
            let given = |r: &str| vec![algorithm(r, name, &json!({"parameterSetIdentifier": size}))];
            for later in [json!({}), json!({"parameterSetIdentifier": "legacy"})] {
                pairs.add(format!("{name} {size} -> {later}"), Want::Worse, given, |r| vec![algorithm(r, name, &later)]);
            }
        }
    }
    let certificate = |r: &str, signature: Option<&str>| {
        let c = json!({"signatureAlgorithmRef": signature.map(|_| format!("{r}-sig")), "subjectPublicKeyRef": format!("{r}-key")});
        let mut all = vec![
            algorithm(&format!("{r}-key"), "RSA-2048", &json!({})),
            asset(r, "c", json!({"assetType": "certificate", "certificateProperties": c})),
        ];
        all.extend(signature.map(|s| algorithm(&format!("{r}-sig"), s, &json!({}))));
        all
    };
    let mut add = |before: Option<&'static str>, after: Option<&'static str>, want: Want| {
        pairs.add(format!("signature {before:?} -> {after:?}"), want, |r| certificate(r, before), |r| certificate(r, after));
    };
    add(Some("SHA1withRSA"), None, Want::Worse);
    add(Some("SHA1withRSA"), Some("SHA256withRSA"), Want::NotWorse);
    add(Some("SHA1withRSA"), Some("SHA256withECDSA"), Want::NotWorse);
    pairs.check();
}

/// The bits that a component states count also where its size stays.
#[test]
fn bits_that_are_no_longer_given_are_worse() {
    let mut pairs = Pairs::default();
    for (name, set, bits) in
        [("Falcon", "40", 112), ("AES-GCM", "521", 192), ("SHA-1", "65", 40), ("BLAKE2b", "256", 112), ("HMAC", "x", 128)]
    {
        let of = |r: &str, bits: Value| vec![algorithm(r, name, &json!({"parameterSetIdentifier": set, "classicalSecurityLevel": bits}))];
        pairs.add(format!("{name} {set} {bits}"), Want::Worse, |r| of(r, json!(bits)), |r| of(r, Value::Null));
        pairs.add(format!("{name} {set} {bits}, back"), Want::NotWorse, |r| of(r, Value::Null), |r| of(r, json!(bits)));
    }
    pairs.check();
}

/// XP-5: a key without `algorithmRef` says its algorithm and size itself.
#[test]
fn a_key_that_refers_to_no_algorithm_is_compared_by_its_own_name_and_size() {
    let mut pairs = Pairs::default();
    for (name, oid) in [("RSA", None), ("server key", Some("1.2.840.113549.1.1.1")), ("server key", None)] {
        for kind in ["public-key", "private-key"] {
            let of = |r: &str, size: &u32| {
                let m = json!({"type": kind, "size": size});
                let mut c = asset(r, name, json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m}));
                if let Some(oid) = oid {
                    c["cryptoProperties"]["oid"] = json!(oid);
                }
                vec![c]
            };
            pairs.ladder(&format!("key of {name} {oid:?} {kind}"), &[512, 1024, 2048, 4096], of, u32::to_string);
        }
    }
    pairs.check();
}

/// RX-1, RA-2: the number of a standard, or one that no key has, is no size.
#[test]
fn a_larger_number_that_is_no_size_is_worse() {
    let mut pairs = Pairs::default();
    for (name, before, later) in [
        ("RSA", "2048", &["PKCS#1 v2.2 (RFC 8017)", "99999"][..]),
        ("DH", "3072", &["RFC 7919"]),
        ("AES", "256", &["512", "2048", "ISO/IEC 18033-3"]),
        ("AES", "128", &["1281", "2026-13-45T99:99:99Z"]),
        ("SHA-2", "256", &["1024", "2240"]),
        ("Camellia", "256", &["1024", "1280"]),
    ] {
        for later in later {
            let of = |r: &str, set: &str| vec![algorithm(r, name, &json!({"parameterSetIdentifier": set}))];
            pairs.add(format!("{name} {before} -> {later}"), Want::Worse, |r| of(r, before), |r| of(r, later));
        }
    }
    let of = |r: &str, set: &str| vec![algorithm(r, "BLAKE2b", &json!({"parameterSetIdentifier": set}))];
    pairs.add("BLAKE2b 224 -> 256".into(), Want::NotWorse, |r| of(r, "224"), |r| of(r, "256"));
    pairs.check();
}

/// RX-2: a key keeps its own name and size beside a reference to something else.
#[test]
fn a_key_that_refers_to_something_else_is_compared_by_its_own_name_too() {
    let mut pairs = Pairs::default();
    for other in ["openssl", "asymmetric key", "SHA-512"] {
        let of = |r: &str, size: &u32| {
            let m = json!({"type": "public-key", "algorithmRef": format!("{r}-alg"), "size": size});
            vec![
                algorithm(&format!("{r}-alg"), other, &json!({})),
                asset(r, "RSA key", json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m})),
            ]
        };
        pairs.ladder(&format!("RSA key of {other}"), &[512, 1024, 2048, 4096], of, u32::to_string);
    }
    // RX-1, RX-2 of the review of `51814f5`: no algorithm there, and no `bom-ref`.
    for target in [Some("library"), Some("itself"), Some("nothing"), Some("rsa"), None] {
        for named in [true, false] {
            let of = |r: &str, size: &u32| {
                let to = target.map(|t| if t == "itself" { r.to_string() } else { format!("{r}-{t}") });
                let m = json!({"type": "public-key", "algorithmRef": to, "size": size});
                let mut key = asset(r, "RSA key", json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m}));
                if !named {
                    key.as_object_mut().unwrap().remove("bom-ref");
                    key["evidence"] = json!({"occurrences": [{"location": format!("bom-ref:{r}")}]});
                }
                let library = json!({"type": "library", "bom-ref": format!("{r}-library"), "name": "openssl"});
                vec![library, algorithm(&format!("{r}-rsa"), "RSA", &json!({})), key]
            };
            // The name `RSA` of a reference gets the size of the key.
            let what = if target == Some("rsa") { "key of RSA" } else { "RSA key of" };
            pairs.ladder(&format!("{what} {target:?} {named}"), &[512, 1024, 2048, 4096], of, u32::to_string);
        }
    }
    // A-2 and A-3 of the review of `22909f2`: a name that is safe by itself, and
    // the size of a key whose name says nothing.
    for target in ["library", "itself", "nothing"] {
        let key = |r: &str, name: &str, size: Option<u32>| {
            let to = if target == "itself" { r.to_string() } else { format!("{r}-{target}") };
            let m = json!({"type": "public-key", "algorithmRef": to, "size": size});
            let library = json!({"type": "library", "bom-ref": format!("{r}-library"), "name": "openssl"});
            vec![library, asset(r, name, json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": m}))]
        };
        let names = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];
        pairs.ladder(&format!("name of {target}"), &names, |r, n: &&str| key(r, n, None), |n| (*n).to_string());
        pairs.ladder(&format!("size of {target}"), &[512, 1024, 2048], |r, s: &u32| key(r, "server key", Some(*s)), u32::to_string);
    }
    pairs.check();
}
