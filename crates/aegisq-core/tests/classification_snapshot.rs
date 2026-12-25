//! Classification snapshot: the full table of what AegisQ calls each
//! algorithm, rendered from `aegisq_core::algorithm` (and the cloud KMS
//! key-spec names of `aegisq_core::kms_names`) and compared with
//! `tests/snapshots/classification.txt`.
//!
//! The table is what a reviewer signs off (docs/REVIEW_GATES.md, gate
//! G-CRYPTO), so any change to it must be deliberate:
//!
//! * the test fails on any drift, and prints what changed;
//! * a change that moves an algorithm into `hybrid-pq` or `quantum-resistant`
//!   is called out separately: its commit needs a `REVIEW-NEEDED:` line and
//!   an entry in docs/REVIEW_STATUS.md;
//! * to accept a change, regenerate the file explicitly with
//!   `AEGISQ_UPDATE_SNAPSHOT=1 cargo test -p aegisq-core --test classification_snapshot`
//!   and commit it with the code change. The test never creates or rewrites
//!   the file on its own.
//!
//! `cargo xtask review-gates` hashes the snapshot file (not
//! algorithm.rs), so refactoring algorithm.rs without changing any
//! classification does not invalidate a human review.

use aegisq_core::algorithm::{self as alg, Algorithm, Family, QuantumStatus};
use aegisq_core::kms_names;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

/// Names from lists AegisQ did not write, one per line, `#` for a comment:
/// the IANA registries, OpenSSL's manual and three reviews. Their results are in
/// `tests/snapshots/spellings.txt`.
const OUTSIDE_LISTS: [(&str, &str); 9] = [
    ("iana-tls-suites", include_str!("names/iana-tls-suites.txt")),
    ("iana-tls-groups-and-schemes", include_str!("names/iana-tls-groups-and-schemes.txt")),
    ("iana-ssh", include_str!("names/iana-ssh.txt")),
    ("openssl-suites", include_str!("names/openssl-suites.txt")),
    ("review", include_str!("names/review.txt")),
    ("review-2", include_str!("names/review-2.txt")),
    ("review-3", include_str!("names/review-3.txt")),
    ("review-4", include_str!("names/review-4.txt")),
    ("review-oids", include_str!("names/review-oids.txt")),
];

fn entries(list: &'static str) -> impl Iterator<Item = &'static str> {
    list.lines().map(str::trim_end).filter(|l| !l.is_empty() && !l.starts_with("# "))
}

const UPDATE_VAR: &str = "AEGISQ_UPDATE_SNAPSHOT";

fn snapshot_path(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/snapshots").join(file)
}

// ---------------------------------------------------------------------------
// What the table covers
// ---------------------------------------------------------------------------

/// Every family. The exhaustive match below stops compiling when a variant is
/// added, so this list cannot silently fall behind `Family`.
const ALL_FAMILIES: [Family; 26] = [
    Family::Rsa,
    Family::Dsa,
    Family::Dh,
    Family::Ecdsa,
    Family::Ecdh,
    Family::EdDsa,
    Family::Xdh,
    Family::MlKem,
    Family::MlDsa,
    Family::SlhDsa,
    Family::FnDsa,
    Family::HybridKem,
    Family::Aes,
    Family::ChaCha20,
    Family::Des,
    Family::TripleDes,
    Family::Rc4,
    Family::Blowfish,
    Family::Md5,
    Family::Sha1,
    Family::Sha2,
    Family::Sha3,
    Family::Blake,
    Family::Hmac,
    Family::Kdf,
    Family::Other,
];

#[allow(dead_code)]
fn every_family_is_listed(f: Family) {
    // Adding a Family variant breaks this match: add it to ALL_FAMILIES too.
    match f {
        Family::Rsa
        | Family::Dsa
        | Family::Dh
        | Family::Ecdsa
        | Family::Ecdh
        | Family::EdDsa
        | Family::Xdh
        | Family::MlKem
        | Family::MlDsa
        | Family::SlhDsa
        | Family::FnDsa
        | Family::HybridKem
        | Family::Aes
        | Family::ChaCha20
        | Family::Des
        | Family::TripleDes
        | Family::Rc4
        | Family::Blowfish
        | Family::Md5
        | Family::Sha1
        | Family::Sha2
        | Family::Sha3
        | Family::Blake
        | Family::Hmac
        | Family::Kdf
        | Family::Other => {}
    }
}

#[allow(dead_code)]
fn every_status_is_known(s: QuantumStatus) {
    // Adding a QuantumStatus variant breaks this match: decide whether it
    // counts as "safe" in `SAFE_LABELS` below.
    match s {
        QuantumStatus::ClassicallyBroken
        | QuantumStatus::QuantumVulnerable
        | QuantumStatus::ReducedMargin
        | QuantumStatus::Hybrid
        | QuantumStatus::QuantumResistant
        | QuantumStatus::Unknown => {}
    }
}

/// Status labels whose gain needs human cryptographic review.
const SAFE_LABELS: [&str; 2] = ["hybrid-pq", "quantum-resistant"];

const CURVES: [&str; 7] = ["P-224", "P-256", "P-384", "P-521", "secp256k1", "brainpoolP256r1", "brainpoolP384r1"];
const AES_MODES: [&str; 12] = ["gcm-siv", "gcm", "ccm", "cbc", "ecb", "ctr", "cfb", "ofb", "ocb", "siv", "xts", "kw"];
const SLH_SETS: [&str; 12] = [
    "SHA2-128s",
    "SHA2-128f",
    "SHA2-192s",
    "SHA2-192f",
    "SHA2-256s",
    "SHA2-256f",
    "SHAKE-128s",
    "SHAKE-128f",
    "SHAKE-192s",
    "SHAKE-192f",
    "SHAKE-256s",
    "SHAKE-256f",
];

/// Every constructor in algorithm.rs, over the parameter values that change
/// its result.
fn constructed() -> Vec<Algorithm> {
    let mut out = Vec::new();
    for bits in
        [None, Some(512), Some(1024), Some(1536), Some(2048), Some(3072), Some(4096), Some(6144), Some(7680), Some(8192), Some(15360)]
    {
        out.push(alg::rsa(bits));
        out.push(alg::dh(bits));
        out.push(alg::dsa(bits));
    }
    out.push(alg::ecdsa(None));
    out.push(alg::ecdh(None));
    out.push(alg::eddsa());
    out.push(alg::xdh());
    out.push(alg::sm2());
    for curve in CURVES {
        out.push(alg::ecdsa(Some(curve)));
        out.push(alg::ecdh(Some(curve)));
    }
    for (oid, display) in alg::curve_oids() {
        out.push(alg::ec_public_key(oid));
        out.push(alg::ecdh(Some(display)));
    }
    out.push(alg::ec_public_key("1.2.3.4"));
    out.extend([alg::ed25519(), alg::ed448(), alg::x25519(), alg::x448()]);
    for set in [512, 768, 1024, 999] {
        out.push(alg::ml_kem(set));
    }
    for set in [44, 65, 87, 99] {
        out.push(alg::ml_dsa(set));
    }
    out.push(alg::slh_dsa(None));
    for set in SLH_SETS {
        out.push(alg::slh_dsa(Some(set)));
    }
    out.extend([alg::fn_dsa(512), alg::fn_dsa(1024), alg::fn_dsa(999)]);
    for key in [None, Some(128), Some(192), Some(256)] {
        out.push(alg::aes(key, None));
        for mode in AES_MODES {
            out.push(alg::aes(key, Some(mode)));
        }
    }
    out.extend([
        alg::chacha20(),
        alg::chacha20_poly1305(),
        alg::des(),
        alg::triple_des(),
        alg::rc4(),
        alg::blowfish(),
        alg::no_encryption(),
    ]);
    let mut hashes = vec![alg::md5(), alg::md4(), alg::md2(), alg::sha1(), alg::sha512_t(224), alg::sha512_t(256)];
    for bits in [224, 256, 384, 512] {
        hashes.push(alg::sha2(bits));
        hashes.push(alg::sha3(bits));
    }
    for h in &hashes {
        out.push(alg::hmac(h));
    }
    out.extend(hashes);
    out.extend([alg::shake(128), alg::shake(256)]);
    out.push(alg::key_dependent_signature());
    out
}

/// Spellings `identify_all` must keep classifying the same way: one or more
/// per branch of the identifier, including every hybrid group name.
const NAMES: &[&str] = &[
    // Post-quantum and hybrid
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "mlkem768",
    "kyber512",
    "kyber1024",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "X25519Kyber768Draft00",
    "mlkem768x25519-sha256",
    "mlkem1024nistp384-sha384",
    "x448mlkem1024",
    "sntrup761x25519-sha512@openssh.com",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "dilithium2",
    "dilithium3",
    "dilithium5",
    "SLH-DSA",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHAKE-256f",
    "sphincs+-sha256-192f",
    "falcon-512",
    "falcon-1024",
    "FN-DSA-512",
    // JCA strings
    "SHA256withRSA",
    "SHA1withRSA",
    "MD5withRSA",
    "SHA256withECDSA",
    "SHA1withECDSA",
    "SHA1withDSA",
    "SHA256withDSA",
    "Ed25519",
    "AES/ECB/PKCS5Padding",
    "AES/CBC/PKCS5Padding",
    "AES/GCM/NoPadding",
    "DESede/CBC/PKCS5Padding",
    "DES/CBC/PKCS5Padding",
    "RC4",
    "Blowfish",
    // JOSE
    "RS256",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "ES256K",
    "EdDSA",
    "Ed448",
    "HS256",
    "HS384",
    "HS512",
    // SSH
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "curve448-sha512",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group-exchange-sha256",
    "ecdsa-sha2-nistp256",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-ed25519",
    "sk-ssh-ed25519@openssh.com",
    "ssh-ed448",
    "ssh-rsa",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "ssh-dss",
    "chacha20-poly1305@openssh.com",
    "aes128-ctr",
    "aes256-gcm@openssh.com",
    "hmac-sha1",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-md5",
    "umac-64@openssh.com",
    "umac-128-etm@openssh.com",
    // TLS groups
    "ffdhe2048",
    "ffdhe3072",
    "modp1536",
    "X25519",
    "X448",
    "secp256r1",
    "prime256v1",
    "secp384r1",
    "secp521r1",
    "secp256k1",
    "brainpoolP256r1",
    // TLS cipher suites (OpenSSL and IANA spellings)
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "DHE-RSA-AES256-SHA",
    "AES128-SHA",
    "DES-CBC3-SHA",
    "RC4-MD5",
    "EDH-RSA-DES-CBC-SHA",
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    // Plain names
    "RSA",
    "RSA-1024",
    "RSA-2048",
    "rsa4096",
    "rsaEncryption",
    // A digest size is not a modulus size (DA-5).
    "RSA/ECB/OAEPWithSHA-512AndMGF1Padding",
    "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
    "RSA-OAEP-512",
    "RSA-SHA512",
    "rsa_pss_rsae_sha512",
    "RSA_PKCS1_SHA512",
    "RSA_PSS_SHA512",
    "rsa512",
    "RSA-512",
    "RSA_4096",
    "rsa:3072",
    "DSA",
    "DH",
    "DHE",
    "ECDSA",
    "ECDH",
    "P-256",
    "AES",
    "AES-128",
    "aes-128-cbc",
    "aes-192-gcm",
    "aes-256-gcm",
    "aes256",
    "ChaCha20",
    "3DES",
    "DES",
    "MD4",
    "MD5",
    "SHA-1",
    "SHA-224",
    "SHA-256",
    "SHA-384",
    // DA-4: `sha384` contains `sha3` but is SHA-2-384.
    "sha384",
    "SHA384",
    "hmac-sha384",
    "HmacSHA384",
    "SHA-512",
    "SHA3-224",
    "SHA3-256",
    "SHA3-384",
    "sha3_256",
    "sha3256",
    "SHA3-512",
    "SHAKE128",
    "SHAKE256",
    "BLAKE2b",
    "BLAKE3",
    "HMAC",
    "HmacSHA256",
    "PBKDF2",
    "HKDF",
    "scrypt",
    "argon2id",
    // A name without a key exchange means RSA in OpenSSL (C1-F1).
    "AES256-GCM-SHA384",
    "AES256-SHA256",
    "AES256-CCM",
    "NULL-SHA256",
    "ADH-AES256-GCM-SHA384",
    "DH-DSS-AES256-GCM-SHA384",
    "SRP-RSA-AES-256-CBC-SHA",
    "PSK-AES256-GCM-SHA384",
    "kEDH+AESGCM",
    // Lists of groups (C1-F2)
    "DEFAULT:-X25519MLKEM768",
    "X25519MLKEM768 / X25519",
    // A digest does not speak for the public-key part (C1-F3).
    "gss-group14-sha256-",
    "ECCDHwithSHA384KDF",
    "SHA256withSM2",
    "ECIESwithSHA256",
    "sha256RSA",
    "DSAWithSHA256",
    "SHA256withFOO",
    "ML-KEM-768-foo",
    // Names added after the review of 2026-12-23
    "EC",
    "XDH",
    "ElGamal",
    "MD2",
    "RC2",
    "SHA",
    "ML-KEM",
    "ML-DSA",
    "SHA-512/224",
    "SHA-512/256",
    "PBKDF2WithHmacSHA1",
    "SHA3-84",
    "ecdsa-p256-mldsa44",
    "p521_mlkem1024",
    "brainpoolP256t1",
    "P-256K",
    "sntrup4591761x25519-sha512@tinyssh.org",
    // Not classified
    "banana",
    "",
];

/// Every OID `from_oid` knows, plus one it must not.
fn oids() -> Vec<String> {
    let mut v: Vec<String> = [
        "1.2.840.113549.1.1.1",
        "1.2.840.113549.1.1.2",
        "1.2.840.113549.1.1.3",
        "1.2.840.113549.1.1.4",
        "1.2.840.113549.1.1.5",
        "1.2.840.113549.1.1.7",
        "1.2.840.113549.1.1.10",
        "1.2.840.113549.1.1.11",
        "1.2.840.113549.1.1.12",
        "1.2.840.113549.1.1.13",
        "1.2.840.113549.1.1.14",
        "1.2.840.113549.1.1.15",
        "1.2.840.113549.1.1.16",
        "1.3.14.3.2.3",
        "1.3.14.3.2.12",
        "1.3.14.3.2.13",
        "1.3.14.3.2.15",
        "1.3.14.3.2.27",
        "1.3.14.3.2.29",
        "1.2.840.113549.1.3.1",
        "1.2.840.10046.2.1",
        "1.2.840.10045.2.1",
        "1.2.156.10197.1.301",
        "1.2.156.10197.1.501",
        "1.2.840.10045.4.1",
        "1.2.840.10045.4.3.1",
        "1.2.840.10045.4.3.2",
        "1.2.840.10045.4.3.3",
        "1.2.840.10045.4.3.4",
        "1.2.840.10040.4.1",
        "1.2.840.10040.4.3",
        "2.16.840.1.101.3.4.3.1",
        "2.16.840.1.101.3.4.3.2",
        "1.3.101.110",
        "1.3.101.111",
        "1.3.101.112",
        "1.3.101.113",
        "2.16.840.1.101.3.4.3.17",
        "2.16.840.1.101.3.4.3.18",
        "2.16.840.1.101.3.4.3.19",
        "2.16.840.1.101.3.4.4.1",
        "2.16.840.1.101.3.4.4.2",
        "2.16.840.1.101.3.4.4.3",
        "1.2.3.4",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // The other NIST signature arcs up to .46, and the arc after them.
    v.extend((3..=16).chain(20..=47).map(|n| format!("2.16.840.1.101.3.4.3.{n}")));
    v
}

/// The OIDs of digests in use: `hash_from_oid` reads the digest of RSA-PSS and
/// of a signed file by them. The unknown ones are in the list too, so that a
/// new one shows. The NIST arcs run up to KMAC256 and the arc after it.
fn hash_oids() -> Vec<String> {
    let mut v: Vec<String> = [
        "1.2.840.113549.2.2",
        "1.2.840.113549.2.4",
        "1.2.840.113549.2.5",
        "1.3.14.3.2.18",
        "1.3.14.3.2.26",
        "1.3.36.3.2.1",
        "1.2.156.10197.1.401",
        "1.2.643.7.1.1.2.2",
        "1.2.643.7.1.1.2.3",
        "1.2.3.4",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    v.extend((1..=21).map(|n| format!("2.16.840.1.101.3.4.2.{n}")));
    v
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

fn opt<T: ToString>(v: &Option<T>) -> String {
    v.as_ref().map(|x| x.to_string()).unwrap_or_else(|| "-".to_string())
}

/// One table row. Columns are separated by " | " so the file diffs cleanly.
fn row(a: &Algorithm) -> String {
    format!(
        "{} | {:?} | {} | {} | L{} | {} | {} | {} | {} | {}",
        a.name,
        a.family,
        a.primitive.as_cdx(),
        a.status.label(),
        a.nist_quantum_level,
        opt(&a.classical_bits),
        opt(&a.parameter_set),
        opt(&a.curve),
        opt(&a.mode),
        opt(&a.oid),
    )
}

fn names_of(algs: &[Algorithm]) -> String {
    if algs.is_empty() {
        "(none)".to_string()
    } else {
        algs.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(", ")
    }
}

/// The whole snapshot. Deterministic: every section is sorted or in a fixed
/// order, and nothing depends on time or the environment.
fn render() -> String {
    let mut all: Vec<Algorithm> = constructed();
    let mut identified = Vec::new();
    for name in NAMES {
        let found = alg::identify_all(name);
        identified.push(format!("{:?} -> {}", name, names_of(&found)));
        all.extend(found);
    }
    let mut by_oid = Vec::new();
    for oid in oids() {
        let found = alg::from_oid(&oid).unwrap_or_default();
        by_oid.push(format!("{oid} -> {}", names_of(&found)));
        all.extend(found);
    }
    let mut by_hash_oid = Vec::new();
    for oid in hash_oids() {
        let found: Vec<Algorithm> = alg::hash_from_oid(&oid).into_iter().collect();
        by_hash_oid.push(format!("{oid} -> {}", names_of(&found)));
        all.extend(found);
    }
    // The key of a certificate names its curve by OID.
    let by_curve_oid: Vec<String> = alg::curve_oids()
        .map(|(oid, _)| format!("{oid} -> {}", alg::ec_public_key(oid).curve.unwrap_or_else(|| "(none)".to_string())))
        .collect();
    // spellings.txt gives only a name and a status; the rest is in the table.
    all.extend(OUTSIDE_LISTS.into_iter().flat_map(|(list, text)| entries(text).flat_map(move |name| read_entry(list, name))));
    let mut by_kms_name = Vec::new();
    for (provider, name) in kms_names::known_names() {
        let found = kms_names::identify_spelled(provider, name);
        let to = found.as_ref().map(|a| format!("{} ({})", a.name, a.status.label())).unwrap_or_else(|| "(none)".to_string());
        by_kms_name.push(format!("{} {:?} -> {to}", provider.label(), name));
        all.extend(found);
    }
    let rows: BTreeSet<String> = all.iter().map(row).collect();

    let mut out = String::new();
    out.push_str(
        "# AegisQ classification snapshot (generated; do not edit by hand).\n\
         #\n\
         # Rendered from crates/aegisq-core/src/algorithm.rs and kms_names.rs by\n\
         # crates/aegisq-core/tests/classification_snapshot.rs. Regenerate with\n\
         #   AEGISQ_UPDATE_SNAPSHOT=1 cargo test -p aegisq-core --test classification_snapshot\n\
         # A change that moves an algorithm into hybrid-pq or quantum-resistant\n\
         # needs a REVIEW-NEEDED line in its commit message and an entry in\n\
         # docs/REVIEW_STATUS.md (gate G-CRYPTO, docs/REVIEW_GATES.md).\n\
         #\n\
         # Columns: name | family | primitive | status | NIST PQ level |\n\
         #          classical bits | parameter set | curve | mode | OID\n\n",
    );
    out.push_str("## Algorithms\n\n");
    for r in &rows {
        out.push_str(r);
        out.push('\n');
    }
    out.push_str("\n## identify_all: input -> algorithms\n\n");
    for l in &identified {
        out.push_str(l);
        out.push('\n');
    }
    out.push_str("\n## from_oid: OID -> algorithms\n\n");
    for l in &by_oid {
        out.push_str(l);
        out.push('\n');
    }
    out.push_str("\n## hash_from_oid: OID -> digest\n\n");
    for l in &by_hash_oid {
        out.push_str(l);
        out.push('\n');
    }
    out.push_str("\n## curves: OID -> curve\n\n");
    for l in &by_curve_oid {
        out.push_str(l);
        out.push('\n');
    }
    out.push_str("\n## kms_names: provider key-spec name -> algorithm\n\n");
    for l in &by_kms_name {
        out.push_str(l);
        out.push('\n');
    }
    out
}

// ---------------------------------------------------------------------------
// Comparing
// ---------------------------------------------------------------------------

/// Status of every row in the "Algorithms" section, by name. A name that
/// appears with several statuses keeps all of them.
fn statuses(snapshot: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut in_table = false;
    for line in snapshot.lines() {
        if line.starts_with("## ") {
            in_table = line == "## Algorithms";
            continue;
        }
        if !in_table || line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split(" | ").collect();
        if cols.len() >= 4 {
            map.entry(cols[0].to_string()).or_default().insert(cols[3].to_string());
        }
    }
    map
}

/// Names that gain a `hybrid-pq` or `quantum-resistant` status between two
/// snapshots, including names that are new and already have one.
fn newly_safe(before: &str, after: &str) -> Vec<String> {
    let old = statuses(before);
    let mut out = Vec::new();
    for (name, now) in statuses(after) {
        let was = old.get(&name).cloned().unwrap_or_default();
        for s in now.iter().filter(|s| SAFE_LABELS.contains(&s.as_str())) {
            if !was.contains(s) {
                out.push(format!("{name}: {} -> {s}", if was.is_empty() { "(new)".to_string() } else { join(&was) }));
            }
        }
    }
    out
}

/// Lines of the `kms_names` section that are new in `after` and map a
/// provider name to a `hybrid-pq` or `quantum-resistant` algorithm: a new
/// path to a safe classification, even when the algorithm itself is not new.
fn newly_safe_mappings(before: &str, after: &str) -> Vec<String> {
    // Results carry their status only in this section. In the others a changed
    // line is flagged when it names an algorithm the new table rates as safe.
    let section = |snapshot: &str| -> BTreeSet<String> {
        let mut in_section = false;
        let mut out = BTreeSet::new();
        for line in snapshot.lines() {
            if line.starts_with("## ") {
                in_section = line.starts_with("## kms_names");
                continue;
            }
            if in_section && !line.trim().is_empty() {
                out.insert(line.to_string());
            }
        }
        out
    };
    let old = section(before);
    section(after).into_iter().filter(|l| !old.contains(l) && SAFE_LABELS.iter().any(|s| l.ends_with(&format!(" ({s})")))).collect()
}

/// Lines of the name and OID sections (and all of spellings.txt, which has no
/// table but gives each status) that are new in `after` and lead to a safe
/// algorithm.
fn newly_safe_spellings(before: &str, after: &str) -> Vec<String> {
    let table = statuses(after);
    let safe = |line: &str| {
        let Some((_, to)) = line.rsplit_once(" -> ") else { return false };
        to.split(", ").any(|name| {
            let in_line = SAFE_LABELS.iter().any(|s| name.ends_with(&format!(" ({s})")));
            in_line || table.get(name).is_some_and(|s| s.iter().any(|s| SAFE_LABELS.contains(&s.as_str())))
        })
    };
    let old: BTreeSet<&str> = before.lines().collect();
    let spellings = !after.contains("## Algorithms");
    let lines =
        after.lines().skip_while(|l| !spellings && !l.starts_with("## identify_all")).take_while(|l| !l.starts_with("## kms_names"));
    lines.filter(|l| !old.contains(l) && safe(l)).map(str::to_string).collect()
}

fn join(set: &BTreeSet<String>) -> String {
    set.iter().cloned().collect::<Vec<_>>().join("/")
}

/// Lines only in `before` (prefixed "-") and only in `after` ("+").
fn changed_lines(before: &str, after: &str) -> Vec<String> {
    let a: BTreeSet<&str> = before.lines().collect();
    let b: BTreeSet<&str> = after.lines().collect();
    let mut out: Vec<String> = a.difference(&b).map(|l| format!("- {l}")).collect();
    out.extend(b.difference(&a).map(|l| format!("+ {l}")));
    out
}

fn drift_message(expected: &str, actual: &str) -> String {
    let mut msg = String::from("the classification differs from the snapshot in tests/snapshots:\n\n");
    for l in changed_lines(expected, actual) {
        msg.push_str(&l);
        msg.push('\n');
    }
    let mut safe = newly_safe(expected, actual);
    safe.extend(newly_safe_mappings(expected, actual));
    safe.extend(newly_safe_spellings(expected, actual));
    if !safe.is_empty() {
        msg.push_str(
            "\nREVIEW NEEDED: this change makes AegisQ call these algorithms (or KMS key-spec names) hybrid-pq or quantum-resistant.\n\
             The commit must carry a `REVIEW-NEEDED:` line and add an entry to docs/REVIEW_STATUS.md\n\
             (gate G-CRYPTO in docs/REVIEW_GATES.md):\n",
        );
        for s in &safe {
            msg.push_str("  ");
            msg.push_str(s);
            msg.push('\n');
        }
    }
    msg.push_str(&format!(
        "\nIf the change is intended, regenerate the snapshot explicitly and commit it with the code:\n  \
         {UPDATE_VAR}=1 cargo test -p aegisq-core --test classification_snapshot\n"
    ));
    msg
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn read_entry(list: &str, name: &str) -> Vec<Algorithm> {
    if list == "review-oids" {
        alg::from_oid(name).unwrap_or_default()
    } else {
        alg::identify_all(name)
    }
}

/// The result of every name of [`OUTSIDE_LISTS`].
fn render_spellings() -> String {
    let mut out = String::from(
        "# What AegisQ makes of names from lists it did not write (generated; do\n\
         # not edit by hand). The lists are in crates/aegisq-core/tests/names.\n\
         # Regenerate as classification.txt.\n",
    );
    for (list, text) in OUTSIDE_LISTS {
        out.push_str(&format!("\n## {list}\n\n"));
        for name in entries(text) {
            let found: Vec<String> = read_entry(list, name).iter().map(|a| format!("{} ({})", a.name, a.status.label())).collect();
            let to = if found.is_empty() { "(none)".to_string() } else { found.join(", ") };
            out.push_str(&format!("{name} -> {to}\n"));
        }
    }
    out
}

#[test]
fn classification_matches_the_snapshot() {
    check("classification.txt", render());
}

#[test]
fn outside_names_match_the_snapshot() {
    check("spellings.txt", render_spellings());
}

fn check(file: &str, actual: String) {
    let path = snapshot_path(file);
    if std::env::var_os(UPDATE_VAR).is_some_and(|v| v == "1") {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &actual).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
        eprintln!("updated {}", path.display());
        return;
    }
    let expected = fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("read {}: {e}\nThe snapshot is committed, never created by this test; see the module docs.", path.display())
    });
    // Normalise line endings so a CRLF checkout does not count as drift.
    let expected = expected.replace("\r\n", "\n");
    assert!(expected == actual, "{}", drift_message(&expected, &actual));
}

/// Exposure for comparing: a higher number is a safer claim. `unknown` claims
/// nothing.
fn claim(s: QuantumStatus) -> u8 {
    match s {
        QuantumStatus::Unknown | QuantumStatus::ClassicallyBroken => 0,
        QuantumStatus::QuantumVulnerable => 1,
        QuantumStatus::ReducedMargin => 2,
        QuantumStatus::Hybrid => 3,
        QuantumStatus::QuantumResistant => 4,
    }
}

/// A finding is written with `Algorithm::name`, and a CBOM is read back by it:
/// the way through the name must not end at a safer claim.
#[test]
fn a_name_read_back_is_never_safer() {
    let outside = OUTSIDE_LISTS.iter().flat_map(|(_, l)| entries(l)).flat_map(alg::identify_all);
    let all = constructed().into_iter().chain(NAMES.iter().flat_map(|n| alg::identify_all(n))).chain(outside);
    let mut wrong = BTreeSet::new();
    for a in all {
        let back = alg::identify_all(&a.name);
        let worst = back.iter().map(|b| claim(b.status)).min();
        if worst.is_none_or(|w| w > claim(a.status)) {
            wrong.insert(format!("{} ({}) -> {}", a.name, a.status.label(), names_of(&back)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// C1-F3: whatever says that it uses classical public-key cryptography never
/// gets only safe results.
#[test]
fn a_name_with_a_public_key_part_is_never_only_safe() {
    let tokens = [
        "rsa", "dsa", "ecdh", "ecmqv", "elgamal", "ecies", "sm2", "x25519", "x448", "secp", "ed25519", "ed448", "gost", "dss", "dh-", "srp",
    ];
    let post_quantum = ["kem", "kyber", "mldsa", "ml-dsa", "ml_dsa", "slh", "fndsa", "fn-dsa", "sntrup"];
    for (list, text) in OUTSIDE_LISTS {
        for name in entries(text) {
            let lower = name.to_ascii_lowercase();
            if !tokens.iter().any(|t| lower.contains(t)) || post_quantum.iter().any(|t| lower.contains(t)) {
                continue;
            }
            let found = alg::identify_all(name);
            assert!(found.is_empty() || found.iter().any(|a| !a.status.is_pq_safe()), "{list}: {name} -> {}", names_of(&found));
        }
    }
}

/// Every suite of TLS 1.2 and below has a key exchange, and only PSK does
/// without public keys.
#[test]
fn every_older_suite_has_its_key_exchange() {
    for (list, text) in OUTSIDE_LISTS.iter().filter(|(l, _)| l.ends_with("suites")) {
        for name in entries(text) {
            let tls13 = *list == "iana-tls-suites" && !name.contains("_WITH_");
            if tls13 || name.contains("PSK") && !name.contains("DHE") && !name.contains("RSA") {
                continue;
            }
            let found = alg::identify_all(name);
            let key_exchange = found.iter().any(|a| a.is_shor_breakable() || a.name == "Unrecognised key exchange");
            assert!(key_exchange, "{list}: {name} -> {}", names_of(&found));
        }
    }
}

#[test]
fn a_spelling_that_becomes_safe_is_flagged_for_review() {
    let before = format!("{BEFORE}\"foo\" -> RSA-2048\n");
    let after = before.replace("\"foo\" -> RSA-2048", "\"foo\" -> RSA-2048, ML-KEM-768");
    assert_eq!(newly_safe_spellings(&before, &after), ["\"foo\" -> RSA-2048, ML-KEM-768"]);
    assert!(drift_message(&before, &after).contains("REVIEW NEEDED"));
    assert!(newly_safe_spellings(&after, &before).is_empty());
}

/// C1b-8, C1b-12: spellings.txt has no table, so its lines carry the status.
#[test]
fn a_safe_line_of_the_spellings_is_flagged_for_review() {
    let before = "# header\n\n## openssl-suites\n\nCAMELLIA256-SHA -> RSA (quantum-vulnerable), Camellia-256 (unknown)\n";
    let after = before.replace("Camellia-256 (unknown)", "Camellia-256 (quantum-resistant)");
    assert_eq!(newly_safe_spellings(before, &after).len(), 1);
    assert!(drift_message(before, &after).contains("REVIEW NEEDED"));
    // Negative: the way back, and a change between two statuses that are not safe.
    assert!(!drift_message(&after, before).contains("REVIEW NEEDED"));
    assert!(!drift_message(before, &before.replace("unknown", "reduced-margin")).contains("REVIEW NEEDED"));
    assert!(render_spellings()
        .contains("\nDHE-RSA-AES256-SHA -> FFDH (quantum-vulnerable), RSA (quantum-vulnerable), AES-256 (quantum-resistant)"));
}

/// C1b-8: no algorithm is in spellings.txt without its full row in
/// classification.txt, and both OID tables are there.
#[test]
fn every_result_has_a_full_row() {
    let table = render();
    for (list, text) in OUTSIDE_LISTS {
        for a in entries(text).flat_map(|name| read_entry(list, name)) {
            assert!(table.contains(&format!("\n{}\n", row(&a))), "{list}: {}", row(&a));
        }
    }
    for line in ["1.2.840.113549.2.5 -> MD5", "2.16.840.1.101.3.4.2.4 -> SHA-224", "1.3.132.0.34 -> nist/P-384"] {
        assert!(table.contains(&format!("\n{line}\n")), "{line}");
    }
}

#[test]
fn rendering_is_deterministic() {
    assert_eq!(render(), render());
}

#[test]
fn table_covers_every_family_and_status() {
    let all: Vec<Algorithm> = constructed()
        .into_iter()
        .chain(NAMES.iter().flat_map(|n| alg::identify_all(n)))
        .chain(oids().iter().flat_map(|o| alg::from_oid(o).unwrap_or_default()))
        .collect();
    for f in ALL_FAMILIES {
        assert!(all.iter().any(|a| a.family == f), "no algorithm of family {f:?} in the snapshot inputs");
    }
    for s in [
        QuantumStatus::ClassicallyBroken,
        QuantumStatus::QuantumVulnerable,
        QuantumStatus::ReducedMargin,
        QuantumStatus::Hybrid,
        QuantumStatus::QuantumResistant,
        QuantumStatus::Unknown,
    ] {
        assert!(all.iter().any(|a| a.status == s), "no algorithm with status {} in the snapshot inputs", s.label());
    }
    let labels: Vec<&str> = [QuantumStatus::Hybrid, QuantumStatus::QuantumResistant].iter().map(|s| s.label()).collect();
    assert_eq!(labels, SAFE_LABELS, "SAFE_LABELS must name exactly the statuses is_pq_safe() accepts");
    assert!(QuantumStatus::Hybrid.is_pq_safe() && QuantumStatus::QuantumResistant.is_pq_safe());
}

const BEFORE: &str = "# header\n\n## Algorithms\n\nRSA-2048 | Rsa | pke | quantum-vulnerable | L0\n\
                      AES-128 | Aes | block-cipher | reduced-margin | L1\n\
                      ML-KEM-768 | MlKem | kem | quantum-resistant | L3\n\n## identify_all: input -> algorithms\n\n\
                      \"x\" -> RSA-2048\n";

#[test]
fn a_status_raised_to_safe_is_flagged_for_review() {
    // Positive: AES-128 moves from reduced-margin to quantum-resistant.
    let after = BEFORE.replace("AES-128 | Aes | block-cipher | reduced-margin", "AES-128 | Aes | block-cipher | quantum-resistant");
    assert_eq!(newly_safe(BEFORE, &after), ["AES-128: reduced-margin -> quantum-resistant"]);
    let msg = drift_message(BEFORE, &after);
    assert!(msg.contains("REVIEW NEEDED") && msg.contains("AES-128: reduced-margin -> quantum-resistant"), "{msg}");
    assert!(msg.contains("- AES-128 | Aes | block-cipher | reduced-margin | L1"), "{msg}");
    assert!(msg.contains("+ AES-128 | Aes | block-cipher | quantum-resistant | L1"), "{msg}");

    // Positive: a new algorithm that arrives already safe.
    let added = BEFORE.replace("\n\n## identify_all", "\nFOO-1 | HybridKem | kem | hybrid-pq | L3\n\n## identify_all");
    assert_eq!(newly_safe(BEFORE, &added), ["FOO-1: (new) -> hybrid-pq"]);
}

#[test]
fn other_changes_are_drift_but_not_flagged_for_review() {
    // Negative: lowering a status is drift, but needs no REVIEW-NEEDED line.
    let lowered = BEFORE.replace("ML-KEM-768 | MlKem | kem | quantum-resistant", "ML-KEM-768 | MlKem | kem | unknown");
    assert!(newly_safe(BEFORE, &lowered).is_empty());
    let msg = drift_message(BEFORE, &lowered);
    assert!(!msg.contains("REVIEW NEEDED"), "{msg}");
    assert!(msg.contains("+ ML-KEM-768 | MlKem | kem | unknown"), "{msg}");

    // Negative: a status word outside the table (an identify_all line, a
    // comment) is not read as a classification.
    let elsewhere =
        BEFORE.replace("\"x\" -> RSA-2048", "\"x\" -> RSA-2048 | Rsa | pke | quantum-resistant") + "# BAR | X | kem | hybrid-pq\n";
    assert!(newly_safe(BEFORE, &elsewhere).is_empty());

    // An unchanged table has no drift at all.
    assert!(changed_lines(BEFORE, BEFORE).is_empty());
    assert!(newly_safe(BEFORE, BEFORE).is_empty());
}

#[test]
fn a_new_kms_name_mapped_to_a_safe_algorithm_is_flagged_for_review() {
    let before = "## Algorithms\n\nML-DSA-65 | MlDsa | signature | quantum-resistant | L3\n\n\
                  ## kms_names: provider key-spec name -> algorithm\n\n\
                  aws \"RSA_2048\" -> RSA-2048 (quantum-vulnerable)\n";
    // Positive: a new name that maps to an algorithm already in the table.
    let added = format!("{before}aws \"ML_DSA_65\" -> ML-DSA-65 (quantum-resistant)\n");
    assert!(newly_safe(before, &added).is_empty(), "the algorithm itself is not new");
    assert_eq!(newly_safe_mappings(before, &added), ["aws \"ML_DSA_65\" -> ML-DSA-65 (quantum-resistant)"]);
    assert!(drift_message(before, &added).contains("REVIEW NEEDED"));
    // Negative: a new name that maps to a vulnerable or no algorithm, and an
    // unchanged section.
    let vulnerable = format!("{before}gcp \"EC_SIGN_P256_SHA256\" -> ECDSA-P256 (quantum-vulnerable)\ngcp \"KEM_XWING\" -> (none)\n");
    assert!(newly_safe_mappings(before, &vulnerable).is_empty());
    assert!(!drift_message(before, &vulnerable).contains("REVIEW NEEDED"));
    assert!(newly_safe_mappings(&added, &added).is_empty());
    // The rendered section uses the format these checks read.
    let rendered = render();
    assert!(rendered.contains("\naws \"ML_DSA_65\" -> ML-DSA-65 (quantum-resistant)\n"), "kms_names section format changed");
}
