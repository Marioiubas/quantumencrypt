//! libcrux-pq: an AegisQ out-of-process provider backed by libcrux, Cryspen's
//! Rust implementations of ML-KEM (FIPS 203) and ML-DSA (FIPS 204), parts of
//! which are formally verified. It speaks the provider protocol of
//! docs/PROVIDER_PROTOCOL.md: one JSON request per line on stdin, one JSON
//! response per line on stdout.
//!
//!     aegisq bench kat --provider-cmd tools/providers/libcrux-pq/target/release/libcrux-pq
//!
//! libcrux is a separate implementation from the two AegisQ runs itself
//! (RustCrypto and aws-lc-rs), so its answers are an independent check of
//! the vectors. This program only calls libcrux's public API; it implements
//! no cryptography. What that API cannot do is answered "unsupported" with
//! the reason, so AegisQ reports it as skipped:
//!
//!   - HashML-DSA with any pre-hash but SHAKE-128: libcrux offers SHAKE-128 only.
//!   - The external_mu interface: libcrux takes the message, not mu.
//!   - SLH-DSA: not in libcrux.
//!
//! Requests carry published test vectors only (docs/PROVIDER_PROTOCOL.md).
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, BufRead, Read, Write};

use serde::{Deserialize, Serialize};
use serde_json::Value;

const PROTOCOL_VERSION: u64 = 1;
/// One request line, at most. AegisQ's largest requests are far below this.
const MAX_REQUEST_LINE: usize = 16 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    protocol: u64,
    id: u64,
    op: String,
    // Absent from `hello`.
    #[serde(default)]
    param: String,
    #[serde(default)]
    inputs: BTreeMap<String, String>,
}

#[derive(Serialize, Debug, PartialEq)]
#[serde(untagged)]
enum Response {
    Ok { id: u64, ok: bool, outputs: BTreeMap<&'static str, Value> },
    Unsupported { id: u64, unsupported: bool, reason: String },
    Error { id: u64, error: String },
}

fn ok(id: u64, outputs: Vec<(&'static str, Value)>) -> Response {
    Response::Ok { id, ok: true, outputs: outputs.into_iter().collect() }
}

fn unsupported(id: u64, reason: impl Into<String>) -> Response {
    Response::Unsupported { id, unsupported: true, reason: reason.into() }
}

fn error(id: u64, msg: impl Into<String>) -> Response {
    Response::Error { id, error: msg.into() }
}

const NO_SLH_DSA: &str = "libcrux has no SLH-DSA";
const NO_MU: &str = "libcrux signs and verifies the message, not mu: the external_mu interface is not available";

fn hex(b: &[u8]) -> Value {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    Value::String(s)
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    s.as_bytes().chunks(2).map(|p| Some(digit(p[0])? << 4 | digit(p[1])?)).collect()
}

/// The named input as bytes, or a message for an `error` response.
fn bytes(r: &Request, key: &str) -> Result<Vec<u8>, String> {
    let s = r.inputs.get(key).ok_or_else(|| format!("missing input {key:?}"))?;
    unhex(s).ok_or_else(|| format!("input {key:?} is not hex"))
}

fn text<'a>(r: &'a Request, key: &str) -> Result<&'a str, String> {
    r.inputs.get(key).map(String::as_str).ok_or_else(|| format!("missing input {key:?}"))
}

/// The named input as exactly N bytes.
fn fixed<const N: usize>(r: &Request, key: &str) -> Result<[u8; N], String> {
    let b = bytes(r, key)?;
    let n = b.len();
    b.try_into().map_err(|_| format!("input {key:?} must be {N} bytes, got {n}"))
}

/// `b` as exactly N bytes, or None (the caller decides what a wrong length means).
fn sized<const N: usize>(b: &[u8]) -> Option<[u8; N]> {
    b.try_into().ok()
}

macro_rules! ml_kem {
    ($m:ident, $r:expr) => {{
        use libcrux_ml_kem::$m as k;
        let r = $r;
        let res: Result<Response, String> = (|| match r.op.as_str() {
            "ml_kem_keygen" | "ml_kem_keygen_ek" => {
                let d: [u8; 32] = fixed(r, "d")?;
                let z: [u8; 32] = fixed(r, "z")?;
                let mut seed = [0u8; 64];
                seed[..32].copy_from_slice(&d);
                seed[32..].copy_from_slice(&z);
                let pair = k::generate_key_pair(seed);
                let ek = hex(pair.public_key().as_slice());
                if r.op == "ml_kem_keygen" {
                    Ok(ok(r.id, vec![("ek", ek), ("dk", hex(pair.private_key().as_slice()))]))
                } else {
                    Ok(ok(r.id, vec![("ek", ek)]))
                }
            }
            "ml_kem_encaps" => {
                let ek = bytes(r, "ek")?;
                let ek = libcrux_ml_kem::MlKemPublicKey::from(sized(&ek).ok_or("ek has the wrong length for the parameter set")?);
                let m: [u8; 32] = fixed(r, "m")?;
                let (c, key) = k::encapsulate(&ek, m);
                Ok(ok(r.id, vec![("c", hex(c.as_slice())), ("k", hex(&key))]))
            }
            "ml_kem_decaps" => {
                let dk = bytes(r, "dk")?;
                let dk = libcrux_ml_kem::MlKemPrivateKey::from(sized(&dk).ok_or("dk has the wrong length for the parameter set")?);
                let c = bytes(r, "c")?;
                let c = libcrux_ml_kem::MlKemCiphertext::from(sized(&c).ok_or("c has the wrong length for the parameter set")?);
                Ok(ok(r.id, vec![("k", hex(&k::decapsulate(&dk, &c)))]))
            }
            // FIPS 203 7.2: the length, then the modulus check.
            "ml_kem_check_ek" => {
                let ek = bytes(r, "ek")?;
                let accepted = sized(&ek).map(|a| k::validate_public_key(&libcrux_ml_kem::MlKemPublicKey::from(a))).unwrap_or(false);
                Ok(ok(r.id, vec![("accepted", Value::Bool(accepted))]))
            }
            // FIPS 203 7.3: the length, then the hash check H(ek). libcrux exposes
            // the dk-only check in its portable backend; it is the same check.
            "ml_kem_check_dk" => {
                let dk = bytes(r, "dk")?;
                let accepted =
                    sized(&dk).map(|a| k::portable::validate_private_key_only(&libcrux_ml_kem::MlKemPrivateKey::from(a))).unwrap_or(false);
                Ok(ok(r.id, vec![("accepted", Value::Bool(accepted))]))
            }
            op => Ok(unsupported(r.id, format!("operation {op:?} is not known to this helper"))),
        })();
        res.unwrap_or_else(|e| error(r.id, e))
    }};
}

macro_rules! ml_dsa {
    ($m:ident, $r:expr) => {{
        use libcrux_ml_dsa::$m as d;
        let r = $r;
        let res: Result<Response, String> = (|| match r.op.as_str() {
            "ml_dsa_keygen" => {
                let seed: [u8; 32] = fixed(r, "seed")?;
                let pair = d::generate_key_pair(seed);
                Ok(ok(r.id, vec![("pk", hex(pair.verification_key.as_slice())), ("sk", hex(pair.signing_key.as_slice()))]))
            }
            "ml_dsa_sign" => {
                let sk = bytes(r, "sk")?;
                let sk = libcrux_ml_dsa::MLDSASigningKey::new(sized(&sk).ok_or("sk has the wrong length for the parameter set")?);
                let message = bytes(r, "message")?;
                let context = bytes(r, "context")?;
                // Absent rnd means deterministic signing: rnd = 0^32 (FIPS 204 Algorithm 2).
                let rnd: [u8; 32] = if r.inputs.contains_key("rnd") { fixed(r, "rnd")? } else { [0; 32] };
                let signed = match (text(r, "interface")?, r.inputs.get("pre_hash").map(String::as_str)) {
                    ("external", None) => d::sign(&sk, &message, &context, rnd),
                    ("external", Some("SHAKE-128")) => d::sign_pre_hashed_shake128(&sk, &message, &context, rnd),
                    ("external", Some(h)) => {
                        return Ok(unsupported(r.id, format!("libcrux offers HashML-DSA with SHAKE-128 only, not {h}")))
                    }
                    ("internal", None) => d::sign_internal(&sk, &message, rnd),
                    ("external_mu", _) => return Ok(unsupported(r.id, NO_MU)),
                    (i, _) => return Err(format!("interface {i:?} with these inputs is not valid for ML-DSA")),
                };
                let sig = signed.map_err(|e| format!("signing failed: {e:?}"))?;
                Ok(ok(r.id, vec![("signature", hex(sig.as_slice()))]))
            }
            "ml_dsa_verify" => {
                let pk = bytes(r, "pk")?;
                let signature = bytes(r, "signature")?;
                let message = bytes(r, "message")?;
                let context = bytes(r, "context")?;
                let interface = text(r, "interface")?;
                let pre_hash = r.inputs.get("pre_hash").map(String::as_str);
                match (interface, pre_hash) {
                    ("external", None | Some("SHAKE-128")) | ("internal", None) => {}
                    ("external", Some(h)) => {
                        return Ok(unsupported(r.id, format!("libcrux offers HashML-DSA with SHAKE-128 only, not {h}")))
                    }
                    ("external_mu", _) => return Ok(unsupported(r.id, NO_MU)),
                    (i, _) => return Err(format!("interface {i:?} with these inputs is not valid for ML-DSA")),
                }
                // A key or signature of the wrong length is rejected, not an error.
                let (Some(pk), Some(sig)) = (sized(&pk), sized(&signature)) else {
                    return Ok(ok(r.id, vec![("valid", Value::Bool(false))]));
                };
                let pk = libcrux_ml_dsa::MLDSAVerificationKey::new(pk);
                let sig = libcrux_ml_dsa::MLDSASignature::new(sig);
                let valid = match (interface, pre_hash) {
                    ("external", None) => d::verify(&pk, &message, &context, &sig),
                    ("external", Some(_)) => d::verify_pre_hashed_shake128(&pk, &message, &context, &sig),
                    _ => d::verify_internal(&pk, &message, &sig),
                }
                .is_ok();
                Ok(ok(r.id, vec![("valid", Value::Bool(valid))]))
            }
            op => Ok(unsupported(r.id, format!("operation {op:?} is not known to this helper"))),
        })();
        res.unwrap_or_else(|e| error(r.id, e))
    }};
}

/// The backend libcrux picks on this machine. Its build scripts compile the
/// AVX2 code on every x86-64 target and the Neon code on every AArch64 one,
/// unless an environment variable says no, and `libcrux-platform` then
/// decides at run time. (The dk-only key check has a portable form only.)
fn backend() -> &'static str {
    let off = |v: Option<&str>| matches!(v, Some("1" | "y" | "Y"));
    if cfg!(target_arch = "x86_64") && !off(option_env!("LIBCRUX_DISABLE_SIMD256")) && libcrux_platform::simd256_support() {
        "AVX2"
    } else if cfg!(target_arch = "aarch64") && !off(option_env!("LIBCRUX_DISABLE_SIMD128")) && libcrux_platform::simd128_support() {
        "Neon"
    } else {
        "portable"
    }
}

fn answer(r: &Request) -> Response {
    if r.protocol != PROTOCOL_VERSION {
        return error(r.id, format!("unsupported protocol version {} (this helper speaks {PROTOCOL_VERSION})", r.protocol));
    }
    let op = r.op.as_str();
    if op == "hello" {
        return ok(
            r.id,
            vec![
                ("name", Value::String("libcrux-pq".into())),
                ("about", Value::String(format!("libcrux-ml-kem 0.0.13 and libcrux-ml-dsa 0.0.13 ({} backend)", backend()))),
            ],
        );
    }
    if op.starts_with("slh_dsa_") {
        return unsupported(r.id, NO_SLH_DSA);
    }
    match (op.split('_').take(2).collect::<Vec<_>>().join("_").as_str(), r.param.as_str()) {
        ("ml_kem", "ML-KEM-512") => ml_kem!(mlkem512, r),
        ("ml_kem", "ML-KEM-768") => ml_kem!(mlkem768, r),
        ("ml_kem", "ML-KEM-1024") => ml_kem!(mlkem1024, r),
        ("ml_dsa", "ML-DSA-44") => ml_dsa!(ml_dsa_44, r),
        ("ml_dsa", "ML-DSA-65") => ml_dsa!(ml_dsa_65, r),
        ("ml_dsa", "ML-DSA-87") => ml_dsa!(ml_dsa_87, r),
        ("ml_kem" | "ml_dsa", p) => unsupported(r.id, format!("parameter set {p:?} is not known to this helper")),
        _ => unsupported(r.id, format!("operation {op:?} is not known to this helper")),
    }
}

/// One response line for one request line. A malformed request gets an
/// error with id 0: AegisQ treats an answer to the wrong id as a protocol
/// failure, which is the right outcome.
fn respond(line: &[u8]) -> String {
    let resp = match serde_json::from_slice::<Request>(line) {
        Ok(r) => answer(&r),
        Err(e) => error(
            serde_json::from_slice::<Value>(line).ok().and_then(|v| v.get("id")?.as_u64()).unwrap_or(0),
            format!("malformed request: {e}"),
        ),
    };
    serde_json::to_string(&resp).expect("a response serialises")
}

fn main() {
    if std::env::args_os().len() > 1 {
        eprintln!("usage: libcrux-pq (speaks the AegisQ provider protocol on stdin and stdout)");
        std::process::exit(2);
    }
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut line = Vec::new();
    loop {
        line.clear();
        // Read at most one byte past the cap, so an overlong line is refused unread.
        let n = match (&mut input).take(MAX_REQUEST_LINE as u64 + 1).read_until(b'\n', &mut line) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("libcrux-pq: {e}");
                std::process::exit(1);
            }
        };
        if n == 0 {
            return;
        }
        if line.len() > MAX_REQUEST_LINE && line.last() != Some(&b'\n') {
            eprintln!("libcrux-pq: a request line is longer than {MAX_REQUEST_LINE} bytes");
            std::process::exit(1);
        }
        let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
        let resp = respond(trimmed);
        if writeln!(out, "{resp}").and_then(|_| out.flush()).is_err() {
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(line: &str) -> Value {
        serde_json::from_str(&respond(line.as_bytes())).unwrap()
    }

    #[test]
    fn hello_names_the_provider() {
        // The handshake as AegisQ sends it: no param and no inputs.
        let v = ask(r#"{"protocol":1,"id":1,"op":"hello"}"#);
        assert_eq!(v["ok"], true);
        assert_eq!(v["outputs"]["name"], "libcrux-pq");
    }

    #[test]
    fn unknown_fields_trailing_data_and_wrong_protocol_are_errors() {
        assert!(ask(r#"{"protocol":1,"id":2,"op":"hello","param":"","inputs":{},"x":1}"#)["error"].is_string());
        assert!(ask(r#"{"protocol":1,"id":2,"op":"hello","param":"","inputs":{}} {}"#)["error"].is_string());
        let v = ask(r#"{"protocol":2,"id":3,"op":"hello","param":"","inputs":{}}"#);
        assert_eq!(v["id"], 3);
        assert!(v["error"].as_str().unwrap().contains("protocol"));
    }

    #[test]
    fn slh_dsa_external_mu_and_other_pre_hashes_are_unsupported() {
        assert_eq!(ask(r#"{"protocol":1,"id":4,"op":"slh_dsa_keygen","param":"SLH-DSA-SHA2-128s","inputs":{}}"#)["unsupported"], true);
        let sk = "00".repeat(4032);
        let line = format!(
            r#"{{"protocol":1,"id":5,"op":"ml_dsa_sign","param":"ML-DSA-65","inputs":{{"sk":"{sk}","interface":"external_mu","message":"00","context":""}}}}"#
        );
        assert_eq!(ask(&line)["unsupported"], true);
        let line = format!(
            r#"{{"protocol":1,"id":6,"op":"ml_dsa_sign","param":"ML-DSA-65","inputs":{{"sk":"{sk}","interface":"external","message":"00","context":"","pre_hash":"SHA2-256"}}}}"#
        );
        assert_eq!(ask(&line)["unsupported"], true);
    }

    #[test]
    fn ml_kem_round_trip_and_key_checks() {
        for (param, eklen) in [("ML-KEM-512", 800), ("ML-KEM-768", 1184), ("ML-KEM-1024", 1568)] {
            let kg = ask(&format!(
                r#"{{"protocol":1,"id":7,"op":"ml_kem_keygen","param":"{param}","inputs":{{"d":"{}","z":"{}"}}}}"#,
                "11".repeat(32),
                "22".repeat(32)
            ));
            let ek = kg["outputs"]["ek"].as_str().unwrap().to_string();
            let dk = kg["outputs"]["dk"].as_str().unwrap().to_string();
            assert_eq!(ek.len(), eklen * 2);
            let en = ask(&format!(
                r#"{{"protocol":1,"id":8,"op":"ml_kem_encaps","param":"{param}","inputs":{{"ek":"{ek}","m":"{}"}}}}"#,
                "33".repeat(32)
            ));
            let de = ask(&format!(
                r#"{{"protocol":1,"id":9,"op":"ml_kem_decaps","param":"{param}","inputs":{{"dk":"{dk}","c":"{}"}}}}"#,
                en["outputs"]["c"].as_str().unwrap()
            ));
            assert_eq!(en["outputs"]["k"], de["outputs"]["k"]);
            let check = |op: &str, key: &str, val: &str| {
                ask(&format!(r#"{{"protocol":1,"id":10,"op":"{op}","param":"{param}","inputs":{{"{key}":"{val}"}}}}"#))["outputs"]
                    ["accepted"]
                    .clone()
            };
            assert_eq!(check("ml_kem_check_ek", "ek", &ek), true);
            assert_eq!(check("ml_kem_check_dk", "dk", &dk), true);
            assert_eq!(check("ml_kem_check_ek", "ek", &ek[2..]), false, "short ek");
            // The H(ek) copy inside dk altered: 7.3 rejects it.
            let mut bad = dk.clone().into_bytes();
            let at = bad.len() - 64 - 2;
            bad[at] = if bad[at] == b'0' { b'1' } else { b'0' };
            assert_eq!(check("ml_kem_check_dk", "dk", std::str::from_utf8(&bad).unwrap()), false);
            // Modulus check: the first coefficient set to 4095 (> q).
            let mut over = ek.clone().into_bytes();
            over[..4].copy_from_slice(b"ff0f");
            assert_eq!(check("ml_kem_check_ek", "ek", std::str::from_utf8(&over).unwrap()), false);
        }
    }

    #[test]
    fn ml_dsa_sign_and_verify_every_supported_interface() {
        for param in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
            let kg = ask(&format!(
                r#"{{"protocol":1,"id":11,"op":"ml_dsa_keygen","param":"{param}","inputs":{{"seed":"{}"}}}}"#,
                "44".repeat(32)
            ));
            let pk = kg["outputs"]["pk"].as_str().unwrap().to_string();
            let sk = kg["outputs"]["sk"].as_str().unwrap().to_string();
            for (interface, extra) in [("external", ""), ("external", r#","pre_hash":"SHAKE-128""#), ("internal", "")] {
                let sig = ask(&format!(
                    r#"{{"protocol":1,"id":12,"op":"ml_dsa_sign","param":"{param}","inputs":{{"sk":"{sk}","interface":"{interface}","message":"abcd","context":"01"{extra}}}}}"#
                ));
                let sig = sig["outputs"]["signature"].as_str().unwrap_or_else(|| panic!("{param} {interface}: {sig}")).to_string();
                let verify = |msg: &str| {
                    ask(&format!(
                        r#"{{"protocol":1,"id":13,"op":"ml_dsa_verify","param":"{param}","inputs":{{"pk":"{pk}","interface":"{interface}","message":"{msg}","context":"01","signature":"{sig}"{extra}}}}}"#
                    ))["outputs"]["valid"]
                        .clone()
                };
                assert_eq!(verify("abcd"), true, "{param} {interface} {extra}");
                assert_eq!(verify("abce"), false, "{param} {interface} {extra}");
            }
        }
    }

    #[test]
    fn wrong_lengths_are_rejections_or_errors_never_panics() {
        let v = ask(
            r#"{"protocol":1,"id":14,"op":"ml_dsa_verify","param":"ML-DSA-44","inputs":{"pk":"00","interface":"external","message":"","context":"","signature":"00"}}"#,
        );
        assert_eq!(v["outputs"]["valid"], false);
        let v = ask(r#"{"protocol":1,"id":15,"op":"ml_kem_decaps","param":"ML-KEM-768","inputs":{"dk":"00","c":"00"}}"#);
        assert!(v["error"].is_string());
        let v = ask(r#"{"protocol":1,"id":16,"op":"ml_kem_keygen","param":"ML-KEM-768","inputs":{"d":"zz","z":"00"}}"#);
        assert!(v["error"].is_string());
    }
}
