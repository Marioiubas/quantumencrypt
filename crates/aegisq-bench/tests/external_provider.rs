//! The out-of-process provider protocol (docs/PROVIDER_PROTOCOL.md).
//!
//! - A relay that answers the protocol with the built-in RustCrypto provider
//!   must give exactly the verdicts RustCrypto gives in-process, for every
//!   operation of every embedded vector set; with altered expected values,
//!   every case that passed must fail (negative control).
//! - The Go `crypto/mlkem` helper (tools/providers/go-mlkem) passes what its
//!   API can run, skips the rest with a reason, and fails every altered case.
//! - So does the libcrux helper (tools/providers/libcrux-pq), which runs
//!   every ML-KEM operation and most ML-DSA ones; it needs only cargo, so it
//!   always runs.
//! - Helpers that crash, hang, or answer with oversized or malformed lines
//!   produce failures, never a pass or a skip.
//!
//! The Go tests are skipped when `go` is not installed, unless
//! `AEGISQ_REQUIRE_INTEROP=1` (CI sets it).

use aegisq_bench::acvp::VectorSet;
use aegisq_bench::hex;
use aegisq_bench::kat::{run, CaseResult, KatReport, Verdict};
use aegisq_bench::provider::{
    Answer, DsaInterface, DsaParam, KemParam, Provider, SignInput, SlhInterface, SlhParam, SlhSignInput, SlhVerifyInput, VerifyInput,
};
use aegisq_bench::providers::external::{External, Transport, MAX_RESPONSE_LINE};
use aegisq_bench::providers::{self};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// A relay: the protocol answered by a built-in provider, in-process.
// ---------------------------------------------------------------------------

/// Answers protocol requests with a built-in provider. Decoding uses only
/// `serde_json` and the documented field names, so it checks the request
/// encoding against the protocol description, not against AegisQ's own
/// encoder.
struct Relay {
    inner: &'static dyn Provider,
    /// Rewrites each response line before it is returned.
    tamper: fn(Value) -> Value,
}

fn relay(tamper: fn(Value) -> Value) -> External {
    let inner = providers::by_name("rustcrypto").unwrap();
    External::with_transport("relay", Box::new(Relay { inner, tamper }))
}

fn kem(param: Option<&str>) -> KemParam {
    KemParam::parse(param.unwrap()).unwrap()
}

fn dsa(param: Option<&str>) -> DsaParam {
    DsaParam::parse(param.unwrap()).unwrap()
}

fn slh(param: Option<&str>) -> SlhParam {
    SlhParam::parse(param.unwrap()).unwrap()
}

fn dsa_interface(s: &str) -> DsaInterface {
    match s {
        "external" => DsaInterface::External,
        "internal" => DsaInterface::Internal,
        "external_mu" => DsaInterface::ExternalMu,
        other => panic!("unknown interface {other}"),
    }
}

fn slh_interface(s: &str) -> SlhInterface {
    match s {
        "external" => SlhInterface::External,
        "internal" => SlhInterface::Internal,
        other => panic!("unknown interface {other}"),
    }
}

fn pair((a, b): (Vec<u8>, Vec<u8>), x: &str, y: &str) -> Value {
    json!({ x: hex::encode(&a), y: hex::encode(&b) })
}

impl Transport for Relay {
    fn exchange(&mut self, request: &str) -> Result<String, String> {
        assert!(!request.contains('\n'), "a request is one line");
        let req: Value = serde_json::from_str(request).expect("request is JSON");
        let keys: BTreeSet<&str> = req.as_object().unwrap().keys().map(String::as_str).collect();
        assert!(keys.is_subset(&BTreeSet::from(["protocol", "id", "op", "param", "inputs"])), "{keys:?}");
        assert_eq!(req["protocol"], 1);
        let id = req["id"].as_u64().expect("numeric id");
        let op = req["op"].as_str().expect("op");
        let param = req.get("param").and_then(Value::as_str);
        let inputs = req["inputs"].as_object().expect("inputs object");
        assert!(inputs.values().all(Value::is_string), "every input is a string: {inputs:?}");
        let h = |k: &str| hex::decode(inputs.get(k).and_then(Value::as_str).unwrap_or_else(|| panic!("{op}: no input {k}"))).unwrap();
        let opt_h = |k: &str| inputs.get(k).map(|v| hex::decode(v.as_str().unwrap()).unwrap());
        let s = |k: &str| inputs.get(k).and_then(Value::as_str);
        let p = self.inner;
        let answer: Answer<Value> = match op {
            "hello" => Answer::Value(json!({ "name": "relay", "about": "RustCrypto over the provider protocol" })),
            "ml_kem_keygen" => p.ml_kem_keygen(kem(param), &h("d"), &h("z")).map(|v| pair(v, "ek", "dk")),
            "ml_kem_encaps" => p.ml_kem_encaps(kem(param), &h("ek"), &h("m")).map(|v| pair(v, "c", "k")),
            "ml_kem_decaps" => p.ml_kem_decaps(kem(param), &h("dk"), &h("c")).map(|k| json!({ "k": hex::encode(&k) })),
            "ml_kem_check_ek" => p.ml_kem_accepts_ek(kem(param), &h("ek")).map(|a| json!({ "accepted": a })),
            "ml_kem_check_dk" => p.ml_kem_accepts_dk(kem(param), &h("dk")).map(|a| json!({ "accepted": a })),
            "ml_dsa_keygen" => p.ml_dsa_keygen(dsa(param), &h("seed")).map(|v| pair(v, "pk", "sk")),
            "ml_dsa_sign" => {
                let (sk, message, context, rnd) = (h("sk"), h("message"), h("context"), opt_h("rnd"));
                let input = SignInput {
                    sk: &sk,
                    interface: dsa_interface(s("interface").unwrap()),
                    message: &message,
                    context: &context,
                    rnd: rnd.as_deref(),
                    pre_hash: s("pre_hash"),
                };
                p.ml_dsa_sign(dsa(param), &input).map(|sig| json!({ "signature": hex::encode(&sig) }))
            }
            "ml_dsa_verify" => {
                let (pk, message, context, signature) = (h("pk"), h("message"), h("context"), h("signature"));
                let input = VerifyInput {
                    pk: &pk,
                    interface: dsa_interface(s("interface").unwrap()),
                    message: &message,
                    context: &context,
                    signature: &signature,
                    pre_hash: s("pre_hash"),
                };
                p.ml_dsa_verify(dsa(param), &input).map(|v| json!({ "valid": v }))
            }
            "slh_dsa_keygen" => p.slh_dsa_keygen(slh(param), &h("sk_seed"), &h("sk_prf"), &h("pk_seed")).map(|v| pair(v, "pk", "sk")),
            "slh_dsa_sign" => {
                let (sk, message, context, addrnd) = (h("sk"), h("message"), h("context"), opt_h("addrnd"));
                let input = SlhSignInput {
                    sk: &sk,
                    interface: slh_interface(s("interface").unwrap()),
                    message: &message,
                    context: &context,
                    addrnd: addrnd.as_deref(),
                    pre_hash: s("pre_hash"),
                };
                p.slh_dsa_sign(slh(param), &input).map(|sig| json!({ "signature": hex::encode(&sig) }))
            }
            "slh_dsa_verify" => {
                let (pk, message, context, signature) = (h("pk"), h("message"), h("context"), h("signature"));
                let input = SlhVerifyInput {
                    pk: &pk,
                    interface: slh_interface(s("interface").unwrap()),
                    message: &message,
                    context: &context,
                    signature: &signature,
                    pre_hash: s("pre_hash"),
                };
                p.slh_dsa_verify(slh(param), &input).map(|v| json!({ "valid": v }))
            }
            other => Answer::Unsupported(format!("unknown operation {other}").into()),
        };
        let response = match answer {
            Answer::Value(outputs) => json!({ "id": id, "ok": true, "outputs": outputs }),
            Answer::Unsupported(reason) => json!({ "id": id, "unsupported": true, "reason": reason }),
            Answer::Rejected(e) | Answer::Failed(e) => json!({ "id": id, "error": e }),
        };
        Ok((self.tamper)(response).to_string())
    }
}

/// (vector set, operation, parameter set, tg, tc, verdict) for every result,
/// without the provider name.
fn verdicts(r: &KatReport) -> Vec<(String, String, String, u64, u64, Verdict)> {
    r.results
        .iter()
        .map(|c| (c.vector_set.clone(), c.operation.clone(), c.parameter_set.clone(), c.tg_id, c.tc_id, c.verdict.clone()))
        .collect()
}

#[test]
fn the_protocol_carries_every_operation_unchanged() {
    let sets = aegisq_bench::embedded();
    let ext = relay(|v| v);
    assert_eq!(ext.name(), "external:relay");
    assert!(ext.about().contains("RustCrypto over the provider protocol"), "{}", ext.about());
    let direct = run(&sets, &[providers::by_name("rustcrypto").unwrap()]);
    let through = run(&sets, &[&ext]);
    assert!(through.results.iter().all(|r| r.provider == "external:relay"));
    assert_eq!(verdicts(&direct), verdicts(&through));
    let t = through.totals();
    assert!(t.pass >= 140 && t.fail == 0, "{t:?}");
    assert_eq!(ext.stopped(), None);
}

/// The expected output to alter for a result: the last one the operation
/// compares, so a missed comparison shows.
fn field(set: &VectorSet, function: Option<&str>, operation: &str) -> &'static str {
    match (set.algorithm.as_str(), set.mode.as_str(), function) {
        ("ML-KEM", "keyGen", _) if operation == "keyGen (ek only)" => "ek",
        ("ML-KEM", "keyGen", _) => "dk",
        ("ML-KEM", "encapDecap", Some("encapsulation" | "decapsulation")) => "k",
        ("ML-DSA" | "SLH-DSA", "keyGen", _) => "sk",
        ("ML-DSA" | "SLH-DSA", "sigGen", _) => "signature",
        _ => "testPassed",
    }
}

fn tamper(v: &mut Value) {
    match v {
        Value::Bool(b) => *b = !*b,
        Value::String(s) => {
            let last = s.pop().expect("non-empty hex");
            s.push(if last == '0' { '1' } else { '0' });
        }
        other => panic!("cannot tamper with {other}"),
    }
}

/// Alters, in every case that passed, the expected value its operation
/// compares last; runs again; and requires every such case to fail.
fn negative_control(p: &dyn Provider, min_passed: usize) {
    let sets = aegisq_bench::embedded();
    let before = run(&sets, &[p]);
    let passed: Vec<&CaseResult> = before.results.iter().filter(|r| r.verdict == Verdict::Pass).collect();
    assert!(passed.len() >= min_passed, "too few passing cases for a useful control: {}", passed.len());

    let mut altered = sets.clone();
    for (_, set) in &mut altered {
        let snapshot = set.clone();
        for g in &mut set.groups {
            for t in &mut g.tests {
                let tc = t["tcId"].as_u64().unwrap();
                let Some(r) = passed.iter().find(|r| r.vector_set == snapshot.label() && r.tg_id == g.tg_id && r.tc_id == tc) else {
                    continue;
                };
                let f = field(&snapshot, g.function.as_deref(), &r.operation);
                tamper(t.get_mut(f).unwrap_or_else(|| panic!("{} tc {tc}: no {f}", snapshot.label())));
            }
        }
    }
    let after = run(&altered, &[p]);
    let mut ops = BTreeSet::new();
    for r in &passed {
        let a = after.results.iter().find(|a| a.vector_set == r.vector_set && a.tg_id == r.tg_id && a.tc_id == r.tc_id).unwrap();
        assert!(matches!(a.verdict, Verdict::Fail(_)), "{} {} tc {} still {:?}", a.vector_set, a.operation, a.tc_id, a.verdict);
        ops.insert((r.vector_set.clone(), r.operation.clone()));
    }
    assert!(!ops.is_empty());
}

#[test]
fn negative_control_through_the_relay_fails_every_altered_case() {
    negative_control(&relay(|v| v), 140);
}

// ---------------------------------------------------------------------------
// Malformed responses (in-process): each is a failure, never a pass or skip.
// ---------------------------------------------------------------------------

/// Run the embedded sets against a relay whose responses (after the
/// handshake) are rewritten by `tamper`; every case must fail.
fn every_case_fails(tamper: fn(Value) -> Value, what: &str) -> KatReport {
    let sets = aegisq_bench::embedded();
    let ext = relay(tamper);
    let r = run(&sets, &[&ext]);
    let t = r.totals();
    assert_eq!((t.pass, t.skip), (0, 0), "{what}: {t:?}");
    assert_eq!(t.fail, r.results.len(), "{what}");
    r
}

/// Rewrites a response line.
type Rewrite = fn(Value) -> Value;

/// Leaves the handshake alone (id 0) and rewrites every later response.
macro_rules! after_hello {
    ($v:ident => $body:expr) => {{
        fn f(mut $v: Value) -> Value {
            if $v["id"] == 0 {
                return $v;
            }
            $body;
            $v
        }
        f
    }};
}

#[test]
fn malformed_responses_are_failures() {
    let cases: Vec<(&str, Rewrite)> = vec![
        ("unknown top-level field", after_hello!(v => v["extra"] = json!(1))),
        ("wrong id", after_hello!(v => v["id"] = json!(v["id"].as_u64().unwrap() + 1))),
        ("ok false", after_hello!(v => v["ok"] = json!(false))),
        ("ok together with error", after_hello!(v => v["error"] = json!("both"))),
        ("unsupported without a reason", after_hello!(v => v = json!({ "id": v["id"], "unsupported": true }))),
        ("unsupported with an empty reason", after_hello!(v => v = json!({ "id": v["id"], "unsupported": true, "reason": " " }))),
        ("nothing but an id", after_hello!(v => v = json!({ "id": v["id"] }))),
        ("not an object", after_hello!(v => v = json!([v["id"]]))),
        ("id as a string", after_hello!(v => v["id"] = json!(v["id"].to_string()))),
    ];
    for (what, f) in cases {
        every_case_fails(f, what);
    }
}

/// Output-level problems: the envelope is valid, the outputs are not. Every
/// case the relay would have answered with a value must fail. ML-KEM and
/// ML-DSA cover hex and true/false outputs; SLH-DSA is left out for speed.
#[test]
fn malformed_outputs_are_failures() {
    let cases: Vec<(&str, Rewrite)> = vec![
        ("an extra output", after_hello!(v => if v["outputs"].is_object() { v["outputs"]["extra"] = json!("00") })),
        (
            "a missing output",
            after_hello!(v => if let Some(o) = v["outputs"].as_object_mut() { let k = o.keys().next().unwrap().clone(); o.remove(&k); }),
        ),
        (
            "an output of the wrong type",
            after_hello!(v => if let Some(o) = v["outputs"].as_object_mut() { for x in o.values_mut() { *x = if x.is_boolean() { json!("01") } else { json!(true) } } }),
        ),
        (
            "bad hex",
            after_hello!(v => if let Some(o) = v["outputs"].as_object_mut() { for x in o.values_mut() { if x.is_string() { *x = json!("zz") } else { *x = json!(1) } } }),
        ),
        (
            "odd-length hex",
            after_hello!(v => if let Some(o) = v["outputs"].as_object_mut() { for x in o.values_mut() { if let Some(s) = x.as_str() { *x = json!(format!("{s}0")) } else { *x = json!(null) } } }),
        ),
    ];
    let mut sets = aegisq_bench::embedded();
    sets.retain(|(_, s)| s.algorithm != "SLH-DSA");
    let answered: BTreeSet<_> = run(&sets, &[&relay(|v| v)])
        .results
        .iter()
        .filter(|r| r.verdict == Verdict::Pass)
        .map(|r| (r.vector_set.clone(), r.tc_id))
        .collect();
    for (what, f) in cases {
        let ext = relay(f);
        let r = run(&sets, &[&ext]);
        for c in &r.results {
            if answered.contains(&(c.vector_set.clone(), c.tc_id)) {
                assert!(matches!(c.verdict, Verdict::Fail(_)), "{what}: {} tc {} is {:?}", c.vector_set, c.tc_id, c.verdict);
            }
            assert_ne!(c.verdict, Verdict::Pass, "{what}: {} tc {} passed", c.vector_set, c.tc_id);
        }
    }
}

#[test]
fn an_error_answer_fails_and_an_unsupported_answer_skips() {
    let sets = aegisq_bench::embedded();
    let err = run(&sets, &[&canned(|id| json!({ "id": id, "error": "refused" }))]);
    assert!(
        err.results.iter().all(|r| r.verdict == Verdict::Fail("provider rejected a valid input: refused".into())),
        "{:?}",
        err.totals()
    );

    let skip = run(&sets, &[&canned(|id| json!({ "id": id, "unsupported": true, "reason": "not here" }))]);
    assert!(skip.results.iter().all(|r| r.verdict == Verdict::Skip("not here".into())), "{:?}", skip.totals());
}

/// Answers the handshake, and every later request with the text of
/// `answer(id)`, which need not be what a JSON library would write.
struct Raw(RawAnswer);

type RawAnswer = fn(u64) -> String;

impl Transport for Raw {
    fn exchange(&mut self, request: &str) -> Result<String, String> {
        let req: Value = serde_json::from_str(request).unwrap();
        let id = req["id"].as_u64().unwrap();
        Ok(if req["op"] == "hello" {
            json!({ "id": id, "ok": true, "outputs": { "name": "raw", "about": "raw answers" } }).to_string()
        } else {
            (self.0)(id)
        })
    }
}

/// An output given twice counted with its last value, and an envelope could
/// be a list (U78b-10). The error does not repeat the line.
#[test]
fn an_answer_has_one_reading() {
    let answers: [(&str, RawAnswer); 4] = [
        ("an output twice", |id| format!(r#"{{"id":{id},"ok":true,"outputs":{{"secret-x":"00","secret-x":"01"}}}}"#)),
        ("a field twice", |id| format!(r#"{{"id":{id},"unsupported":true,"reason":"secret-x","reason":"secret-y"}}"#)),
        ("a list", |id| format!(r#"[{id},null,null,true,"secret-x",null]"#)),
        ("a wrong type", |id| format!(r#"{{"id":{id},"unsupported":"secret-x","reason":"r"}}"#)),
    ];
    let mut sets = aegisq_bench::embedded();
    sets.truncate(1);
    for (what, answer) in answers {
        let ext = External::with_transport("raw", Box::new(Raw(answer)));
        let r = run(&sets, &[&ext]);
        assert_eq!(r.totals().fail, r.results.len(), "{what}: {:?}", r.totals());
        let why = ext.stopped().expect(what);
        assert!(why.contains("malformed response") && !why.contains("secret"), "{what}: {why}");
    }
}

/// Text from the helper reaches reports only cleaned of control characters
/// and capped in length.
#[test]
fn helper_text_is_sanitised_and_bounded() {
    let sets = aegisq_bench::embedded();
    let long = "x".repeat(5000);
    let r = run(&sets, &[&canned(|id| json!({ "id": id, "unsupported": true, "reason": format!("a\u{1b}[31mb\nc{}", "x".repeat(5000)) }))]);
    for c in &r.results {
        let Verdict::Skip(why) = &c.verdict else { panic!("{:?}", c.verdict) };
        assert!(!why.chars().any(char::is_control), "{why:?}");
        assert!(why.starts_with("a?[31mb?c"), "{why:?}");
        assert!(why.chars().count() <= 300, "{}", why.len());
        assert!(!why.contains(&long));
    }
}

#[test]
fn the_handshake_name_is_checked() {
    for bad in [json!(""), json!("has space"), json!("a/b"), json!("x".repeat(41)), json!(7), json!("é")] {
        let answer = |id| json!({ "id": id, "unsupported": true, "reason": "fixed" });
        let ext = External::with_transport("fallback", Box::new(Canned { hello: json!({ "name": bad, "about": "about" }), answer }));
        assert_eq!(ext.name(), "external:fallback", "{bad}");
        let why = ext.stopped().expect("a bad handshake stops the provider");
        assert!(why.contains("handshake"), "{why}");
        let r = run(&aegisq_bench::embedded(), &[&ext]);
        assert_eq!(r.totals().fail, r.results.len());
    }
}

/// Answers the handshake with fixed outputs and every later request with
/// `answer(id)`, computing nothing.
struct Canned {
    hello: Value,
    answer: fn(u64) -> Value,
}

impl Transport for Canned {
    fn exchange(&mut self, request: &str) -> Result<String, String> {
        let req: Value = serde_json::from_str(request).unwrap();
        let id = req["id"].as_u64().unwrap();
        Ok(if req["op"] == "hello" {
            json!({ "id": id, "ok": true, "outputs": self.hello }).to_string()
        } else {
            (self.answer)(id).to_string()
        })
    }
}

fn canned(answer: fn(u64) -> Value) -> External {
    External::with_transport("canned", Box::new(Canned { hello: json!({ "name": "canned", "about": "canned answers" }), answer }))
}

// ---------------------------------------------------------------------------
// Real processes: the Go helper and scripted misbehaving helpers.
// ---------------------------------------------------------------------------

fn require_interop() -> bool {
    std::env::var("AEGISQ_REQUIRE_INTEROP").is_ok_and(|v| v == "1")
}

/// Build tools/providers/go-mlkem into `dir`, or `None` (skip) without Go.
fn build_go_helper(dir: &Path) -> Option<PathBuf> {
    if Command::new("go").arg("version").output().is_err() {
        assert!(!require_interop(), "AEGISQ_REQUIRE_INTEROP=1 but `go` is not installed");
        eprintln!("skipping the Go provider tests: `go` is not installed");
        return None;
    }
    let exe = dir.join("go-mlkem");
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/providers/go-mlkem");
    let out = Command::new("go").args(["build", "-o"]).arg(&exe).arg(".").current_dir(&src).output().unwrap();
    assert!(out.status.success(), "go build: {}", String::from_utf8_lossy(&out.stderr));
    Some(exe)
}

fn rows<'a>(r: &'a KatReport, set: &'a str, op: &'a str) -> impl Iterator<Item = &'a CaseResult> + 'a {
    r.results.iter().filter(move |c| c.vector_set == set && c.operation == op)
}

#[test]
fn go_mlkem_passes_what_its_api_can_run_and_skips_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let Some(exe) = build_go_helper(dir.path()) else { return };
    let ext = External::spawn(&exe, &[], Duration::from_secs(30)).expect("start the Go helper");
    assert_eq!(ext.name(), "external:go-mlkem");
    assert!(ext.about().contains("crypto/mlkem"), "{}", ext.about());
    let r = run(&aegisq_bench::embedded(), &[&ext]);
    assert_eq!(ext.stopped(), None);
    let t = r.totals();
    assert_eq!(t.fail, 0, "{:#?}", r.failures().collect::<Vec<_>>());

    // keyGen: the encapsulation key from the seed, for the parameter sets Go has.
    for param in ["ML-KEM-768", "ML-KEM-1024"] {
        let ek: Vec<_> = rows(&r, "ML-KEM keyGen", "keyGen (ek only)").filter(|c| c.parameter_set == param).collect();
        assert!(!ek.is_empty() && ek.iter().all(|c| c.verdict == Verdict::Pass), "{param}: {ek:?}");
        let checks: Vec<_> = rows(&r, "ML-KEM encapDecap", "encapsulationKeyCheck").filter(|c| c.parameter_set == param).collect();
        assert!(!checks.is_empty() && checks.iter().all(|c| c.verdict == Verdict::Pass), "{param}: {checks:?}");
    }
    let skipped = |set: &str, op: &str, needle: &str| {
        let v: Vec<_> = rows(&r, set, op).collect();
        assert!(!v.is_empty(), "no {set} {op} rows");
        for c in v {
            let Verdict::Skip(why) = &c.verdict else { panic!("{set} {op} {}: {:?}", c.parameter_set, c.verdict) };
            assert!(why.contains(needle), "{set} {op}: {why}");
        }
    };
    // Encapsulation has no deterministic API in Go 1.24.
    skipped("ML-KEM encapDecap", "encapsulation", "randomness");
    // Decapsulation keys load only from the 64-byte seed, never the expanded form ACVP gives.
    skipped("ML-KEM encapDecap", "decapsulation", "seed");
    skipped("ML-KEM encapDecap", "decapsulationKeyCheck", "seed");
    // ML-KEM-512 is not in Go's crypto/mlkem, so what runs for the others skips for it.
    let ml_kem_512: Vec<_> =
        r.results.iter().filter(|c| c.parameter_set == "ML-KEM-512" && c.operation == "encapsulationKeyCheck").collect();
    assert!(!ml_kem_512.is_empty());
    assert!(ml_kem_512.iter().all(|c| matches!(&c.verdict, Verdict::Skip(w) if w.contains("ML-KEM-512"))), "{ml_kem_512:?}");
    // Neither ML-DSA nor SLH-DSA is in Go's standard library.
    assert!(r.results.iter().filter(|c| !c.vector_set.starts_with("ML-KEM")).all(|c| matches!(c.verdict, Verdict::Skip(_))));
}

#[test]
fn negative_control_through_the_go_helper_fails_every_altered_case() {
    let dir = tempfile::tempdir().unwrap();
    let Some(exe) = build_go_helper(dir.path()) else { return };
    let ext = External::spawn(&exe, &[], Duration::from_secs(30)).unwrap();
    negative_control(&ext, 12);
}

// ---------------------------------------------------------------------------
// The libcrux helper (tools/providers/libcrux-pq): a third implementation,
// independent of the built-in RustCrypto and aws-lc-rs providers.
// ---------------------------------------------------------------------------

/// Build tools/providers/libcrux-pq with cargo (--locked, release), into the
/// workspace's target directory, so a rebuild is incremental. It always runs:
/// it needs nothing but cargo.
fn build_libcrux_helper() -> PathBuf {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/providers/libcrux-pq");
    let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/libcrux-pq");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .args(["build", "--locked", "--release", "-q", "--manifest-path"])
        .arg(src.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target)
        .output()
        .unwrap();
    assert!(out.status.success(), "cargo build libcrux-pq: {}", String::from_utf8_lossy(&out.stderr));
    target.join("release").join(format!("libcrux-pq{}", std::env::consts::EXE_SUFFIX))
}

#[test]
fn libcrux_pq_passes_what_its_api_can_run_and_skips_the_rest() {
    let exe = build_libcrux_helper();
    let ext = External::spawn(&exe, &[], Duration::from_secs(30)).expect("start the libcrux helper");
    assert_eq!(ext.name(), "external:libcrux-pq");
    assert!(ext.about().contains("libcrux-ml-kem 0.0.13"), "{}", ext.about());
    let r = run(&aegisq_bench::embedded(), &[&ext]);
    assert_eq!(ext.stopped(), None);
    assert_eq!(r.totals().fail, 0, "{:#?}", r.failures().collect::<Vec<_>>());

    // Every ML-KEM operation runs, for all three parameter sets: keyGen with
    // the expanded dk, deterministic encapsulation, decapsulation from the
    // expanded dk, and both key checks.
    for set in ["ML-KEM keyGen", "ML-KEM encapDecap"] {
        let v: Vec<_> = r.results.iter().filter(|c| c.vector_set == set).collect();
        assert!(!v.is_empty(), "no {set} rows");
        assert!(v.iter().all(|c| c.verdict == Verdict::Pass), "{set}: {v:?}");
        for param in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
            assert!(v.iter().any(|c| c.parameter_set == param), "{set}: no {param} rows");
        }
    }
    assert!(rows(&r, "ML-KEM keyGen", "keyGen (ek only)").next().is_none(), "keyGen gives dk, so the ek-only fallback is never used");
    for op in ["encapsulation", "decapsulation", "encapsulationKeyCheck", "decapsulationKeyCheck"] {
        assert!(rows(&r, "ML-KEM encapDecap", op).next().is_some(), "no {op} rows");
    }

    // ML-DSA: keyGen always runs; signing and verification run for the pure
    // and internal interfaces and for HashML-DSA with SHAKE-128, and skip,
    // with the reason, for mu and for every other pre-hash.
    let keygen: Vec<_> = r.results.iter().filter(|c| c.vector_set == "ML-DSA keyGen").collect();
    assert!(!keygen.is_empty() && keygen.iter().all(|c| c.verdict == Verdict::Pass), "{keygen:?}");
    for set in ["ML-DSA sigGen", "ML-DSA sigVer"] {
        let v: Vec<_> = r.results.iter().filter(|c| c.vector_set == set).collect();
        assert!(v.iter().any(|c| c.verdict == Verdict::Pass), "{set}: nothing ran");
        for c in &v {
            if let Verdict::Skip(why) = &c.verdict {
                assert!(why.contains("SHAKE-128 only") || why.contains("not mu"), "{set} tc {}: {why}", c.tc_id);
            }
        }
    }
    // SLH-DSA is not in libcrux.
    let slh: Vec<_> = r.results.iter().filter(|c| c.vector_set.starts_with("SLH-DSA")).collect();
    assert!(!slh.is_empty());
    assert!(slh.iter().all(|c| matches!(&c.verdict, Verdict::Skip(w) if w.contains("no SLH-DSA"))), "{slh:?}");
}

#[test]
fn negative_control_through_the_libcrux_helper_fails_every_altered_case() {
    let exe = build_libcrux_helper();
    let ext = External::spawn(&exe, &[], Duration::from_secs(30)).unwrap();
    negative_control(&ext, 70);
}

/// Start a helper script written by this test process. Another test thread
/// may fork while the script is still open for writing, and exec then fails
/// with ETXTBSY until that child execs in turn; retry briefly.
#[cfg(unix)]
fn start(exe: &Path, args: &[String], timeout: Duration) -> External {
    for _ in 0..200 {
        match External::spawn(exe, args, timeout) {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => std::thread::sleep(Duration::from_millis(10)),
            other => return other.expect("the helper starts"),
        }
    }
    panic!("{} stayed busy", exe.display());
}

/// A scripted helper: `body` runs after the handshake has been answered.
#[cfg(unix)]
fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    let hello = r#"{"id":0,"ok":true,"outputs":{"name":"scripted","about":"a scripted test helper"}}"#;
    std::fs::write(&path, format!("#!/bin/sh\nread -r line\necho '{hello}'\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// Every embedded case fails against the helper, and the provider says why
/// it stopped.
#[cfg(unix)]
fn misbehaving(body: &str, timeout: Duration, needle: &str) -> Duration {
    let dir = tempfile::tempdir().unwrap();
    let exe = script(dir.path(), "helper.sh", body);
    let ext = start(&exe, &[], timeout);
    let started = Instant::now();
    let r = run(&aegisq_bench::embedded(), &[&ext]);
    let took = started.elapsed();
    let t = r.totals();
    assert_eq!((t.pass, t.skip, t.fail), (0, 0, r.results.len()), "{body}");
    let why = ext.stopped().unwrap_or_else(|| panic!("{body}: provider still running"));
    assert!(why.contains(needle), "{body}: {why}");
    for c in &r.results {
        let Verdict::Fail(d) = &c.verdict else { unreachable!() };
        assert!(!d.chars().any(char::is_control), "{d:?}");
    }
    took
}

#[cfg(unix)]
#[test]
fn a_helper_that_crashes_fails_every_case() {
    misbehaving("read -r line\necho 'about to crash' >&2\nexit 3", Duration::from_secs(10), "exit status: 3");
}

#[cfg(unix)]
#[test]
fn a_helper_that_dies_before_the_handshake_fails_every_case() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("dead.sh");
    std::fs::write(&exe, "#!/bin/sh\nexit 7\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ext = start(&exe, &[], Duration::from_secs(10));
    assert_eq!(ext.name(), "external:dead.sh");
    assert!(ext.stopped().unwrap().contains("handshake"));
    let r = run(&aegisq_bench::embedded(), &[&ext]);
    assert_eq!(r.totals().fail, r.results.len());
}

#[cfg(unix)]
#[test]
fn a_helper_that_hangs_fails_every_case_within_the_timeout() {
    let took = misbehaving("read -r line\nexec sleep 60", Duration::from_secs(1), "no response within 1 s");
    // One timeout, then every later case fails at once.
    assert!(took < Duration::from_secs(10), "{took:?}");
}

#[cfg(unix)]
#[test]
fn a_helper_that_never_reads_its_input_fails_within_the_timeout() {
    // Requests larger than a pipe buffer would block a naive writer forever.
    let took = misbehaving("exec sleep 60", Duration::from_secs(1), "no response within 1 s");
    assert!(took < Duration::from_secs(10), "{took:?}");
}

#[cfg(unix)]
#[test]
fn an_oversized_response_line_fails_every_case() {
    let n = MAX_RESPONSE_LINE + 10;
    misbehaving(&format!("read -r line\nhead -c {n} /dev/zero | tr '\\0' 'a'\necho\nexec sleep 60"), Duration::from_secs(10), "1 MiB");
}

#[cfg(unix)]
#[test]
fn an_oversized_line_without_a_newline_fails_every_case() {
    misbehaving("read -r line\nexec tr '\\0' 'a' < /dev/zero", Duration::from_secs(10), "1 MiB");
}

#[cfg(unix)]
#[test]
fn garbage_lines_fail_every_case() {
    misbehaving("while read -r line; do echo 'not json'; done", Duration::from_secs(10), "malformed response");
}

#[cfg(unix)]
#[test]
fn an_echoing_helper_fails_every_case() {
    // Echoing the request back is not a response: it has unknown fields.
    misbehaving("exec cat", Duration::from_secs(10), "malformed response");
}

#[cfg(unix)]
#[test]
fn a_truncated_last_line_fails() {
    misbehaving("read -r line\nprintf '{\"id\":1,'", Duration::from_secs(10), "malformed response");
}

#[cfg(unix)]
#[test]
fn a_program_that_cannot_start_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no-such-helper");
    assert!(External::spawn(&missing, &[], Duration::from_secs(1)).is_err());
    let not_exec = dir.path().join("plain.txt");
    std::fs::write(&not_exec, "text").unwrap();
    assert!(External::spawn(&not_exec, &[], Duration::from_secs(1)).is_err());
}

#[cfg(unix)]
#[test]
fn arguments_reach_the_helper() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("args");
    let exe = script(dir.path(), "args.sh", &format!("printf '%s|' \"$@\" > '{}'\nexit 0", marker.display()));
    let ext = start(&exe, &["--flag".into(), "two words".into()], Duration::from_secs(10));
    drop(ext);
    // The script writes the marker after the handshake.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !marker.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(std::fs::read_to_string(marker).unwrap(), "--flag|two words|");
}

/// This process's resident memory in KiB (Linux only).
#[cfg(target_os = "linux")]
fn rss_kib() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    s.lines().find_map(|l| l.strip_prefix("VmRSS:")).and_then(|v| v.split_whitespace().next()).and_then(|n| n.parse().ok()).unwrap()
}

/// AQ-05: a helper that keeps writing after it answered must not grow this
/// process's memory. The response queue used to be unbounded: the parent
/// grew by about 700 MB a second while the helper ran `yes`.
#[cfg(target_os = "linux")]
#[test]
fn a_helper_that_floods_its_output_does_not_grow_memory() {
    let dir = tempfile::tempdir().unwrap();
    let line = "x".repeat(100_000);
    let exe = script(dir.path(), "flood.sh", &format!("yes '{line}'"));
    let ext = start(&exe, &[], Duration::from_secs(10));
    let before = rss_kib();
    std::thread::sleep(Duration::from_secs(2));
    let grew = rss_kib().saturating_sub(before);
    drop(ext);
    assert!(grew < 64 * 1024, "the process grew by {grew} KiB while the helper flooded its output");
}
