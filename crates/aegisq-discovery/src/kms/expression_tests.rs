//! Tests of what expressions in Terraform files stand for, and of what it
//! costs to find out.
//!
//! The same kind of fault was found here three times, each time in another
//! shape: a small file whose names stand for much more than they take. So the
//! first test does not list the reported shapes only. It makes files from the
//! ways in which one name can use another, alone and mixed, at two sizes.

use super::terraform::values::SPENT;
use crate::binary::{Limits, Session};
use crate::growth::assert_linear;
use aegisq_core::Finding;
use std::fmt::Write;
use std::time::{Duration, Instant};

/// The findings, the warnings, and whether the scan counts as incomplete.
fn read(name: &str, text: &str) -> (Vec<Finding>, Vec<String>, bool) {
    let mut s = Session::new(time::OffsetDateTime::UNIX_EPOCH, false, Limits::default());
    let ext = name.rsplit_once('.').map(|(_, e)| e);
    let o = super::scan(name, ext, name, text, &mut s);
    (o.scanned.map(|f| f.findings).unwrap_or_default(), s.warnings, o.unread)
}

fn algorithms(f: &[Finding]) -> Vec<&str> {
    f.iter().map(|f| f.algorithm.as_ref().map_or("-", |a| a.name.as_str())).collect()
}

fn lines(n: usize, one: impl Fn(usize) -> String) -> String {
    (0..n).map(one).collect()
}

fn key(i: usize, spec: &str) -> String {
    format!("resource \"aws_kms_key\" \"k{i}\" {{\n  key_spec = {spec}\n}}\n")
}

fn each(i: usize, over: &str, spec: &str) -> String {
    format!("resource \"aws_kms_key\" \"e{i}\" {{\n  for_each = {over}\n  key_spec = {spec}\n}}\n")
}

fn module(i: usize, value: &str) -> String {
    format!("module \"m{i}\" {{\n  source = \"x\"\n  a{i} = {value}\n}}\n")
}

fn locals(body: &str) -> String {
    format!("locals {{\n{body}}}\n")
}

/// Locals `a1` to `a{n}`, each made from the one before it by `step`.
fn chain(first: &str, n: usize, step: impl Fn(usize, &str) -> String) -> String {
    format!("  a0 = {first}\n") + &lines(n, |i| format!("  a{} = {}\n", i + 1, step(i + 1, &format!("local.a{i}"))))
}

type Shape = (&'static str, &'static str, usize, Box<dyn Fn(usize) -> String>);

fn shapes() -> Vec<Shape> {
    let mut all: Vec<Shape> = Vec::new();
    let mut add = |what, name, size, make: Box<dyn Fn(usize) -> String>| all.push((what, name, size, make));
    // One name used by many keys.
    add(
        "a long text behind many keys",
        "a.tf",
        6_000,
        Box::new(|n| {
            locals(&format!("  t = jsondecode(\"{}\")\n", "RSA_2048 ".repeat(n))) + &lines(n / 8, |i| key(i, &format!("local.t.k{i}")))
        }),
    );
    add(
        "a long text behind many modules",
        "a.tf",
        6_000,
        Box::new(|n| locals(&format!("  t = \"{}\"\n", "word ".repeat(n))) + &lines(n / 8, |i| module(i, "jsondecode(local.t)"))),
    );
    add(
        "a long text named often in one text",
        "a.tf.json",
        8_000,
        Box::new(|n| {
            let (text, names) = ("a ".repeat(n), "local.s ".repeat(n));
            format!(
                r#"{{"locals": {{"s": "${{x}} {text}"}}, "resource": {{"aws_kms_key": {{"k": {{"key_spec": "${{{names}}}"}}}}}},
            "module": {{"k": {{"foo": "${{{names}}}"}}}}}}"#
            )
        }),
    );
    add(
        "one member given often",
        "a.tf.json",
        8_000,
        Box::new(|n| {
            let (members, names) = (vec![r#""a": 1"#; n].join(","), "local.b.x ".repeat(n));
            format!(r#"{{"locals": {{"b": {{{members}}}}}, "resource": {{"aws_kms_key": {{"k": {{"key_spec": "${{{names}}}"}}}}}}}}"#)
        }),
    );
    add(
        "many keys over one map",
        "a.tf",
        400,
        Box::new(|n| {
            let map = lines(n, |i| format!("    k{i} = {{ s{i} = \"RSA_2048\", o = local.o }}\n"));
            locals(&format!("  o = {{ z = \"RSA_4096\" }}\n  m = {{\n{map}  }}\n"))
                + &lines(n, |i| each(i, "local.m", &format!("[each.value.q{i}, each.value.s{i}, each.key]")))
        }),
    );
    // Names that stand for more at each step.
    for (what, step) in [
        ("lists that double", (|_, a| format!("[{a}, {a}]")) as fn(usize, &str) -> String),
        ("objects that double", |i, a| format!("{{ x = {a}, y = {a}.x, z{i} = {a} }}")),
        ("texts that double", |_, a| format!("\"${{{a}}}%{{ if x }}${{{a}}}%{{ endif }}${{{a}}}\"")),
        ("text in text that doubles", |_, a| format!("[jsondecode({a}), jsondecode(\"[${{{a}}}]\")]")),
        ("a path at each step", |i, a| format!("{a}.b{i}.x[0]")),
        ("loops", |_, a| format!("[for q in {a} : [q, {a}.x]]")),
    ] {
        add(
            what,
            "a.tf",
            40,
            Box::new(move |n| {
                let last = format!("local.a{n}");
                locals(&chain("[\"RSA_2048\", { x = \"RSA_4096\" }, jsondecode(\"a,b,RSA_3072\")]", n, step))
                    + &lines(n, |i| {
                        key(i, &format!("{last}.x{i}")) + &module(i, &format!("[{last}, {last}.y]")) + &each(i, &last, "each.value.x")
                    })
            }),
        );
    }
    // One long text or object, reached through names that double.
    for (what, name, ends) in [
        ("a long text behind names that double", "a.tf.json", ["\"${ ", "a,", " }\""]),
        ("a big object behind names that double", "a.tf.json", ["{", "\"a\": \"b\",", "\"c\": 1}"]),
        ("a decoded text behind names that double", "a.tf", ["jsondecode(\"", "a,", "\")"]),
    ] {
        add(
            what,
            name,
            800,
            Box::new(move |n| {
                let first = format!("{}{}{}", ends[0], ends[1].repeat(n), ends[2]);
                if name == "a.tf" {
                    return locals(&chain(&first, 20, |_, a| format!("[{a}, {a}]"))) + &key(0, "local.a20.x") + &module(0, "local.a20");
                }
                let doubled = lines(20, |i| format!(r#", "a{}": ["${{local.a{i}}}", "${{local.a{i}}}"]"#, i + 1));
                format!(
                    r#"{{"locals": {{"a0": {first}{doubled}}}, "resource": {{"aws_kms_key": {{"k": {{"key_spec": "${{local.a20.x}}"}}}}}},
                "module": {{"m": {{"a": "${{local.a20}}"}}}}}}"#
                )
            }),
        );
    }
    // Names that lead back to themselves.
    add(
        "a name with a long path to itself",
        "a.tf",
        4_000,
        Box::new(|n| locals(&format!("  a = local.a{}\n", ".x".repeat(n))) + &key(0, "local.a")),
    );
    add(
        "a name often in itself",
        "a.tf.json",
        4_000,
        Box::new(|n| {
            let names = "${local.a}".repeat(n);
            format!(r#"{{"locals": {{"a": "{names}"}}, "resource": {{"aws_kms_key": {{"k": {{"key_spec": "${{local.a}}"}}}}}}}}"#)
        }),
    );
    add(
        "a ring of names",
        "a.tf",
        400,
        Box::new(|n| {
            let ring = lines(n, |i| format!("  a{i} = [local.a{}.x, local.a{}.y, local.a{i}]\n", (i + 1) % n, (i * 7 + 3) % n));
            locals(&ring) + &lines(n, |i| key(i, &format!("local.a{i}")) + &module(i, &format!("local.a{i}.z")))
        }),
    );
    add(
        "long paths that add up",
        "a.tf",
        3_000,
        Box::new(|n| {
            let path = ".a".repeat(n);
            locals(&(String::from("  v = { a = \"RSA_2048\" }\n") + &lines(20, |i| format!("  p{i} = local.v{path}\n"))))
                + &lines(20, |i| key(i, &format!("local.p{i}{path}")))
        }),
    );
    add(
        "many parts of a text",
        "a.tf",
        600,
        Box::new(|n| {
            lines(n, |i| module(i, &format!("join(\"\", [\"{}\", \"RSA_\", local.t])", "AB_CD-".repeat(40)))) + &locals("  t = \"x\"\n")
        }),
    );
    // Everything at once.
    add(
        "a mixture",
        "a.tf",
        300,
        Box::new(|n| {
            let k = n / 10;
            let step = |i: usize, a: &str| {
                format!("merge({a}, {{ x = [{a}.x, {a}.y.z{i}, local.a{k}], y = \"${{{a}.x}}\", w = [for q in {a} : jsondecode(q.x)] }})")
            };
            locals(&chain("{ x = [\"RSA_2048\"], y = jsondecode(\"{\\\"key_spec\\\": \\\"RSA_4096\\\"}\") }", k, step))
                + &lines(n, |i| {
                    each(i, &format!("local.a{}", i % k), &format!("[each.value.x.u{}, each.key]", i % 9))
                        + &module(i % 5, &format!("local.a{}.x", k - i % k))
                })
        }),
    );
    all
}

/// U45X-2, U4A-1 (and U45X-1, whose memory `aegisq-cli` checks with the
/// program itself, in `kms_terraform.rs`): time, the bytes that are read or kept, and what is
/// reported grow with the file. A key whose value was not found is reported
/// as undecided, and the scan is incomplete.
#[test]
fn no_shape_of_names_costs_more_than_its_size() {
    for (what, name, size, make) in shapes() {
        let mut costs = Vec::new();
        for n in [size, 4 * size] {
            let text = make(n);
            let start = Instant::now();
            let (found, warnings, unread) = read(name, &text);
            // A few hundred names that double cost the same at both sizes, so
            // the comparison below does not show them. Those files are small
            // and read in milliseconds; the limit is wide for a busy machine.
            let took = start.elapsed();
            assert!(text.len() > 100_000 || took < Duration::from_secs(5), "{what}: {took:?} for {} bytes", text.len());
            let (spent, kept) = SPENT.get();
            assert!(spent <= 32 * text.len() + 200_000 && kept <= 16 << 20, "{what}: {} bytes, {spent} read, {kept} kept", text.len());
            let output = serde_json::to_string(&found).unwrap().len() + warnings.iter().map(String::len).sum::<usize>();
            costs.push(output);
            let unknown = found.iter().any(|f| f.algorithm.is_none());
            assert!(!unknown || (unread && !warnings.is_empty()), "{what}: {warnings:?}");
        }
        assert!(costs[1] <= 8 * costs[0].max(1_000), "{what}: {costs:?} bytes of output");
        assert_linear(what, size, &*make, |text| {
            read(name, text);
        });
    }
}

/// What the limits cut is said, and no value is made up for it.
#[test]
fn a_name_that_is_not_followed_to_its_end_is_counted() {
    // Deeper than names are followed.
    let deep = |n: usize| locals(&chain("\"RSA_2048\"", n, |_, a| a.to_string())) + &key(0, &format!("local.a{n}"));
    let (f, w, unread) = read("a.tf", &deep(60));
    assert_eq!((f.len(), algorithms(&f)[0]), (1, "RSA-2048"), "{w:?}");
    assert!(unread && w.len() == 1, "{w:?}");
    let (f, w, unread) = read("a.tf", &deep(400));
    assert_eq!(algorithms(&f), ["-"]);
    assert!(unread && w.iter().any(|w| w.contains("name each other more often or more deeply than is followed")), "{w:?}");
    // A module call counts where it is not known.
    let text = locals(&chain("\"x\"", 400, |_, a| a.to_string())) + &module(0, "local.a400");
    let (_, w, unread) = read("a.tf", &text);
    assert!(unread && w.iter().any(|w| w.contains("1 module call(s)")), "{w:?}");
    // An ordinary file with a big map is followed whole.
    let map = lines(2_000, |i| format!("    k{i} = {{ spec = \"RSA_2048\", name = \"n{i}\" }}\n"));
    let text = locals(&format!("  m = {{\n{map}  }}\n")) + &lines(200, |i| each(i, "local.m", "each.value.spec")) + &module(0, "local.m");
    let (f, w, _) = read("a.tf", &text);
    assert!(algorithms(&f).iter().all(|a| *a == "RSA-2048") && f.len() == 200, "{:?}", algorithms(&f));
    assert!(!w.iter().any(|w| w.contains("than is followed")), "{w:?}");
    // And needs a small part of what it may use.
    for text in [
        include_str!("../../../../examples/kms/terraform/aws.tf"),
        include_str!("../../../../examples/kms/terraform/azure.tf"),
        include_str!("../../../../examples/kms/terraform/gcp.tf"),
        include_str!("../../../../examples/kms/terraform/tls.tf"),
    ] {
        read("a.tf", text);
        assert!(SPENT.get().0 < text.len(), "{} for {} bytes", SPENT.get().0, text.len());
    }
}

/// The ordinary ways to write a spec are resolved as before.
#[test]
fn ordinary_names_are_resolved() {
    let own = "variable \"v\" { default = \"RSA_4096\" }\nvariable \"k\" {\n  default = { a = { spec = \"ECC_NIST_P384\" } }\n}\n\
        locals {\n  s = var.p ? \"RSA_4096\" : \"RSA_2048\"\n  m = { a = { key_spec = \"ECC_NIST_P256\" }, b = { key_spec = \"RSA_3072\" } }\n  \
        j = jsondecode(\"{\\\"spec\\\": \\\"ECC_NIST_P521\\\"}\")\n  c = local.d\n  d = { v = var.v }\n}\n";
    for (spec, wants) in [
        ("var.v", vec!["RSA-4096"]),
        ("local.s", vec!["RSA-4096", "RSA-2048"]),
        ("local.m[\"a\"].key_spec", vec!["ECDSA-P256"]),
        ("lookup(local.m, \"b\", {}).key_spec", vec!["RSA-3072"]),
        ("local.c.v", vec!["RSA-4096"]),
        ("coalesce(var.x, \"RSA_2048\")", vec!["RSA-2048"]),
        ("[for s in [\"RSA_3072\"] : s][0]", vec!["RSA-3072"]),
        ("local.j.spec", vec!["ECDSA-P521"]),
    ] {
        let (f, w, unread) = read("a.tf", &(own.to_string() + &key(0, spec)));
        let mut found = algorithms(&f);
        found.sort_unstable();
        // `local.m` gives both members: which one is not decided.
        assert!(wants.iter().all(|a| found.contains(a)), "{spec}: {found:?}");
        assert!(unread && w.iter().any(|w| w.contains("is set by an expression")), "{spec}: {w:?}");
    }
    let (f, ..) = read("a.tf", &(own.to_string() + &each(0, "var.k", "each.value.spec")));
    assert_eq!(algorithms(&f), ["ECDSA-P384"]);
}

/// U4A-4, U4A-5 and the module calls of U45X: which arguments set a spec.
#[test]
fn module_arguments_that_set_a_spec_are_counted() {
    let call = |argument: &str| format!("module \"k\" {{\n  source = \"./x\"\n  {argument}\n}}\n");
    for argument in [
        "algorithm_name = local.alg",
        "algorithm = local.alg",
        "key_type_name = local.alg",
        "curve_name = local.alg",
        "algorithm = format(\"RSA_SIGN_PSS_%s_SHA256\", var.bits)",
        "algorithm = join(\"_\", [\"RSA\", \"2048\"])",
        "algorithm = replace(\"RSA-2048\", \"-\", \"_\")",
        "algorithm = \"RSA_SIGN_PSS_${var.bits}_SHA256\"",
        "keySpec = var.x",
        "key-spec = var.x",
        "key_length = 1024",
        "algorithm = \"RSA\"\n  bits = 1024",
        "keys = { a = { type = \"RSA\", size = 1024 } }",
    ] {
        let (_, w, unread) = read("a.tf", &call(argument));
        assert!(unread && w.len() == 1 && w[0].contains("1 module call(s)"), "{argument}: {w:?}");
    }
    for argument in [
        "name = local.alg",
        "bucket_name = local.alg",
        "key_name = replace(local.name, \"_\", \"-\")",
        "name = join(\"-\", [local.name, \"db\"])",
        "name = format(\"%s-%s\", var.a, \"key\")",
        "description = \"uses RSA_2048\"",
        "tags = { kind = \"RSA\" }",
        "cidr = replace(\"10-0\", \"-\", \".\")",
        "policy = jsonencode({ a = \"kms:Decrypt\" })",
    ] {
        let (_, w, unread) = read("a.tf", &call(argument));
        assert!(!unread && w.is_empty(), "{argument}: {w:?}");
    }
}

/// U45X-4: a key whose spec is missing, given twice, or no name of one was
/// reported without an algorithm and the scan was complete.
#[test]
fn a_key_with_a_spec_that_is_not_known_makes_the_scan_incomplete() {
    let gcp = |body: &str| format!("resource \"google_kms_crypto_key\" \"k\" {{\n  purpose = \"ASYMMETRIC_SIGN\"\n{body}}}\n");
    for (name, text) in [
        ("a.tf", gcp("")),
        ("a.tf", key(0, "\" RSA_2048\"")),
        ("a.tf", key(0, "\"RSA_2048\u{a0}\"")),
        ("a.tf", key(0, "\"RSA_9999\"")),
        ("a.tf.json", r#"{"resource": {"aws_kms_key": {"k": {"key_spec": "RSA_2048", "key_spec": "RSA_4096"}}}}"#.into()),
        ("a.tf.json", r#"{"resource": {"aws_kms_key": {"k": {"key_spec": ["RSA_2048"]}}}}"#.into()),
        ("k.json", r#"{"KeyMetadata": {"KeyId": "a", "KeySpec": null}}"#.into()),
        ("k.json", r#"{"KeyMetadata": {"KeyId": "a"}}"#.into()),
    ] {
        let (f, w, unread) = read(name, &text);
        assert!(!f.is_empty() && algorithms(&f).contains(&"-"), "{text}: {:?}", algorithms(&f));
        assert!(unread && w.iter().any(|w| w.contains("is missing, unclear or not one that AegisQ knows")), "{text}: {w:?}");
    }
    // A key with a default, and one that is known.
    for text in
        [key(0, "\"RSA_2048\""), "resource \"aws_kms_key\" \"k\" {}\n".into(), gcp("").replace("ASYMMETRIC_SIGN", "ENCRYPT_DECRYPT")]
    {
        let (f, w, unread) = read("a.tf", &text);
        assert!(f.len() == 1 && !unread && w.is_empty(), "{text}: {w:?}");
    }
}

/// U45X-5: `1024.0` is the number 1024.
#[test]
fn a_whole_number_with_a_fraction_is_a_size() {
    let tls = |bits: &str| format!(r#"{{"resource": {{"tls_private_key": {{"k": {{"algorithm": "RSA", "rsa_bits": {bits}}}}}}}}}"#);
    for bits in ["1024", "1024.0", "1.024e3", "1024.000"] {
        assert_eq!(algorithms(&read("a.tf.json", &tls(bits)).0), ["RSA-1024"], "{bits}");
    }
    for bits in ["1024.5", "-1024.0", "1e300", "-0.5"] {
        assert_eq!(algorithms(&read("a.tf.json", &tls(bits)).0), ["RSA"], "{bits}");
    }
    let jwk = r#"{"key": {"kid": "https://v.vault.azure.net/keys/k/1", "kty": "RSA", "key_size": 1024.0, "key_ops": ["sign"]}}"#;
    assert_eq!(algorithms(&read("k.json", jwk).0), ["RSA-1024"]);
}

/// U4A-2, U4A-3, U45X-6: projections of Google and Azure keys without the
/// member that says what they are.
#[test]
fn keys_without_an_identifier_are_read() {
    for (text, wants) in [
        (r#"[{"name": "sig", "versionTemplate": {"algorithm": "RSA_SIGN_PSS_2048_SHA256"}}]"#, "RSA-2048"),
        (r#"[{"name": "k", "primary": {"algorithm": "RSA_SIGN_PKCS1_2048_SHA256"}}]"#, "RSA-2048"),
        (r#"[{"name": "k", "kty": "RSA-HSM", "key_size": 2048, "key_ops": ["sign"], "enabled": true}]"#, "RSA-2048"),
        (r#"{"key": {"kty": "RSA", "key_size": 1024, "key_ops": ["sign"]}}"#, "RSA-1024"),
        (r#"{"key": {"kty": "EC-HSM", "crv": "P-256", "key_ops": ["sign"]}}"#, "ECDSA-P256"),
    ] {
        let (f, w, _) = read("k.json", text);
        assert_eq!(f.len(), 1, "{text}: {w:?}");
        assert!(algorithms(&f)[0].starts_with(wants.split('-').next().unwrap()), "{text}: {:?}", algorithms(&f));
        assert!(algorithms(&f)[0].ends_with(wants.split('-').next_back().unwrap()), "{text}: {:?}", algorithms(&f));
    }
    // Beside a key that is clearly Azure's the other one counts too, as in a
    // file that is named as an export.
    let both = r#"[{"key": {"kty": "RSA", "key_size": 1024, "key_ops": ["sign"]}}, {"key": {"kty": "EC", "crv": "P-256"}}]"#;
    assert_eq!(read("k.json", both).0.len(), 2);
    // A JSON Web Key, and what else has such a member.
    for text in [
        r#"{"key": {"kty": "RSA", "n": "AQAB", "e": "AQAB", "key_ops": ["verify"]}}"#,
        r#"{"keys": [{"kty": "EC", "crv": "P-256", "x": "a", "y": "b", "key_ops": ["verify"]}]}"#,
        r#"[{"name": "zip", "versionTemplate": {"algorithm": "deflate"}}]"#,
        r#"{"primary": {"algorithm": "round_robin"}}"#,
    ] {
        let (f, w, unread) = read("k.json", text);
        assert!(f.is_empty() && w.is_empty() && !unread, "{text}: {f:?} {w:?}");
    }
}

/// U45X info: a resource of another type that names a key spec was silent.
#[test]
fn resources_of_other_types_that_set_a_spec_are_counted() {
    let mut nested = String::from("resource \"x_y\" \"k\" {\n  a {\n");
    writeln!(nested, "    key_algorithm = \"RSA_1024\"\n  }}\n}}").unwrap();
    for text in [
        "resource \"alicloud_kms_key\" \"k\" {\n  key_spec = \"RSA_2048\"\n}\n".to_string(),
        "resource \"aws_acm_certificate\" \"c\" {\n  key_algorithm = \"RSA_1024\"\n}\n".to_string(),
        "resource \"aws_acm_certificate\" \"c\" {\n  key_algorithm = var.a\n}\n".to_string(),
        nested,
    ] {
        let (f, w, unread) = read("a.tf", &text);
        assert!(f.is_empty() && unread && w.len() == 1 && w[0].contains("1 resource(s) of a type that is not read"), "{text}: {w:?}");
    }
    let json = r#"{"resource": {"alicloud_kms_key": {"k": {"key_spec": "RSA_2048"}, "l": {"tags": {"a": "b"}}}}}"#;
    let (_, w, unread) = read("a.tf.json", json);
    assert!(unread && w.len() == 1 && w[0].contains("1 resource(s) of a type"), "{w:?}");
    for text in [
        "resource \"aws_s3_bucket\" \"b\" {\n  rule {\n    sse_algorithm = \"aws:kms\"\n  }\n}\n",
        "resource \"aws_lb_target_group\" \"t\" {\n  load_balancing_algorithm_type = \"round_robin\"\n  size = 2048\n}\n",
        "resource \"aws_dynamodb_table\" \"t\" {\n  attribute {\n    name = \"a\"\n    type = \"S\"\n  }\n}\n",
        "resource \"x_y\" \"t\" {\n  description = \"RSA_2048\"\n}\n",
    ] {
        let (f, w, unread) = read("a.tf", text);
        assert!(f.is_empty() && !unread && w.is_empty(), "{text}: {w:?}");
    }
}
