//! U78b-3: what reading a CBOM takes in memory follows its size. One
//! component can be referred to from every place that takes a `bom-ref`; the
//! reader has to look it up there, not copy it. Alone in this file, since it
//! measures the process.
#![cfg(target_os = "linux")]

use aegisq_report::cbom_in;
use std::time::Instant;

/// The most memory this process has held, in MiB.
fn peak() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:")).unwrap();
    line.trim().trim_end_matches(" kB").parse::<usize>().unwrap() / 1024
}

#[test]
fn references_are_not_copied() {
    let long = "x".repeat(1024);
    let algorithm = format!(
        r#"{{"type":"cryptographic-asset","bom-ref":"a","name":"RSA-2048 {long}","cryptoProperties":{{"assetType":"algorithm","oid":"{long}",
            "algorithmProperties":{{"parameterSetIdentifier":"{long}","curve":"{long}","mode":"{long}"}}}}}}"#
    );
    let refs = |bytes: usize| vec![r#""a""#; bytes / 4].join(",");
    let component = |r: &str, crypto: &str| {
        format!(
            r#"{{"type":"cryptographic-asset","bom-ref":"{r}","name":"{r}","cryptoProperties":{crypto},
                "evidence":{{"occurrences":[{{"location":"f"}}]}}}}"#
        )
    };
    let protocol = |inner: &str| component("p", &format!(r#"{{"assetType":"protocol","protocolProperties":{{"type":"tls",{inner}}}}}"#));
    let bytes = 5 << 20;
    // A certificate whose key is a key whose algorithm is a certificate, and
    // so on: a reference is followed one step.
    let cycle =
        component("c", r#"{"assetType":"certificate","certificateProperties":{"signatureAlgorithmRef":"c","subjectPublicKeyRef":"k"}}"#)
            + ","
            + &component(
                "k",
                r#"{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"public-key","algorithmRef":"c"}}"#,
            );
    let many = |crypto: &str| {
        (0..bytes / (crypto.len() + 60))
            .map(|i| format!(r#"{{"type":"cryptographic-asset","bom-ref":"{i}","cryptoProperties":{crypto}}}"#))
            .collect::<Vec<_>>()
            .join(",")
    };
    let cases = [
        ("cryptoRefArray", protocol(&format!(r#""cryptoRefArray":[{}]"#, refs(bytes)))),
        ("one suite", protocol(&format!(r#""cipherSuites":[{{"algorithms":[{}]}}]"#, refs(bytes)))),
        ("suites", protocol(&format!(r#""cipherSuites":[{}]"#, vec![r#"{"algorithms":["a","c","k"]}"#; bytes / 32].join(",")))),
        (
            "certificates",
            many(r#"{"assetType":"certificate","certificateProperties":{"signatureAlgorithmRef":"a","subjectPublicKeyRef":"a"}}"#),
        ),
        ("protocols", many(r#"{"assetType":"protocol","protocolProperties":{"cryptoRefArray":["a","a","c","k"]}}"#)),
    ];
    for (what, c) in cases {
        let doc = format!(r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{algorithm},{cycle},{c}]}}"#);
        let start = Instant::now();
        // Read, or refused for its number of parts; never more than its size
        // allows.
        let _ = cbom_in::read(doc.as_bytes());
        println!("{what}: {} bytes, {:?}, peak {} MiB", doc.len(), start.elapsed(), peak());
        assert!(peak() < 700, "{what}: {} MiB for {} bytes", peak(), doc.len());
    }
}
