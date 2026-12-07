//! CycloneDX 1.6 Cryptography Bill of Materials.
//!
//! Mapping:
//!
//! | AegisQ finding | CycloneDX component |
//! |---|---|
//! | algorithm (all occurrences merged) | `cryptographic-asset` / `algorithm` |
//! | certificate | `cryptographic-asset` / `certificate` + `related-crypto-material` public key |
//! | protocol configuration | `cryptographic-asset` / `protocol` |
//! | key material | `cryptographic-asset` / `related-crypto-material` (never a `value`) |
//! | library | `library` with a purl |
//!
//! AegisQ's risk assessment travels in `properties` under the `aegisq:`
//! namespace, so the document stays valid against the official schema.

use crate::Report;
use aegisq_core::{Algorithm, AssetKind, KeyMaterialKind, Usage};
use aegisq_policy::{AssessedFinding, Priority};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '/' | ':' | '#') { c } else { '_' }).collect()
}

fn algo_ref(a: &Algorithm) -> String {
    format!("crypto/algorithm/{}", sanitize(&a.id()))
}

fn crypto_functions(a: &Algorithm, usages: &[Usage]) -> Vec<&'static str> {
    use aegisq_core::Primitive as P;
    let mut v: Vec<&'static str> = match a.primitive {
        P::Signature => vec!["sign", "verify"],
        P::Kem => vec!["keygen", "encapsulate", "decapsulate"],
        P::KeyAgree => vec!["keygen", "keyderive"],
        P::Pke => {
            let mut v = Vec::new();
            if usages.iter().any(|u| u.is_confidentiality()) {
                v.extend(["encrypt", "decrypt"]);
            }
            if usages.iter().any(|u| matches!(u, Usage::Authentication | Usage::TransactionSigning | Usage::CodeOrDocumentSigning)) {
                v.extend(["sign", "verify"]);
            }
            if v.is_empty() {
                v.push("unknown");
            }
            v
        }
        P::Ae | P::BlockCipher | P::StreamCipher => vec!["encrypt", "decrypt"],
        P::Hash | P::Xof => vec!["digest"],
        P::Mac => vec!["tag"],
        P::Kdf => vec!["keyderive"],
        P::Drbg => vec!["generate"],
        _ => vec!["unknown"],
    };
    v.dedup();
    v
}

fn algorithm_properties(a: &Algorithm, usages: &[Usage]) -> Value {
    let mut m = Map::new();
    m.insert("primitive".into(), json!(a.primitive.as_cdx()));
    if let Some(p) = &a.parameter_set {
        m.insert("parameterSetIdentifier".into(), json!(p));
    }
    if let Some(c) = &a.curve {
        m.insert("curve".into(), json!(c));
    }
    if let Some(mode) = &a.mode {
        m.insert("mode".into(), json!(mode));
    }
    m.insert("executionEnvironment".into(), json!("unknown"));
    m.insert("implementationPlatform".into(), json!("unknown"));
    m.insert("certificationLevel".into(), json!(["unknown"]));
    m.insert("cryptoFunctions".into(), json!(crypto_functions(a, usages)));
    if let Some(b) = a.classical_bits {
        m.insert("classicalSecurityLevel".into(), json!(b));
    }
    m.insert("nistQuantumSecurityLevel".into(), json!(a.nist_quantum_level));
    Value::Object(m)
}

fn prop(name: &str, value: impl ToString) -> Value {
    json!({"name": format!("aegisq:{name}"), "value": value.to_string()})
}

fn assessment_props(fs: &[&AssessedFinding]) -> Vec<Value> {
    // The worst active occurrence represents the component; suppressed
    // occurrences only decide when every occurrence is suppressed.
    let active: Vec<&&AssessedFinding> = fs.iter().filter(|f| f.is_active()).collect();
    let pool: Vec<&&AssessedFinding> = if active.is_empty() { fs.iter().collect() } else { active };
    let worst = pool
        .into_iter()
        .min_by(|a, b| a.assessment.priority.cmp(&b.assessment.priority).then(b.assessment.score.cmp(&a.assessment.score)))
        .unwrap();
    let a = &worst.assessment;
    let mut v = vec![
        prop("priority", a.priority.label()),
        prop("score", a.score),
        prop("quantumStatus", a.status.label()),
        prop("recommendation", &a.recommendation),
        prop("rationale", &a.rationale),
        prop("occurrences", fs.len()),
    ];
    let suppressed = fs.iter().filter(|f| !f.is_active()).count();
    if suppressed > 0 {
        v.push(prop("suppressedOccurrences", suppressed));
    }
    if let Some(e) = a.exposure {
        v.push(prop("breachProbability", format!("{:.4}", e.probability)));
        v.push(prop("exposureHorizonYears", format!("{:.2}", e.horizon_years)));
    }
    let mut usages: Vec<&str> = fs.iter().map(|f| f.finding.usage.label()).collect();
    usages.sort();
    usages.dedup();
    v.push(prop("usage", usages.join(",")));
    if let Some(s) = &a.scope {
        v.push(prop("scope", s));
    }
    v
}

fn occurrence(f: &AssessedFinding) -> Value {
    let mut m = Map::new();
    m.insert("location".into(), json!(f.finding.location.path));
    if let Some(l) = f.finding.location.line {
        m.insert("line".into(), json!(l));
    }
    let mut ctx = String::new();
    if !f.finding.evidence.is_empty() {
        ctx = format!("[{}] {}", f.finding.detector, f.finding.evidence);
    }
    if let Some(r) = &f.finding.suppressed {
        ctx = format!("{ctx} (suppressed: {})", if r.is_empty() { "no reason given" } else { r }).trim_start().to_string();
    }
    if !ctx.is_empty() {
        m.insert("additionalContext".into(), json!(ctx));
    }
    Value::Object(m)
}

/// Build the CycloneDX 1.6 CBOM document.
pub fn to_cbom(report: &Report, serial: &str) -> Value {
    // Every algorithm referenced anywhere becomes a component.
    let mut algorithms: BTreeMap<String, Algorithm> = BTreeMap::new();
    let mut algo_occ: BTreeMap<String, Vec<&AssessedFinding>> = BTreeMap::new();
    for f in &report.findings {
        let mut add = |a: &Algorithm| {
            algorithms.entry(algo_ref(a)).or_insert_with(|| a.clone());
        };
        if let Some(a) = &f.finding.algorithm {
            add(a);
        }
        if let AssetKind::Certificate(c) = &f.finding.asset {
            c.signature_algorithm.iter().chain(c.public_key_algorithm.iter()).for_each(&mut add);
        }
        if matches!(f.finding.asset, AssetKind::Algorithm) {
            if let Some(a) = &f.finding.algorithm {
                algo_occ.entry(algo_ref(a)).or_default().push(f);
            }
        }
    }

    let mut components = Vec::new();
    let mut dependencies = Vec::new();

    for (r, a) in &algorithms {
        let occ = algo_occ.get(r).cloned().unwrap_or_default();
        let usages: Vec<Usage> = occ.iter().map(|f| f.finding.usage).collect();
        let mut c = json!({
            "type": "cryptographic-asset",
            "bom-ref": r,
            "name": a.name,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": algorithm_properties(a, &usages),
            },
        });
        if let Some(oid) = &a.oid {
            c["cryptoProperties"]["oid"] = json!(oid);
        }
        if occ.is_empty() {
            c["properties"] = json!([prop("quantumStatus", a.status.label()), prop("referencedOnly", "true")]);
        } else {
            c["properties"] = json!(assessment_props(&occ));
            c["evidence"] = json!({"occurrences": occ.iter().map(|f| occurrence(f)).collect::<Vec<_>>()});
        }
        components.push(c);
    }

    for f in &report.findings {
        let loc = &f.finding.location;
        let id = sanitize(&format!("{}#{}", loc.path, loc.line.unwrap_or(0)));
        let props = assessment_props(&[f]);
        match &f.finding.asset {
            AssetKind::Algorithm => {}
            AssetKind::Certificate(c) => {
                let cert_ref = format!("crypto/certificate/{id}");
                let key_ref = format!("crypto/key/{id}/public");
                let mut cp = json!({
                    "subjectName": c.subject,
                    "issuerName": c.issuer,
                    "notValidBefore": c.not_before,
                    "notValidAfter": c.not_after,
                    "certificateFormat": "X.509",
                });
                if let Some(ext) = loc.path.rsplit('.').next().filter(|e| e.len() <= 4 && *e != loc.path) {
                    cp["certificateExtension"] = json!(ext);
                }
                let mut depends = Vec::new();
                if let Some(s) = &c.signature_algorithm {
                    cp["signatureAlgorithmRef"] = json!(algo_ref(s));
                    depends.push(algo_ref(s));
                }
                if let Some(pk) = &c.public_key_algorithm {
                    cp["subjectPublicKeyRef"] = json!(key_ref);
                    let mut rp = json!({"type": "public-key", "algorithmRef": algo_ref(pk)});
                    if let Some(b) = c.public_key_bits {
                        rp["size"] = json!(b);
                    }
                    components.push(json!({
                        "type": "cryptographic-asset",
                        "bom-ref": key_ref,
                        "name": format!("{} public key", pk.name),
                        "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rp},
                    }));
                    depends.push(key_ref.clone());
                    dependencies.push(json!({"ref": key_ref, "dependsOn": [algo_ref(pk)]}));
                }
                components.push(json!({
                    "type": "cryptographic-asset",
                    "bom-ref": cert_ref,
                    "name": f.finding.name().trim_start_matches("certificate ").to_string(),
                    "cryptoProperties": {"assetType": "certificate", "certificateProperties": cp},
                    "evidence": {"occurrences": [occurrence(f)]},
                    "properties": props,
                }));
                dependencies.push(json!({"ref": cert_ref, "dependsOn": depends}));
            }
            AssetKind::Protocol(p) => {
                let r = format!("crypto/protocol/{id}");
                let refs: Vec<String> = {
                    let mut v: Vec<String> = p
                        .offered
                        .iter()
                        .flat_map(|o| aegisq_core::identify_all(o.trim_start_matches('+')))
                        .map(|a| algo_ref(&a))
                        .filter(|r| algorithms.contains_key(r))
                        .collect();
                    v.dedup();
                    v
                };
                let ty = if p.protocol == "ssh" { "ssh" } else { "tls" };
                let mut pp = json!({"type": ty});
                if !refs.is_empty() {
                    pp["cryptoRefArray"] = json!(refs);
                }
                components.push(json!({
                    "type": "cryptographic-asset",
                    "bom-ref": r,
                    "name": f.finding.name(),
                    "cryptoProperties": {"assetType": "protocol", "protocolProperties": pp},
                    "evidence": {"occurrences": [occurrence(f)]},
                    "properties": props,
                }));
                if !refs.is_empty() {
                    dependencies.push(json!({"ref": r, "dependsOn": refs}));
                }
            }
            AssetKind::KeyMaterial { kind, format } => {
                let r = format!("crypto/key/{id}");
                let ty = match kind {
                    KeyMaterialKind::PrivateKey => "private-key",
                    KeyMaterialKind::PublicKey => "public-key",
                };
                // Deliberately no "value": key material never enters the CBOM.
                let mut rp = json!({"type": ty, "format": format});
                if let Some(a) = &f.finding.algorithm {
                    rp["algorithmRef"] = json!(algo_ref(a));
                    if let Some(p) = a.parameter_set.as_deref().and_then(|p| p.parse::<u32>().ok()) {
                        rp["size"] = json!(p);
                    }
                }
                components.push(json!({
                    "type": "cryptographic-asset",
                    "bom-ref": r,
                    "name": f.finding.name(),
                    "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rp},
                    "evidence": {"occurrences": [occurrence(f)]},
                    "properties": props,
                }));
                if let Some(a) = &f.finding.algorithm {
                    dependencies.push(json!({"ref": r, "dependsOn": [algo_ref(a)]}));
                }
            }
            AssetKind::Library(l) => {
                let r = format!("library/{}/{}", sanitize(&l.ecosystem), sanitize(&l.name));
                if components.iter().any(|c| c["bom-ref"] == json!(r)) {
                    continue;
                }
                let mut c = json!({
                    "type": "library",
                    "bom-ref": r,
                    "name": l.name,
                    "description": l.description,
                    "evidence": {"occurrences": [occurrence(f)]},
                    "properties": props,
                });
                if let Some(v) = &l.version {
                    c["version"] = json!(v);
                }
                if let Some(p) = &l.purl {
                    c["purl"] = json!(p);
                }
                components.push(c);
                if let Some(a) = &f.finding.algorithm {
                    dependencies.push(json!({"ref": r, "dependsOn": [algo_ref(a)]}));
                }
            }
        }
    }

    let a = &report.assumptions;
    let s = &report.summary;
    let meta_props = vec![
        prop("mosca.dataLifetimeYears", a.data_lifetime_years),
        prop("mosca.migrationYears", a.migration_years),
        prop("mosca.signatureValidityYears", a.signature_validity_years),
        prop("mosca.crqcCdf", serde_json::to_string(&a.crqc_cdf).unwrap()),
        prop("mosca.crqcCdfIsIllustrativeDefault", a.crqc_cdf_is_illustrative_default),
        prop("summary.findings", s.total),
        prop("summary.critical", s.count(Priority::Critical)),
        prop("summary.high", s.count(Priority::High)),
        prop("summary.medium", s.count(Priority::Medium)),
        prop("summary.low", s.count(Priority::Low)),
        prop("summary.actionRequired", s.action_required),
        prop("summary.pqSafe", s.pq_safe),
        prop("summary.suppressed", s.suppressed),
    ];

    json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{serial}"),
        "version": 1,
        "metadata": {
            "timestamp": report.generated,
            "tools": {"components": [{
                "type": "application",
                "name": "aegisq",
                "version": report.version,
                "description": "AegisQ Discovery: cryptographic inventory and post-quantum migration analysis",
            }]},
            "component": {"type": "application", "bom-ref": "subject", "name": report.subject},
            "properties": meta_props,
        },
        "components": components,
        "dependencies": dependencies,
    })
}
