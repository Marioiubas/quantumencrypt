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
//! | library (all manifests merged) | `library` with a purl |
//!
//! AegisQ's risk assessment travels in `properties` under the `aegisq:`
//! namespace, so the document stays valid against the official schema.
//!
//! Every finding is one entry of some component's `evidence.occurrences`.
//! CycloneDX occurrences cannot hold properties, so each occurrence's
//! identity travels in its component's `properties`, one pair per
//! occurrence and in the same order: [`FINGERPRINT_PROPERTY`] (the finding's
//! fingerprint) and [`OCCURRENCE_PROPERTY`] (a compact JSON object with the
//! fingerprint, usage, assessment, scope, primary algorithm and suppression
//! reason). [`crate::cbom_in`] reads them back, so a CBOM can stand in for the
//! native JSON in `aegisq diff` and `aegisq policy check`.
//!
//! Components are sorted by `bom-ref` and dependencies by `ref`. The serial
//! number is random ([`to_cbom`] with a UUIDv4) unless the output must be
//! reproducible, in which case [`to_cbom_reproducible`] derives it from the
//! document's content.

use crate::Report;
use aegisq_core::{Algorithm, AssetKind, KeyMaterialKind, Usage};
use aegisq_policy::{AssessedFinding, Priority};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Component property holding one occurrence's fingerprint, one per entry of
/// `evidence.occurrences` and in the same order.
pub const FINGERPRINT_PROPERTY: &str = "aegisq:fingerprint";
/// Component property holding one occurrence's identity and assessment as
/// compact JSON ([`OccurrenceIdentity`]), one per entry of
/// `evidence.occurrences` and in the same order.
pub const OCCURRENCE_PROPERTY: &str = "aegisq:occurrenceIdentity";
/// What is broken in a protocol, separated by commas. `aegisq diff` needs it
/// to see that a broken version was added to another one (V8-4).
pub(crate) const WEAK_VERSIONS_PROPERTY: &str = "aegisq:weakVersions";
/// Metadata property saying where the scan's `aegisq.toml` came from
/// ([`aegisq_policy::PolicyOrigin`]); absent when none was used.
pub const POLICY_ORIGIN_PROPERTY: &str = "aegisq:policy.origin";

/// The value of an [`OCCURRENCE_PROPERTY`]: what `aegisq diff` and `aegisq
/// policy check` need from a finding beyond its component and location.
/// Labels are those of the native JSON report and the other `aegisq:*`
/// properties. Unknown keys are ignored when read, so later versions can add
/// some.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OccurrenceIdentity {
    pub fingerprint: String,
    pub usage: String,
    pub priority: String,
    pub score: u8,
    /// Quantum status label (`quantum-vulnerable`, `hybrid-pq`, ...).
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// `bom-ref` of the finding's primary algorithm component.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    /// The `aegisq:ignore` reason (possibly empty) of a suppressed finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<String>,
    /// [`evidence_digest`] of the finding's evidence, which `aegisq diff`
    /// uses to tell equal findings of one file apart. Absent in a CBOM from
    /// before 1.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

/// The first 128 bits of the SHA-256, in hex, of a finding's evidence
/// without its `aegisq:ignore` comment, so that suppressing a line does not
/// change it. The evidence itself is not read back from a CBOM.
pub(crate) fn evidence_digest(evidence: &str) -> String {
    let code = evidence.split("aegisq:ignore").next().unwrap_or_default();
    let code = code.trim_end_matches(|c: char| c.is_whitespace() || "#/*-<!;%".contains(c));
    Sha256::digest(code.as_bytes())[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// Metadata property with the [`assumptions_digest`] of the scan.
pub(crate) const ASSUMPTIONS_PROPERTY: &str = "aegisq:mosca.assumptionsSha256";

/// The SHA-256 of the `assumptions` of a native report. A CBOM has only a
/// part of them, so this is how `aegisq diff` sees that two scans had others.
pub(crate) fn assumptions_digest(assumptions: &Value) -> String {
    Sha256::digest(assumptions.to_string().as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

impl OccurrenceIdentity {
    fn of(f: &AssessedFinding) -> Self {
        let a = &f.assessment;
        OccurrenceIdentity {
            fingerprint: f.fingerprint.clone(),
            usage: f.finding.usage.label().to_string(),
            priority: a.priority.label().to_string(),
            score: a.score,
            status: a.status.label().to_string(),
            scope: a.scope.clone(),
            algorithm: f.finding.algorithm.as_ref().map(algo_ref),
            suppressed: f.finding.suppressed.clone(),
            evidence: Some(evidence_digest(&f.finding.evidence)),
        }
    }
}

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
    if let Some(category) = a.nist_category() {
        m.insert("nistQuantumSecurityLevel".into(), json!(category));
    }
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

/// The per-occurrence identity properties of `fs`, in order: a
/// [`FINGERPRINT_PROPERTY`] and an [`OCCURRENCE_PROPERTY`] for each.
fn occurrence_props(fs: &[&AssessedFinding]) -> Vec<Value> {
    let mut v = Vec::with_capacity(fs.len() * 2);
    for f in fs {
        v.push(json!({"name": FINGERPRINT_PROPERTY, "value": f.fingerprint}));
        let identity = serde_json::to_string(&OccurrenceIdentity::of(f)).expect("occurrence identity serialises");
        v.push(json!({"name": OCCURRENCE_PROPERTY, "value": identity}));
    }
    v
}

/// The assessment properties of `fs`, then their per-occurrence identities.
fn component_props(fs: &[&AssessedFinding]) -> Vec<Value> {
    let mut v = assessment_props(fs);
    v.extend(occurrence_props(fs));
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
    // Uses of cryptography whose algorithm the evidence does not say.
    let mut unclassified: Vec<&AssessedFinding> = Vec::new();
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
            match &f.finding.algorithm {
                Some(a) => algo_occ.entry(algo_ref(a)).or_default().push(f),
                None => unclassified.push(f),
            }
        }
    }

    let mut components = Vec::new();
    let mut dependencies = Vec::new();
    // One component per library, with an occurrence for each manifest entry
    // that names it.
    let mut libraries: BTreeMap<(String, &str, &str), Vec<&AssessedFinding>> = BTreeMap::new();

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
            c["properties"] = json!(component_props(&occ));
            c["evidence"] = json!({"occurrences": occ.iter().map(|f| occurrence(f)).collect::<Vec<_>>()});
        }
        components.push(c);
    }

    if !unclassified.is_empty() {
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": "crypto/algorithm/unclassified",
            "name": "unknown",
            "description": "Uses of cryptography whose algorithm the scan could not tell.",
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "unknown"}},
            "evidence": {"occurrences": unclassified.iter().map(|f| occurrence(f)).collect::<Vec<_>>()},
            "properties": component_props(&unclassified),
        }));
    }

    // Two assets on one line (two keys, two server blocks) have one id.
    let mut taken = BTreeSet::new();
    let mut numbers: BTreeMap<String, usize> = BTreeMap::new();
    let mut unique = |r: String| {
        if taken.insert(r.clone()) {
            return r;
        }
        let n = numbers.entry(r.clone()).or_insert(1);
        loop {
            *n += 1;
            let numbered = format!("{r}-{n}");
            // A file name can look like a numbered one.
            if taken.insert(numbered.clone()) {
                return numbered;
            }
        }
    };
    for f in &report.findings {
        let loc = &f.finding.location;
        let id = sanitize(&format!("{}#{}", loc.path, loc.line.unwrap_or(0)));
        let props = component_props(&[f]);
        match &f.finding.asset {
            AssetKind::Algorithm => {}
            AssetKind::Certificate(c) => {
                let cert_ref = unique(format!("crypto/certificate/{id}"));
                let key_ref = unique(format!("crypto/key/{id}/public"));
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
                let r = unique(format!("crypto/protocol/{id}"));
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
                let mut props = props;
                if !p.weak_versions.is_empty() {
                    props.push(json!({"name": WEAK_VERSIONS_PROPERTY, "value": p.weak_versions.join(", ")}));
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
                let r = unique(format!("crypto/key/{id}"));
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
                libraries.entry((r, &l.ecosystem, &l.name)).or_default().push(f);
            }
        }
    }

    for ((r, ..), fs) in libraries {
        let r = unique(r);
        // The first occurrence names the library; every one is evidence.
        let AssetKind::Library(l) = &fs[0].finding.asset else { unreachable!("only libraries are collected") };
        let mut c = json!({
            "type": "library",
            "bom-ref": r,
            "name": l.name,
            "description": l.description,
            "evidence": {"occurrences": fs.iter().map(|f| occurrence(f)).collect::<Vec<_>>()},
            "properties": component_props(&fs),
        });
        if let Some(v) = &l.version {
            c["version"] = json!(v);
        }
        if let Some(p) = &l.purl {
            c["purl"] = json!(p);
        }
        components.push(c);
        let algos: BTreeSet<String> = fs.iter().filter_map(|f| f.finding.algorithm.as_ref()).map(algo_ref).collect();
        if !algos.is_empty() {
            dependencies.push(json!({"ref": r, "dependsOn": algos}));
        }
    }

    // Canonical order: both sorts are stable, and every component has a
    // bom-ref of its own.
    components.sort_by(|x, y| x["bom-ref"].as_str().cmp(&y["bom-ref"].as_str()));
    for d in &mut dependencies {
        if let Some(on) = d["dependsOn"].as_array_mut() {
            on.sort_by(|x, y| x.as_str().cmp(&y.as_str()));
            on.dedup();
        }
    }
    dependencies.sort_by(|x, y| x["ref"].as_str().cmp(&y["ref"].as_str()));

    let a = &report.assumptions;
    let s = &report.summary;
    // Read back as `aegisq diff` reads them, so that both have the same text.
    let all = serde_json::from_str(&serde_json::to_string(a).expect("assumptions serialise")).unwrap_or_default();
    let mut meta_props = vec![
        prop("mosca.dataLifetimeYears", a.data_lifetime_years),
        prop("mosca.migrationYears", a.migration_years),
        prop("mosca.signatureValidityYears", a.signature_validity_years),
        prop("mosca.crqcCdf", serde_json::to_string(&a.crqc_cdf).unwrap()),
        prop("mosca.crqcCdfIsIllustrativeDefault", a.crqc_cdf_is_illustrative_default),
        json!({"name": ASSUMPTIONS_PROPERTY, "value": assumptions_digest(&all)}),
        prop("summary.findings", s.total),
        prop("summary.critical", s.count(Priority::Critical)),
        prop("summary.high", s.count(Priority::High)),
        prop("summary.medium", s.count(Priority::Medium)),
        prop("summary.low", s.count(Priority::Low)),
        prop("summary.actionRequired", s.action_required),
        prop("summary.pqSafe", s.pq_safe),
        prop("summary.suppressed", s.suppressed),
    ];
    if let Some(origin) = report.policy_origin {
        meta_props.push(json!({"name": POLICY_ORIGIN_PROPERTY, "value": origin.label()}));
    }
    // Whether the inventory is complete (DA-1, DA-2), with one property per
    // reason when it is not.
    if let Some(c) = &report.coverage {
        meta_props.push(prop("coverage.complete", c.complete));
        meta_props.push(prop("coverage.evidenceStatus", evidence_label(c.evidence_status)));
        meta_props.push(prop("coverage.scope", &c.scope.statement));
        if let Some(t) = c.scope.target {
            meta_props.push(prop("coverage.target", t.label()));
            meta_props.extend(c.scope.target_path.iter().map(|p| prop("coverage.targetPath", p)));
            meta_props.extend(c.scope.kms_exports.map(|n| prop("coverage.kmsExports", n)));
        }
        meta_props.extend(c.incomplete_because().map(|r| prop("coverage.failure", r)));
        meta_props.extend(c.scope_exclusions.iter().map(|x| prop("coverage.scopeExclusion", &x.detail)));
        meta_props.extend(c.uncertainties.iter().map(|x| prop("coverage.uncertainty", &x.detail)));
        if let Some(g) = &c.gate {
            meta_props.push(prop("coverage.gate", g.outcome.label()));
        }
    }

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

/// The serial number a CBOM gets when output must be reproducible: a
/// name-based UUIDv8 (RFC 9562, section 5.8 and appendix B.2) whose 122 free
/// bits come from SHA-256 over the compact JSON of `doc` with its
/// `serialNumber` set to the nil UUID. The same content always gets the same
/// serial; any change to the content changes it. This is an identifier, not
/// an integrity or authenticity mechanism.
pub fn content_serial(doc: &Value) -> String {
    let mut canonical = doc.clone();
    canonical["serialNumber"] = json!(format!("urn:uuid:{}", uuid::Uuid::nil()));
    let bytes = serde_json::to_vec(&canonical).expect("CBOM serialises");
    let digest = Sha256::digest(&bytes);
    let mut first = [0u8; 16];
    first.copy_from_slice(&digest[..16]);
    uuid::Uuid::new_v8(first).to_string()
}

/// [`to_cbom`] with a content-derived serial number ([`content_serial`]), for
/// `--reproducible` output.
pub fn to_cbom_reproducible(report: &Report) -> Value {
    let mut doc = to_cbom(report, &uuid::Uuid::nil().to_string());
    let serial = content_serial(&doc);
    doc["serialNumber"] = json!(format!("urn:uuid:{serial}"));
    doc
}

fn evidence_label(e: crate::EvidenceStatus) -> &'static str {
    match e {
        crate::EvidenceStatus::CompleteForDeclaredScope => "complete-for-declared-scope",
        crate::EvidenceStatus::Inconclusive => "inconclusive",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegisq_core::{algorithm, Finding, Location};
    use aegisq_policy::{assess_all, Policy};

    fn report(findings: Vec<Finding>) -> Report {
        let policy = Policy::default();
        Report::new("s".into(), "t".into(), &policy, None, assess_all(findings, &policy), Value::Null, vec![])
    }

    fn at(a: Algorithm, path: &str) -> Finding {
        Finding::new(AssetKind::Algorithm, Some(a), Usage::Integrity, Location { path: path.into(), line: Some(1) }, "t")
    }

    #[test]
    fn content_serial_is_a_deterministic_v8_uuid() {
        let r = report(vec![at(algorithm::md5(), "a.py")]);
        let a = to_cbom_reproducible(&r);
        let b = to_cbom_reproducible(&r);
        assert_eq!(a, b);
        let serial = a["serialNumber"].as_str().unwrap().strip_prefix("urn:uuid:").unwrap();
        let u = uuid::Uuid::parse_str(serial).unwrap();
        assert_eq!(u.get_version_num(), 8);
        assert_eq!(u.get_variant(), uuid::Variant::RFC4122);
        // The serial does not depend on the serial it replaces.
        assert_eq!(content_serial(&a), serial);
        assert_eq!(content_serial(&to_cbom(&r, "4f0e9c1e-0000-4000-8000-000000000000")), serial);
    }

    #[test]
    fn content_serial_changes_with_content() {
        let a = to_cbom_reproducible(&report(vec![at(algorithm::md5(), "a.py")]));
        let b = to_cbom_reproducible(&report(vec![at(algorithm::md5(), "b.py")]));
        assert_ne!(a["serialNumber"], b["serialNumber"]);
        let mut late = report(vec![at(algorithm::md5(), "a.py")]);
        late.generated = "u".into();
        assert_ne!(to_cbom_reproducible(&late)["serialNumber"], a["serialNumber"]);
    }

    #[test]
    fn components_and_dependencies_are_sorted() {
        let r = report(vec![at(algorithm::sha1(), "b.py"), at(algorithm::md5(), "a.py"), at(algorithm::des(), "c.py")]);
        let doc = to_cbom(&r, "x");
        let refs: Vec<&str> = doc["components"].as_array().unwrap().iter().map(|c| c["bom-ref"].as_str().unwrap()).collect();
        let mut sorted = refs.clone();
        sorted.sort();
        assert_eq!(refs, sorted);
        assert_eq!(refs.len(), 3);
    }
}
