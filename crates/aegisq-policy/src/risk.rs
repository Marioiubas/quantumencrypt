//! Turn findings into prioritised, explained migration actions.

use crate::config::{Policy, Scope};
use crate::mosca::{self, Exposure, Horizon};
use aegisq_core::{AssetKind, Confidence, Family, Finding, KeyMaterialKind, QuantumStatus, Usage};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Priority {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Priority {
    pub fn label(self) -> &'static str {
        match self {
            Priority::Critical => "critical",
            Priority::High => "high",
            Priority::Medium => "medium",
            Priority::Low => "low",
            Priority::Info => "info",
        }
    }

    fn downgrade(self) -> Priority {
        match self {
            Priority::Critical => Priority::High,
            Priority::High => Priority::Medium,
            Priority::Medium => Priority::Low,
            p => p,
        }
    }

    pub fn parse(s: &str) -> Option<Priority> {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Some(Priority::Critical),
            "high" => Some(Priority::High),
            "medium" => Some(Priority::Medium),
            "low" => Some(Priority::Low),
            "info" => Some(Priority::Info),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Assessment {
    pub priority: Priority,
    /// 0-100, for sorting and dashboards. Not a probability.
    pub score: u8,
    /// Effective status of the asset as a whole.
    pub status: QuantumStatus,
    /// Mosca exposure, when the asset is Shor-breakable.
    pub exposure: Option<Exposure>,
    /// Policy scope the asset fell into.
    pub scope: Option<String>,
    pub rationale: String,
    pub recommendation: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AssessedFinding {
    #[serde(flatten)]
    pub finding: Finding,
    pub assessment: Assessment,
    /// Stable identifier across scans (see [`aegisq_core::fingerprint`]).
    #[serde(default)]
    pub fingerprint: String,
}

impl AssessedFinding {
    /// Suppressed findings are kept in the inventory but do not count
    /// towards summaries, priorities shown to people, or CI gates.
    pub fn is_active(&self) -> bool {
        self.finding.suppressed.is_none()
    }
}

/// Give every finding its fingerprint: the identity key plus the finding's
/// position, by line, among findings with the same key.
pub fn assign_fingerprints(findings: &mut [AssessedFinding]) {
    use std::collections::BTreeMap;
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, f) in findings.iter().enumerate() {
        groups.entry(f.finding.identity_key()).or_default().push(i);
    }
    for (key, mut idx) in groups {
        idx.sort_by_key(|&i| (findings[i].finding.location.line, i));
        for (n, i) in idx.into_iter().enumerate() {
            findings[i].fingerprint = aegisq_core::fingerprint(&key, n);
        }
    }
}

/// How bad a status is for something that has several parts, the worst
/// first. An unknown part comes before every safe one: a whole is not safe
/// because the parts that were recognised are.
fn severity(s: QuantumStatus) -> u8 {
    match s {
        QuantumStatus::ClassicallyBroken => 0,
        QuantumStatus::QuantumVulnerable => 1,
        QuantumStatus::Unknown => 2,
        QuantumStatus::ReducedMargin => 3,
        QuantumStatus::Hybrid => 4,
        QuantumStatus::QuantumResistant => 5,
    }
}

/// The worst of the statuses of the parts of one thing; `Unknown` without
/// any part.
pub fn worst_status(parts: impl IntoIterator<Item = QuantumStatus>) -> QuantumStatus {
    parts.into_iter().min_by_key(|s| severity(*s)).unwrap_or(QuantumStatus::Unknown)
}

/// Effective quantum status of a finding.
pub fn effective_status(f: &Finding) -> QuantumStatus {
    match &f.asset {
        // An algorithm that was not recognised is unknown, and it counts.
        AssetKind::Certificate(c) => {
            worst_status([&c.signature_algorithm, &c.public_key_algorithm].map(|a| a.as_ref().map_or(QuantumStatus::Unknown, |a| a.status)))
        }
        AssetKind::Protocol(p) => {
            if !p.weak_versions.is_empty() {
                QuantumStatus::ClassicallyBroken
            } else if p.pq_offered {
                QuantumStatus::Hybrid
            } else if p.classical_offered {
                QuantumStatus::QuantumVulnerable
            } else {
                f.algorithm.as_ref().map(|a| a.status).unwrap_or(QuantumStatus::Unknown)
            }
        }
        _ => f.algorithm.as_ref().map(|a| a.status).unwrap_or(QuantumStatus::Unknown),
    }
}

fn exposure_for(f: &Finding, policy: &Policy, scope: Option<&Scope>) -> (Exposure, bool) {
    let inputs = scope.map_or(policy.defaults, |s| s.inputs);
    let cdf = &policy.cdf;
    match f.usage {
        Usage::KeyEstablishment | Usage::DataEncryption => (mosca::confidentiality(cdf, &inputs), false),
        // A scope that requires signatures to stay non-repudiable for S > 0
        // years turns every signature in it into a long-lived one.
        Usage::Authentication | Usage::TransactionSigning if inputs.signature_validity_years > 0.0 => {
            (mosca::non_repudiation(cdf, &inputs), false)
        }
        Usage::Authentication => {
            let remaining = match &f.asset {
                AssetKind::Certificate(c) => Some(c.remaining_years),
                _ => None,
            };
            (mosca::authentication(cdf, &inputs, remaining), false)
        }
        Usage::TransactionSigning => (mosca::authentication(cdf, &inputs, None), false),
        Usage::CodeOrDocumentSigning => (mosca::non_repudiation(cdf, &inputs), false),
        // Unknown usage: assume the worst case (confidentiality) and say so.
        Usage::Integrity | Usage::Unknown => (mosca::confidentiality(cdf, &inputs), true),
    }
}

fn band(p: f64, policy: &Policy) -> Priority {
    if p >= policy.thresholds.high {
        Priority::High
    } else if p >= policy.thresholds.medium {
        Priority::Medium
    } else {
        Priority::Low
    }
}

fn score(priority: Priority, p: f64, confidence: Confidence) -> u8 {
    let base = match priority {
        Priority::Critical => 90.0 + 10.0 * p,
        Priority::High => 60.0 + 30.0 * p,
        Priority::Medium => 35.0 + 25.0 * p,
        Priority::Low => 10.0 + 25.0 * p,
        Priority::Info => 0.0,
    };
    let factor = match confidence {
        Confidence::High => 1.0,
        Confidence::Medium => 0.9,
        Confidence::Low => 0.75,
    };
    (base * factor).round().clamp(0.0, 100.0) as u8
}

/// Assess one finding under `policy`.
pub fn assess(f: &Finding, policy: &Policy) -> Assessment {
    assess_in(f, policy, policy.scope_for(&f.location.path))
}

/// [`assess`] with the scope of the finding's path already looked up.
fn assess_in(f: &Finding, policy: &Policy, scope: Option<&Scope>) -> Assessment {
    let status = effective_status(f);
    let mut rationale = Vec::new();
    let mut exposure = None;

    let mut priority = match status {
        QuantumStatus::ClassicallyBroken => {
            rationale.push("broken or deprecated under classical attack today; fix regardless of quantum timelines".to_string());
            Priority::Critical
        }
        QuantumStatus::QuantumVulnerable => {
            let (e, assumed) = exposure_for(f, policy, scope);
            let what = match e.horizon {
                Horizon::Confidentiality => "harvest-now-decrypt-later exposure F_Z(X+Y)",
                Horizon::Authentication => "forgery exposure while the key is trusted F_Z(min(Y, L))",
                Horizon::NonRepudiation => "long-lived signature exposure F_Z(Y+S)",
            };
            rationale.push(format!("Shor-breakable; {what} = {:.0}% over a {:.1}-year horizon", e.probability * 100.0, e.horizon_years));
            if assumed {
                rationale.push("usage unknown, so the worst case (confidentiality) was assumed".to_string());
            }
            exposure = Some(e);
            band(e.probability, policy)
        }
        QuantumStatus::ReducedMargin => {
            rationale.push("survives known quantum attacks with reduced margin; review against policy".to_string());
            Priority::Low
        }
        QuantumStatus::Hybrid => {
            rationale.push("hybrid classical + post-quantum; protected if either component holds".to_string());
            Priority::Info
        }
        QuantumStatus::QuantumResistant => {
            rationale.push("no known efficient quantum attack at this parameter size".to_string());
            Priority::Info
        }
        QuantumStatus::Unknown => {
            rationale.push("could not be classified from the evidence; needs manual review".to_string());
            Priority::Low
        }
    };

    if f.fallback && priority > Priority::Critical {
        // Fallback-only options are reached only when a peer lacks PQ support.
        priority = priority.downgrade();
        rationale.push("offered only as a fallback after a post-quantum option".to_string());
    }
    if let AssetKind::Protocol(p) = &f.asset {
        if p.pq_offered && p.classical_offered && p.weak_versions.is_empty() {
            priority = Priority::Low;
            rationale
                .push("classical fallback still permitted: peers without PQ support negotiate a quantum-vulnerable exchange".to_string());
        }
    }
    if let AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. } = &f.asset {
        priority = Priority::Critical;
        rationale.push("private key material stored alongside code or configuration".to_string());
    }
    if let AssetKind::Library(l) = &f.asset {
        // A dependency alone is weak evidence; the usage findings carry the weight.
        rationale.clear();
        if l.experimental {
            priority = Priority::Medium;
            rationale.push("library is experimental and not intended to protect production data".to_string());
        } else if f.algorithm.is_none() {
            priority = Priority::Info;
            rationale.push("general-purpose cryptographic library; see usage findings for what it is used for".to_string());
        } else {
            priority = match status {
                QuantumStatus::ClassicallyBroken | QuantumStatus::QuantumVulnerable => Priority::Low,
                _ => Priority::Info,
            };
            rationale.push(format!("library implements {} ({})", l.description, status.label()));
        }
        exposure = None;
    }
    if let AssetKind::Certificate(c) = &f.asset {
        if c.remaining_years < 0.0 {
            rationale.push("certificate has expired".to_string());
        }
    }

    let p = exposure.map(|e| e.probability).unwrap_or(if priority == Priority::Critical { 1.0 } else { 0.0 });
    Assessment {
        priority,
        score: score(priority, p, f.confidence),
        status,
        exposure,
        scope: scope.map(|s| s.name.clone()),
        rationale: rationale.join("; "),
        recommendation: recommend(f, status),
    }
}

/// Assess and sort findings, most urgent first.
pub fn assess_all(findings: Vec<Finding>, policy: &Policy) -> Vec<AssessedFinding> {
    // Trying every scope is the slow part, and a file can have many findings.
    let mut scopes: HashMap<String, Option<&Scope>> = HashMap::new();
    let mut out: Vec<AssessedFinding> = findings
        .into_iter()
        .map(|f| {
            let scope = match scopes.get(&f.location.path) {
                Some(s) => *s,
                None => *scopes.entry(f.location.path.clone()).or_insert_with_key(|path| policy.scope_for(path)),
            };
            let assessment = assess_in(&f, policy, scope);
            AssessedFinding { finding: f, assessment, fingerprint: String::new() }
        })
        .collect();
    assign_fingerprints(&mut out);
    out.sort_by(|a, b| {
        a.assessment
            .priority
            .cmp(&b.assessment.priority)
            .then(b.assessment.score.cmp(&a.assessment.score))
            .then(a.finding.location.cmp(&b.finding.location))
    });
    out
}

/// A concrete migration recommendation. Recommendations point at
/// standardised algorithms and validated providers, never custom schemes.
pub fn recommend(f: &Finding, status: QuantumStatus) -> String {
    const KEM: &str = "Migrate key establishment to hybrid X25519MLKEM768 (TLS 1.3, RFC 10024) or ML-KEM-768 (FIPS 203) through a validated provider such as OpenSSL >= 3.5";
    const WRAP: &str = "Replace RSA key transport with ML-KEM-768 (FIPS 203); for stored data use CMS KEMRecipientInfo envelope encryption (RFC 9936) with AES-256-GCM content encryption";
    const SIG: &str = "Plan migration to ML-DSA-65 (FIPS 204); use composite or dual signatures during transition and SLH-DSA (FIPS 205) for long-lived roots of trust";

    match &f.asset {
        AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. } => {
            return "Remove the private key from the repository, rotate it, and move custody to an HSM/KMS (PKCS#11)".into();
        }
        AssetKind::Protocol(p) => {
            if p.protocol == "ssh" && !p.weak_versions.is_empty() {
                return "Disable SSH protocol 1 and accept SSH-2 only".into();
            }
            if !p.weak_versions.is_empty() {
                return format!("Disable {} and require TLS 1.2+ (prefer TLS 1.3 only)", p.weak_versions.join(", "));
            }
            return match (p.protocol.as_str(), p.pq_offered, p.classical_offered) {
                ("ssh", false, _) => "Offer mlkem768x25519-sha256 (OpenSSH >= 9.9) or sntrup761x25519-sha512 first in KexAlgorithms".into(),
                ("ssh", true, true) => "Hybrid offered; remove classical-only KEX once all peers support it".into(),
                ("tls", false, _) => {
                    "Offer X25519MLKEM768 (RFC 10024) first in the TLS groups list (OpenSSL >= 3.5, BoringSSL, rustls with aws-lc-rs)"
                        .into()
                }
                (_, true, true) => "Hybrid offered; remove classical-only groups once all peers support it".into(),
                // The live probe asks for five groups, so it cannot say that no other is accepted.
                ("tls", true, false) if p.directive == "live key exchange" => {
                    "No classical group that the probe tests was accepted; check the server's own group list for others (P-521, X448, ffdhe), \
                     which it does not test"
                        .into()
                }
                _ => "No action".into(),
            };
        }
        AssetKind::Library(l) if l.experimental => {
            return "Use for experimentation only; for production prefer a FIPS 140-3 validated provider (e.g. OpenSSL >= 3.5 FIPS provider, AWS-LC)".into();
        }
        AssetKind::Library(_) => {
            return match status {
                QuantumStatus::QuantumResistant | QuantumStatus::Hybrid => "No action; confirm the version is maintained".into(),
                _ => "Track the call sites that use this library; see algorithm findings for the migration target".into(),
            };
        }
        AssetKind::Certificate(c) => {
            if status.is_pq_safe() {
                return "No action".into();
            }
            if status == QuantumStatus::ClassicallyBroken {
                let weak: Vec<&str> = [c.signature_algorithm.as_ref(), c.public_key_algorithm.as_ref()]
                    .into_iter()
                    .flatten()
                    .filter(|a| a.status == QuantumStatus::ClassicallyBroken)
                    .map(|a| a.name.as_str())
                    .collect();
                return format!(
                    "Replace now: {} {} weak against classical attack. Re-issue with at least RSA-3072/ECDSA-P256 and SHA-256, and plan the move to ML-DSA (FIPS 204)",
                    weak.join(" and "),
                    if weak.len() > 1 { "are" } else { "is" }
                );
            }
            if c.is_ca {
                return "Plan a PQ PKI: issue ML-DSA (or composite ML-DSA + classical) roots/intermediates; consider SLH-DSA for long-lived roots".into();
            }
            return format!("Re-issue under an ML-DSA (or composite) chain when the CA supports it; until then shorten validity. {SIG}");
        }
        _ => {}
    }

    let Some(a) = &f.algorithm else {
        return "Review manually".into();
    };
    match (a.family, f.usage) {
        (Family::Md5, _) | (Family::Sha1, _) if a.primitive == aegisq_core::Primitive::Hash => "Replace with SHA-256 or SHA3-256".into(),
        (Family::Hmac, _) if status != QuantumStatus::QuantumResistant => "Use HMAC-SHA-256 or stronger".into(),
        (Family::Des | Family::TripleDes | Family::Rc4 | Family::Blowfish, _) => "Replace with AES-256-GCM or ChaCha20-Poly1305".into(),
        (Family::Aes, _) if a.mode.as_deref() == Some("ecb") => "Never use ECB; use AES-256-GCM (authenticated encryption)".into(),
        (Family::Aes, _) if a.classical_bits == Some(128) => "Acceptable as NIST category 1; move to AES-256 where policy (e.g. CNSA 2.0) or long data lifetimes require it".into(),
        (Family::Aes, _) if a.classical_bits.is_none() => "Specify AES-256 with an authenticated mode (GCM) explicitly".into(),
        (Family::Rsa, _) if a.classical_bits.map(|b| b < 112).unwrap_or(false) => {
            format!("RSA below 2048 bits is classically weak; replace now. {}", if f.usage == Usage::Authentication { SIG } else { KEM })
        }
        (Family::Dh, _) if a.status == QuantumStatus::ClassicallyBroken => format!("Remove DH groups below 2048 bits now. {KEM}"),
        (Family::Dsa, _) => format!("DSA is no longer approved for signing (FIPS 186-5). {SIG}"),
        (_, Usage::TransactionSigning) => {
            "Wallet-side changes are not enough: migration needs protocol support (e.g. account abstraction or a PQ signature scheme recognised by the chain). Avoid address/public-key reuse meanwhile".into()
        }
        (Family::Rsa, Usage::KeyEstablishment | Usage::DataEncryption) => WRAP.into(),
        (Family::Ecdh | Family::Dh | Family::Xdh, Usage::KeyEstablishment | Usage::DataEncryption) => KEM.into(),
        (Family::Rsa, Usage::Unknown) => format!("Determine use: for encryption/key transport, {KEM}; for signatures, {SIG}"),
        (Family::Ecdh | Family::Dh | Family::Xdh, _) => KEM.into(),
        (Family::Rsa | Family::Ecdsa | Family::EdDsa, _) => SIG.into(),
        _ if status.is_pq_safe() => "No action".into(),
        _ => "Review manually".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegisq_core::algorithm as alg;
    use aegisq_core::{CertificateInfo, LibraryInfo, Location, ProtocolInfo};

    fn loc(p: &str) -> Location {
        Location { path: p.into(), line: Some(1) }
    }

    fn algo(a: aegisq_core::Algorithm, usage: Usage, path: &str) -> Finding {
        Finding::new(AssetKind::Algorithm, Some(a), usage, loc(path), "test")
    }

    #[test]
    fn classically_broken_is_critical() {
        let a = assess(&algo(alg::md5(), Usage::Integrity, "a.py"), &Policy::default());
        assert_eq!(a.priority, Priority::Critical);
        assert!(a.recommendation.contains("SHA-256"));
    }

    #[test]
    fn hndl_exposure_depends_on_data_lifetime() {
        let policy = Policy::from_toml(
            r#"
[[scope]]
name = "archive"
paths = ["archive/**"]
data_lifetime_years = 30
[[scope]]
name = "ephemeral"
paths = ["cache/**"]
data_lifetime_years = 0
migration_years = 1
"#,
        )
        .unwrap();
        let long = assess(&algo(alg::x25519(), Usage::KeyEstablishment, "archive/x.go"), &policy);
        let short = assess(&algo(alg::x25519(), Usage::KeyEstablishment, "cache/x.go"), &policy);
        assert_eq!(long.priority, Priority::High);
        assert_eq!(long.scope.as_deref(), Some("archive"));
        assert_eq!(short.priority, Priority::Low);
        assert!(long.score > short.score);
        assert!(long.recommendation.contains("ML-KEM"));
        let wrap = assess(&algo(alg::rsa(Some(3072)), Usage::KeyEstablishment, "archive/x.py"), &policy);
        assert!(wrap.recommendation.contains("RFC 9936"));
    }

    #[test]
    fn signatures_have_no_retroactive_exposure() {
        let p = Policy::default();
        let sig = assess(&algo(alg::ecdsa(Some("P-256")), Usage::Authentication, "a.java"), &p);
        let kex = assess(&algo(alg::ecdh(Some("P-256")), Usage::KeyEstablishment, "a.java"), &p);
        assert!(sig.exposure.unwrap().probability < kex.exposure.unwrap().probability);
        assert!(sig.recommendation.contains("ML-DSA"));
    }

    #[test]
    fn scopes_with_signature_validity_use_non_repudiation() {
        let p = Policy::from_toml("[[scope]]\nname = 'payments'\npaths = ['pay/**']\nmigration_years = 6\nsignature_validity_years = 10\n")
            .unwrap();
        let a = assess(&algo(alg::ecdsa(Some("P-256")), Usage::Authentication, "pay/Signer.java"), &p);
        let e = a.exposure.unwrap();
        assert_eq!(e.horizon, Horizon::NonRepudiation);
        assert_eq!(e.horizon_years, 16.0);
        assert_eq!(a.priority, Priority::High);
    }

    #[test]
    fn pq_and_hybrid_are_info() {
        let p = Policy::default();
        assert_eq!(assess(&algo(alg::ml_kem(768), Usage::KeyEstablishment, "a"), &p).priority, Priority::Info);
        let h = alg::identify("X25519MLKEM768").unwrap();
        assert_eq!(assess(&algo(h, Usage::KeyEstablishment, "a"), &p).priority, Priority::Info);
    }

    #[test]
    fn fallback_is_downgraded() {
        let p = Policy::default();
        let mut f = algo(alg::x25519(), Usage::KeyEstablishment, "nginx.conf");
        let normal = assess(&f, &p).priority;
        f.fallback = true;
        assert!(assess(&f, &p).priority > normal);
    }

    #[test]
    fn private_keys_are_critical() {
        let f = Finding::new(
            AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, format: "PKCS#1".into() },
            Some(alg::rsa(None)),
            Usage::Unknown,
            loc("k.pem"),
            "t",
        );
        let a = assess(&f, &Policy::default());
        assert_eq!(a.priority, Priority::Critical);
        assert!(a.recommendation.contains("HSM"));
    }

    #[test]
    fn protocol_status() {
        let mk = |pq, classical, weak: Vec<&str>| {
            Finding::new(
                AssetKind::Protocol(ProtocolInfo {
                    protocol: "tls".into(),
                    directive: "ssl_ecdh_curve".into(),
                    offered: vec![],
                    pq_offered: pq,
                    classical_offered: classical,
                    weak_versions: weak.into_iter().map(String::from).collect(),
                }),
                None,
                Usage::KeyEstablishment,
                loc("nginx.conf"),
                "t",
            )
        };
        let p = Policy::default();
        assert_eq!(assess(&mk(false, true, vec![]), &p).status, QuantumStatus::QuantumVulnerable);
        assert_eq!(assess(&mk(true, true, vec![]), &p).priority, Priority::Low);
        assert_eq!(assess(&mk(true, false, vec![]), &p).priority, Priority::Info);
        assert_eq!(assess(&mk(false, true, vec!["TLSv1"]), &p).priority, Priority::Critical);
        // Advice about TLS versions is of no use to an SSH server.
        let mut ssh = mk(true, true, vec!["SSHv1"]);
        let AssetKind::Protocol(info) = &mut ssh.asset else { unreachable!() };
        info.protocol = "ssh".into();
        let a = assess(&ssh, &p);
        assert_eq!(a.priority, Priority::Critical);
        assert!(a.recommendation.contains("SSH-2 only") && !a.recommendation.contains("TLS"), "{}", a.recommendation);
        assert!(assess(&mk(true, true, vec!["TLSv1"]), &p).recommendation.contains("TLS 1.2+"));
    }

    #[test]
    fn certificate_uses_validity_window() {
        let cert = |years: f64| {
            Finding::new(
                AssetKind::Certificate(Box::new(CertificateInfo {
                    subject: "CN=x".into(),
                    issuer: "CN=x".into(),
                    not_before: String::new(),
                    not_after: String::new(),
                    remaining_years: years,
                    is_ca: false,
                    self_signed: true,
                    signature_algorithm: Some(alg::rsa(None)),
                    public_key_algorithm: Some(alg::rsa(Some(2048))),
                    public_key_bits: Some(2048),
                    format: "X.509".into(),
                })),
                Some(alg::rsa(Some(2048))),
                Usage::Authentication,
                loc("c.pem"),
                "t",
            )
        };
        let p = Policy::default();
        let short = assess(&cert(1.0), &p).exposure.unwrap();
        let long = assess(&cert(20.0), &p).exposure.unwrap();
        assert_eq!(short.horizon_years, 1.0);
        assert_eq!(long.horizon_years, p.defaults.migration_years);
    }

    #[test]
    fn experimental_library_flagged() {
        let f = Finding::new(
            AssetKind::Library(LibraryInfo {
                ecosystem: "pypi".into(),
                name: "liboqs-python".into(),
                version: None,
                purl: None,
                description: String::new(),
                experimental: true,
            }),
            Some(alg::ml_kem(768)),
            Usage::Unknown,
            loc("requirements.txt"),
            "t",
        );
        let a = assess(&f, &Policy::default());
        assert_eq!(a.priority, Priority::Medium);
        assert!(a.recommendation.contains("validated"));
    }

    #[test]
    fn sorting_puts_worst_first() {
        let p = Policy::default();
        let v = assess_all(
            vec![
                algo(alg::ml_kem(768), Usage::KeyEstablishment, "a"),
                algo(alg::md5(), Usage::Integrity, "b"),
                algo(alg::x25519(), Usage::KeyEstablishment, "c"),
            ],
            &p,
        );
        assert_eq!(v[0].assessment.priority, Priority::Critical);
        assert_eq!(v[2].assessment.priority, Priority::Info);
    }
}
