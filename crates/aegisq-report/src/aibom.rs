//! CycloneDX 1.6 AI Bill of Materials (`aegisq scan --ai --aibom PATH`):
//! experimental, outside the stability contract and UNREVIEWED.
//!
//! A separate document from the CBOM, which stays crypto only
//! (docs/design/aibom.md, section 4). Mapping:
//!
//! | AI asset | CycloneDX element |
//! |---|---|
//! | `ai-sdk`, `agent-framework`, `vector-db` | `components[]`, `type: "library"`, one per kind, ecosystem, name and version, every occurrence as evidence |
//! | `ai-model` | `components[]`, `type: "machine-learning-model"`, the identifier only (never a `modelCard`: AegisQ knows nothing about training data or evaluation) |
//! | `ai-endpoint`, remote `mcp-server` | `services[]` with the normalised `scheme://host[:port]` endpoint and `x-trust-boundary` |
//! | `mcp-server` over stdio or unknown | `components[]`, `type: "application"` |
//! | `ai-credential` | no element: an `aegisq:ai.credential` property of the subject, `provider:rule@path:line`, never a value |
//!
//! An MCP server's command base name, package or image, and the names (never
//! the values) of its `env` variables and headers travel as `aegisq:mcp.*`
//! properties.
//!
//! Every element carries `aegisq:ai.kind`, `aegisq:detector` and
//! `aegisq:confidence` properties, and one `aegisq:fingerprint` per
//! occurrence (`aegisq:suppressed` for an occurrence suppressed with
//! `aegisq:ignore`). `dependencies[]` links the subject to every component
//! and service. Nothing is placed in `cryptoProperties`, `data` or
//! `modelCard`, and the limits of AI discovery travel as `aegisq:ai.limit`
//! properties of the document.
//!
//! Components and services are sorted by `bom-ref`; the serial number is
//! random ([`to_aibom`]) or derived from the content ([`to_aibom_reproducible`]).

use crate::cbom::content_serial;
use crate::{Report, AI_LIMITS};
use aegisq_core::{AiAsset, AiKind, Confidence, McpTransport};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn prop(name: &str, value: impl ToString) -> Value {
    json!({"name": name, "value": value.to_string()})
}

fn confidence(c: Confidence) -> &'static str {
    match c {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    }
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '/' | ':' | '@') { c } else { '_' }).collect()
}

/// Hosts that are not across a trust boundary: the loopback names.
fn is_local(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]") || host.ends_with(".localhost")
}

enum Element {
    Component(&'static str),
    Service,
    Credential,
}

fn element(a: &AiAsset) -> Element {
    match a.kind {
        AiKind::AiSdk | AiKind::AgentFramework | AiKind::VectorDb => Element::Component("library"),
        AiKind::AiModel => Element::Component("machine-learning-model"),
        AiKind::AiEndpoint => Element::Service,
        AiKind::McpServer => match (a.transport, &a.endpoint) {
            (Some(McpTransport::Http | McpTransport::Sse), Some(_)) => Element::Service,
            _ => Element::Component("application"),
        },
        AiKind::AiCredential => Element::Credential,
    }
}

fn bom_ref(a: &AiAsset) -> String {
    let base = format!("ai/{}/{}/{}", a.kind.label(), a.ecosystem.as_deref().unwrap_or("-"), sanitize(&a.name));
    match (&a.version, &a.endpoint) {
        (Some(v), _) => format!("{base}@{}", sanitize(v)),
        (None, Some(e)) => format!("{base}/{}", sanitize(&e.to_string())),
        (None, None) => base,
    }
}

fn occurrence(a: &AiAsset) -> Value {
    let mut o = json!({"location": a.location.path});
    if let Some(l) = a.location.line {
        o["line"] = json!(l);
    }
    o
}

/// Properties shared by every asset merged into one element, then one
/// fingerprint per occurrence, in order.
fn properties(group: &[&AiAsset]) -> Vec<Value> {
    let first = group[0];
    let mut p = vec![prop("aegisq:ai.kind", first.kind.label())];
    if let Some(provider) = &first.provider {
        p.push(prop("aegisq:ai.provider", provider));
    }
    if let Some(e) = &first.ecosystem {
        p.push(prop("aegisq:ai.ecosystem", e));
    }
    p.push(prop("aegisq:detector", &first.detector));
    let best = group.iter().map(|a| a.confidence).min().unwrap_or(first.confidence);
    p.push(prop("aegisq:confidence", confidence(best)));
    if let Some(t) = first.transport {
        p.push(prop("aegisq:mcp.transport", serde_json::to_value(t).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()));
    }
    if let Some(pinned) = first.pinned {
        p.push(prop("aegisq:mcp.pinned", pinned));
    }
    if let Some(c) = &first.command {
        p.push(prop("aegisq:mcp.command", c));
    }
    if let Some(pkg) = &first.package {
        p.push(prop("aegisq:mcp.package", pkg));
    }
    p.extend(first.env.iter().map(|n| prop("aegisq:mcp.env", n)));
    p.extend(first.headers.iter().map(|n| prop("aegisq:mcp.header", n)));
    let mut notes: Vec<&String> = group.iter().flat_map(|a| &a.notes).collect();
    notes.sort();
    notes.dedup();
    p.extend(notes.into_iter().map(|n| prop("aegisq:note", n)));
    for a in group {
        p.push(prop("aegisq:fingerprint", &a.fingerprint));
        if a.suppressed.is_some() {
            p.push(prop("aegisq:suppressed", &a.fingerprint));
        }
    }
    p
}

/// The AIBOM of `report`'s AI assets with the given serial number (a UUID).
pub fn to_aibom(report: &Report, serial: &str) -> Value {
    let mut groups: BTreeMap<String, Vec<&AiAsset>> = BTreeMap::new();
    let mut services: BTreeMap<String, Vec<&AiAsset>> = BTreeMap::new();
    let mut credentials: Vec<&AiAsset> = Vec::new();
    for a in report.ai_assets() {
        match element(a) {
            Element::Component(_) => groups.entry(bom_ref(a)).or_default().push(a),
            Element::Service => services.entry(bom_ref(a)).or_default().push(a),
            Element::Credential => credentials.push(a),
        }
    }

    let mut components = Vec::new();
    for (r, group) in &groups {
        let first = group[0];
        let Element::Component(ty) = element(first) else { unreachable!("only components are grouped here") };
        let mut c = json!({
            "type": ty,
            "bom-ref": r,
            "name": first.name,
            "evidence": {"occurrences": group.iter().map(|a| occurrence(a)).collect::<Vec<_>>()},
            "properties": properties(group),
        });
        if let Some(v) = &first.version {
            c["version"] = json!(v);
        }
        if let Some(p) = &first.purl {
            c["purl"] = json!(p);
        }
        components.push(c);
    }

    let mut service_list = Vec::new();
    for (r, group) in &services {
        let first = group[0];
        let mut props = properties(group);
        for a in group {
            props.push(prop("aegisq:location", &a.location));
        }
        let mut s = json!({"bom-ref": r, "name": first.name, "properties": props});
        if let Some(p) = &first.provider {
            s["provider"] = json!({"name": p});
        }
        if let Some(e) = &first.endpoint {
            s["endpoints"] = json!([e.to_string()]);
            s["x-trust-boundary"] = json!(!is_local(&e.host));
        }
        service_list.push(s);
    }

    let mut subject_props: Vec<Value> = credentials
        .iter()
        .map(|a| {
            let value = format!("{}:{}@{}", a.provider.as_deref().unwrap_or("unknown"), a.detector, a.location);
            prop("aegisq:ai.credential", value)
        })
        .collect();
    subject_props.sort_by(|x, y| x["value"].as_str().cmp(&y["value"].as_str()));

    let mut depends_on: Vec<&String> = groups.keys().chain(services.keys()).collect();
    depends_on.sort();
    let dependencies = if depends_on.is_empty() { json!([]) } else { json!([{"ref": "subject", "dependsOn": depends_on}]) };

    let s = report.ai_summary.clone().unwrap_or_default();
    let mut meta_props = vec![prop("aegisq:review.status", "UNREVIEWED"), prop("aegisq:summary.aiAssets", s.total)];
    meta_props.push(prop("aegisq:summary.aiSuppressed", s.suppressed));
    for (kind, n) in &s.by_kind {
        meta_props.push(prop(&format!("aegisq:summary.ai.{kind}"), n));
    }
    meta_props.extend(AI_LIMITS.iter().map(|l| prop("aegisq:ai.limit", l)));

    let mut subject = json!({"type": "application", "bom-ref": "subject", "name": report.subject});
    if !subject_props.is_empty() {
        subject["properties"] = json!(subject_props);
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
                "description": "AegisQ Discovery: AI asset inventory (experimental, UNREVIEWED)",
            }]},
            "component": subject,
            "properties": meta_props,
        },
        "components": components,
        "services": service_list,
        "dependencies": dependencies,
    })
}

/// [`to_aibom`] with a content-derived serial number, for `--reproducible`.
pub fn to_aibom_reproducible(report: &Report) -> Value {
    let mut doc = to_aibom(report, &uuid::Uuid::nil().to_string());
    let serial = content_serial(&doc);
    doc["serialNumber"] = json!(format!("urn:uuid:{serial}"));
    doc
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegisq_core::{AiEndpoint, Location};
    use aegisq_policy::Policy;

    fn asset(kind: AiKind, name: &str, path: &str, line: usize) -> AiAsset {
        let mut a = AiAsset::new(kind, name, Location { path: path.into(), line: Some(line) }, "ai.test", Confidence::High);
        a.provider = Some("openai".into());
        a
    }

    fn report(assets: Vec<AiAsset>) -> Report {
        Report::new("bank".into(), "1970-01-01T00:00:00Z".into(), &Policy::default(), None, vec![], json!({}), vec![])
            .with_ai_assets(assets)
    }

    fn every_kind() -> Vec<AiAsset> {
        let mut sdk = asset(AiKind::AiSdk, "openai", "requirements.txt", 1);
        sdk.ecosystem = Some("pypi".into());
        sdk.version = Some("1.40.0".into());
        sdk.purl = Some("pkg:pypi/openai@1.40.0".into());
        let mut sdk2 = sdk.clone();
        sdk2.location.path = "svc/requirements.txt".into();
        sdk2.suppressed = Some("approved".into());
        let mut endpoint = asset(AiKind::AiEndpoint, "api.openai.com", "app.py", 3);
        endpoint.endpoint = Some(AiEndpoint { scheme: "https".into(), host: "api.openai.com".into(), port: None });
        let mut local = asset(AiKind::AiEndpoint, "localhost", "app.py", 4);
        local.endpoint = Some(AiEndpoint { scheme: "http".into(), host: "localhost".into(), port: Some(11434) });
        let mut remote = asset(AiKind::McpServer, "docs", ".mcp.json", 2);
        remote.transport = Some(McpTransport::Http);
        remote.endpoint = Some(AiEndpoint { scheme: "https".into(), host: "mcp.example.com".into(), port: None });
        let mut stdio = asset(AiKind::McpServer, "files", ".mcp.json", 5);
        stdio.transport = Some(McpTransport::Stdio);
        stdio.pinned = Some(false);
        vec![
            sdk,
            sdk2,
            asset(AiKind::AgentFramework, "langchain", "requirements.txt", 2),
            asset(AiKind::VectorDb, "qdrant-client", "requirements.txt", 3),
            asset(AiKind::AiModel, "gpt-4o", "app.py", 7),
            endpoint,
            local,
            remote,
            stdio,
            asset(AiKind::AiCredential, "openai-project-key", ".env", 1),
        ]
    }

    #[test]
    fn every_kind_maps_to_its_element() {
        let doc = to_aibom_reproducible(&report(every_kind()));
        let comps = doc["components"].as_array().unwrap();
        let types: Vec<(&str, &str)> = comps.iter().map(|c| (c["type"].as_str().unwrap(), c["name"].as_str().unwrap())).collect();
        assert!(types.contains(&("library", "openai")));
        assert!(types.contains(&("library", "langchain")));
        assert!(types.contains(&("library", "qdrant-client")));
        assert!(types.contains(&("machine-learning-model", "gpt-4o")));
        assert!(types.contains(&("application", "files")));
        assert_eq!(comps.len(), 5, "the two openai occurrences are one component");
        let openai = comps.iter().find(|c| c["name"] == "openai").unwrap();
        assert_eq!(openai["evidence"]["occurrences"].as_array().unwrap().len(), 2);
        assert_eq!(openai["purl"], "pkg:pypi/openai@1.40.0");
        let props = openai["properties"].as_array().unwrap();
        assert_eq!(props.iter().filter(|p| p["name"] == "aegisq:fingerprint").count(), 2);
        assert_eq!(props.iter().filter(|p| p["name"] == "aegisq:suppressed").count(), 1);

        let services = doc["services"].as_array().unwrap();
        assert_eq!(services.len(), 3);
        let api = services.iter().find(|s| s["name"] == "api.openai.com").unwrap();
        assert_eq!(api["endpoints"], json!(["https://api.openai.com"]));
        assert_eq!(api["x-trust-boundary"], true);
        assert_eq!(api["provider"]["name"], "openai");
        let local = services.iter().find(|s| s["name"] == "localhost").unwrap();
        assert_eq!(local["x-trust-boundary"], false);
        assert_eq!(local["endpoints"], json!(["http://localhost:11434"]));

        let subject = &doc["metadata"]["component"];
        assert_eq!(subject["properties"], json!([{"name": "aegisq:ai.credential", "value": "openai:ai.test@.env:1"}]));
        let deps = doc["dependencies"][0]["dependsOn"].as_array().unwrap();
        assert_eq!(deps.len(), 8, "every component and service, never the credential");
    }

    #[test]
    fn no_crypto_properties_no_model_card_no_data() {
        let text = serde_json::to_string(&to_aibom_reproducible(&report(every_kind()))).unwrap();
        for forbidden in ["cryptoProperties", "relatedCryptoMaterialProperties", "modelCard", "\"data\""] {
            assert!(!text.contains(forbidden), "{forbidden} in {text}");
        }
    }

    #[test]
    fn limits_and_review_status_travel_with_the_document() {
        let doc = to_aibom_reproducible(&report(vec![]));
        let props = doc["metadata"]["properties"].as_array().unwrap();
        assert!(props.contains(&prop("aegisq:review.status", "UNREVIEWED")));
        assert_eq!(props.iter().filter(|p| p["name"] == "aegisq:ai.limit").count(), AI_LIMITS.len());
        assert_eq!(doc["components"], json!([]));
        assert_eq!(doc["dependencies"], json!([]));
    }

    #[test]
    fn reproducible_and_independent_of_discovery_order() {
        let a = to_aibom_reproducible(&report(every_kind()));
        let mut reversed = every_kind();
        reversed.reverse();
        assert_eq!(a, to_aibom_reproducible(&report(reversed)));
        assert_ne!(a["serialNumber"], to_aibom_reproducible(&report(vec![]))["serialNumber"]);
    }
}
