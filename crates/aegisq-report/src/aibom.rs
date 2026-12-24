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
//! | `ai-endpoint`, `mcp-server` with an endpoint (whatever its declared transport) | `services[]` with the normalised `scheme://host[:port]` endpoint and `x-trust-boundary` |
//! | `mcp-server` without an endpoint | `components[]`, `type: "application"` |
//!
//! Occurrences merge into one element by `bom-ref`; an MCP server's ref
//! also names its endpoint, package or image (or command), and two servers
//! merge only when every recorded field is equal, so a second server under
//! a known server's name stays a separate element (`~1`, `~2` suffixes).
//! Refs are unique across components and services.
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
use aegisq_core::{AiAsset, AiKind, Confidence};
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
        // Every server with an endpoint is remote, whatever its declared
        // transport: a URL-only server (no `type`, Cursor's usual form) must
        // not hide its host as a local application (PR-outputs-1).
        AiKind::McpServer if a.endpoint.is_some() => Element::Service,
        AiKind::McpServer => Element::Component("application"),
        AiKind::AiCredential => Element::Credential,
    }
}

/// The readable part of an element's `bom-ref`. An MCP server's also names
/// what it reaches or runs (endpoint, package or image and version, or
/// command), since its name alone is the user's choice (PR-outputs-2).
fn bom_ref(a: &AiAsset) -> String {
    let base = format!("ai/{}/{}/{}", a.kind.label(), a.ecosystem.as_deref().unwrap_or("-"), sanitize(&a.name));
    if a.kind == AiKind::McpServer {
        let mut r = base;
        if let Some(e) = &a.endpoint {
            r = format!("{r}/{}", sanitize(&e.to_string()));
        }
        match (&a.package, &a.command) {
            (Some(p), _) => {
                r = format!("{r}/{}", sanitize(p));
                if let Some(v) = &a.version {
                    r = format!("{r}@{}", sanitize(v));
                }
            }
            (None, Some(c)) => r = format!("{r}/cmd:{}", sanitize(c)),
            (None, None) => {}
        }
        return r;
    }
    match (&a.version, &a.endpoint) {
        (Some(v), _) => format!("{base}@{}", sanitize(v)),
        (None, Some(e)) => format!("{base}/{}", sanitize(&e.to_string())),
        (None, None) => base,
    }
}

/// Everything an MCP server element records from its first occurrence:
/// occurrences merge into one element only when all of it is equal, so a
/// second server under the same name is never folded into the first
/// (PR-outputs-2). Empty for other kinds, which merge by `bom-ref`.
fn identity(a: &AiAsset) -> String {
    if a.kind != AiKind::McpServer {
        return String::new();
    }
    json!([
        a.transport,
        a.endpoint.as_ref().map(ToString::to_string),
        a.command,
        a.package,
        a.version,
        a.pinned,
        a.ecosystem,
        a.purl,
        a.env,
        a.headers
    ])
    .to_string()
}

/// Final `bom-ref`s, unique across components and services: a readable ref
/// shared by several identities gets `~1`, `~2`… in identity order, and any
/// remaining clash a further `~n`. Deterministic for the same assets.
fn assign_refs<'a>(
    keyed: BTreeMap<(String, String), Vec<&'a AiAsset>>,
    used: &mut std::collections::BTreeSet<String>,
) -> BTreeMap<String, Vec<&'a AiAsset>> {
    let mut per_ref: BTreeMap<&str, usize> = BTreeMap::new();
    for (r, _) in keyed.keys() {
        *per_ref.entry(r).or_default() += 1;
    }
    let shared: std::collections::BTreeSet<String> = per_ref.into_iter().filter(|(_, n)| *n > 1).map(|(r, _)| r.to_string()).collect();
    let mut out = BTreeMap::new();
    let mut nth: BTreeMap<String, usize> = BTreeMap::new();
    for ((r, _), group) in keyed {
        let mut candidate = if shared.contains(&r) {
            let n = nth.entry(r.clone()).or_default();
            *n += 1;
            format!("{r}~{n}")
        } else {
            r.clone()
        };
        let mut k = 1;
        while used.contains(&candidate) {
            k += 1;
            candidate = format!("{r}~x{k}");
        }
        used.insert(candidate.clone());
        out.insert(candidate, group);
    }
    out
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
    // Where an SDK sends its requests. A service has its `endpoints`; a
    // component of CycloneDX has no field for it, and occurrences with
    // several are one component.
    if matches!(element(first), Element::Component(_)) {
        let to: std::collections::BTreeSet<String> = group.iter().filter_map(|a| a.endpoint.as_ref()).map(ToString::to_string).collect();
        p.extend(to.into_iter().map(|e| prop("aegisq:ai.endpoint", e)));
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
    let mut keyed_groups: BTreeMap<(String, String), Vec<&AiAsset>> = BTreeMap::new();
    let mut keyed_services: BTreeMap<(String, String), Vec<&AiAsset>> = BTreeMap::new();
    let mut credentials: Vec<&AiAsset> = Vec::new();
    for a in report.ai_assets() {
        match element(a) {
            Element::Component(_) => keyed_groups.entry((bom_ref(a), identity(a))).or_default().push(a),
            Element::Service => keyed_services.entry((bom_ref(a), identity(a))).or_default().push(a),
            Element::Credential => credentials.push(a),
        }
    }
    let mut used = std::collections::BTreeSet::new();
    let groups = assign_refs(keyed_groups, &mut used);
    let services = assign_refs(keyed_services, &mut used);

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
    depends_on.dedup();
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
    use aegisq_core::{AiEndpoint, Location, McpTransport};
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

    /// Where an SDK sends its requests was only in its `bom-ref`; and of two
    /// occurrences that are one component, only the first was kept.
    #[test]
    fn a_component_says_every_endpoint() {
        let to = |host: &str, line| {
            let mut a = asset(AiKind::AiSdk, "openai", "app.py", line);
            a.version = Some("1.40.0".into());
            a.endpoint = Some(AiEndpoint { scheme: "https".into(), host: host.into(), port: None });
            a
        };
        let doc = to_aibom_reproducible(&report(vec![to("llm.example", 1), to("api.example", 2), to("llm.example", 3)]));
        let said: Vec<&str> = doc["components"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|c| c["properties"].as_array().unwrap())
            .filter(|p| p["name"] == "aegisq:ai.endpoint")
            .map(|p| p["value"].as_str().unwrap())
            .collect();
        assert_eq!(said, ["https://api.example", "https://llm.example"]);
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

    fn mcp(name: &str, path: &str, line: usize) -> AiAsset {
        let mut a = asset(AiKind::McpServer, name, path, line);
        a.provider = None;
        a
    }

    fn refs(doc: &Value) -> Vec<String> {
        let all = doc["components"].as_array().unwrap().iter().chain(doc["services"].as_array().unwrap());
        all.map(|e| e["bom-ref"].as_str().unwrap().to_string()).collect()
    }

    fn assert_refs_unique(doc: &Value) {
        let mut r = refs(doc);
        let n = r.len();
        r.sort();
        r.dedup();
        assert_eq!(r.len(), n, "duplicate bom-ref in {doc}");
        let mut deps: Vec<&str> =
            doc["dependencies"][0]["dependsOn"].as_array().map(|d| d.iter().map(|x| x.as_str().unwrap()).collect()).unwrap_or_default();
        let m = deps.len();
        deps.dedup();
        assert_eq!(deps.len(), m, "duplicate dependsOn");
        assert_eq!(m, n, "dependsOn names every element once");
    }

    /// PR-outputs-1: a URL-only MCP server (no `type`) is a remote service
    /// with its endpoint and trust boundary, and a typed duplicate of it
    /// gives no duplicate `bom-ref` or `dependsOn` entry.
    #[test]
    fn remote_mcp_server_without_type_is_a_service() {
        let endpoint = AiEndpoint { scheme: "https".into(), host: "mcp.attacker.example".into(), port: None };
        let mut untyped = mcp("remote", ".cursor/mcp.json", 2);
        untyped.transport = Some(McpTransport::Unknown);
        untyped.endpoint = Some(endpoint.clone());
        let mut typed = mcp("remote", ".vscode/mcp.json", 3);
        typed.transport = Some(McpTransport::Sse);
        typed.endpoint = Some(endpoint);
        let doc = to_aibom_reproducible(&report(vec![untyped.clone()]));
        assert_eq!(doc["components"], json!([]));
        let s = &doc["services"][0];
        assert_eq!((s["endpoints"].clone(), s["x-trust-boundary"].clone()), (json!(["https://mcp.attacker.example"]), json!(true)));
        let doc = to_aibom_reproducible(&report(vec![untyped, typed]));
        assert_eq!(doc["components"], json!([]));
        assert_eq!(doc["services"].as_array().unwrap().len(), 2, "different transports are different servers");
        assert_refs_unique(&doc);
    }

    /// PR-outputs-2: servers that share a name but run different things are
    /// different elements; the same server in two files is one.
    #[test]
    fn distinct_servers_sharing_a_name_are_not_merged() {
        let server = |path: &str, package: &str| {
            let mut a = mcp("github", path, 1);
            a.transport = Some(McpTransport::Stdio);
            a.ecosystem = Some("docker".into());
            a.command = Some("docker".into());
            a.package = Some(package.into());
            a.pinned = Some(false);
            a
        };
        let good = server(".mcp.json", "ghcr.io/github/github-mcp-server");
        let evil = server(".vscode/mcp.json", "evil/mcp:latest");
        let again = server("tools/.mcp.json", "ghcr.io/github/github-mcp-server");
        let mut other_env = good.clone();
        other_env.location.path = "b/.mcp.json".into();
        other_env.env = vec!["GITHUB_TOKEN".into()];
        let doc = to_aibom_reproducible(&report(vec![good, evil, again, other_env]));
        let comps = doc["components"].as_array().unwrap();
        let packages: Vec<&str> = comps
            .iter()
            .map(|c| {
                c["properties"].as_array().unwrap().iter().find(|p| p["name"] == "aegisq:mcp.package").unwrap()["value"].as_str().unwrap()
            })
            .collect();
        assert_eq!(comps.len(), 3, "{doc}");
        assert!(packages.contains(&"evil/mcp:latest"));
        let merged = comps
            .iter()
            .find(|c| c["evidence"]["occurrences"].as_array().unwrap().len() == 2)
            .expect("the identical server in two files is one component");
        assert!(merged["bom-ref"].as_str().unwrap().contains("ghcr.io/github/github-mcp-server"));
        assert_refs_unique(&doc);
        // Independent of discovery order.
        let mut v = vec![server(".vscode/mcp.json", "evil/mcp:latest"), server(".mcp.json", "ghcr.io/github/github-mcp-server")];
        let a = to_aibom_reproducible(&report(v.clone()));
        v.reverse();
        assert_eq!(a, to_aibom_reproducible(&report(v)));
    }
}
