//! NIST ACVP vector sets, as published in `internalProjection.json`
//! (prompts and expected results in one file).

use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Deserialize)]
pub struct VectorSet {
    pub algorithm: String,
    pub mode: String,
    pub revision: String,
    #[serde(rename = "testGroups")]
    pub groups: Vec<Group>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Group {
    #[serde(rename = "tgId")]
    pub tg_id: u64,
    #[serde(rename = "testType")]
    pub test_type: String,
    #[serde(rename = "parameterSet")]
    pub parameter_set: String,
    /// ML-KEM encapDecap: encapsulation, decapsulation, encapsulationKeyCheck, decapsulationKeyCheck.
    #[serde(default)]
    pub function: Option<String>,
    /// ML-DSA: internal or external.
    #[serde(default, rename = "signatureInterface")]
    pub signature_interface: Option<String>,
    /// ML-DSA: pure, preHash or none.
    #[serde(default, rename = "preHash")]
    pub pre_hash: Option<String>,
    /// ML-DSA: the message is given as μ.
    #[serde(default, rename = "externalMu")]
    pub external_mu: Option<bool>,
    /// ML-DSA sigGen: deterministic signing (rnd = 0^32).
    #[serde(default)]
    pub deterministic: Option<bool>,
    pub tests: Vec<Map<String, Value>>,
}

impl VectorSet {
    /// Parse and check a vector set: see [`VectorSet::check`].
    pub fn from_json(s: &str) -> Result<Self, String> {
        let set: VectorSet = serde_json::from_str(s).map_err(|e| format!("not an ACVP internalProjection vector set: {e}"))?;
        set.check()?;
        Ok(set)
    }

    /// What must hold before any case counts (code review of 2026-12-14,
    /// AQ-15): at least one group, each with a distinct `tgId` and at least
    /// one case; every case with an integer `tcId` unique in the set; every
    /// ML-DSA or SLH-DSA signature group naming the interface it tests and
    /// every ML-KEM encapDecap group its function, never left to a default;
    /// and every pre-hash case naming its hash.
    fn check(&self) -> Result<(), String> {
        if self.groups.is_empty() {
            return Err(format!("{} has no test groups", self.label()));
        }
        let mut tg_ids = BTreeSet::new();
        let mut tc_ids = BTreeSet::new();
        for g in &self.groups {
            let at = |m: String| format!("{} test group {}: {m}", self.label(), g.tg_id);
            if !tg_ids.insert(g.tg_id) {
                return Err(format!("{}: tgId {} appears more than once", self.label(), g.tg_id));
            }
            if g.tests.is_empty() {
                return Err(at("has no test cases".into()));
            }
            for t in &g.tests {
                let id = t.get("tcId").and_then(Value::as_u64).ok_or_else(|| at("a test case has no integer tcId".into()))?;
                if !tc_ids.insert(id) {
                    return Err(at(format!("tcId {id} appears more than once")));
                }
            }
            self.check_interface(g).map_err(at)?;
            self.check_function(g).map_err(at)?;
        }
        Ok(())
    }

    /// The interface fields of a signature group, as the published sets
    /// carry them: `signatureInterface` internal (with `preHash` none) or
    /// external (with `preHash` pure or preHash); for ML-DSA `externalMu`,
    /// true only with the internal interface; for sigGen `deterministic`.
    fn check_interface(&self, g: &Group) -> Result<(), String> {
        let ml_dsa = self.algorithm == "ML-DSA";
        if !(ml_dsa || self.algorithm == "SLH-DSA") || !matches!(self.mode.as_str(), "sigGen" | "sigVer") {
            return Ok(());
        }
        let interface = g.signature_interface.as_deref().ok_or("has no signatureInterface")?;
        let pre_hash = g.pre_hash.as_deref().ok_or("has no preHash")?;
        match (interface, pre_hash) {
            ("internal", "none") | ("external", "pure" | "preHash") => {}
            ("internal" | "external", _) => return Err(format!("preHash '{pre_hash}' does not fit signatureInterface '{interface}'")),
            _ => return Err(format!("signatureInterface '{interface}' is neither internal nor external")),
        }
        if ml_dsa && g.external_mu.ok_or("has no externalMu")? && interface != "internal" {
            return Err("externalMu is only for the internal interface".into());
        }
        if self.mode == "sigGen" && g.deterministic.is_none() {
            return Err("has no deterministic".into());
        }
        // Without its hash, a pre-hash case would run as a pure signature
        // and be reported as a pre-hash one; and a hash that is named where
        // none applies would be ignored. The published sets say "none" there.
        for t in &g.tests {
            let hash = t.get("hashAlg");
            let named = hash.and_then(Value::as_str).filter(|h| !h.is_empty() && *h != "none");
            let fits = if pre_hash == "preHash" { named.is_some() } else { named.is_none() && hash.is_none_or(Value::is_string) };
            if !fits {
                return Err(format!("tcId {}: hashAlg does not fit preHash '{pre_hash}'", Case(t).tc_id()));
            }
        }
        Ok(())
    }

    /// The function of an ML-KEM encapDecap group. A group without one, or
    /// with one the harness does not know, would be skipped case by case.
    fn check_function(&self, g: &Group) -> Result<(), String> {
        if self.algorithm != "ML-KEM" || self.mode != "encapDecap" {
            return Ok(());
        }
        match g.function.as_deref().ok_or("has no function")? {
            "encapsulation" | "decapsulation" | "encapsulationKeyCheck" | "decapsulationKeyCheck" => Ok(()),
            f => Err(format!("function '{f}' is not one the harness can run")),
        }
    }

    /// `ML-KEM keyGen`, `ML-DSA sigVer`, ...
    pub fn label(&self) -> String {
        format!("{} {}", self.algorithm, self.mode)
    }

    pub fn cases(&self) -> usize {
        self.groups.iter().map(|g| g.tests.len()).sum()
    }
}

/// Field accessors for one test case.
pub struct Case<'a>(pub &'a Map<String, Value>);

impl Case<'_> {
    pub fn tc_id(&self) -> u64 {
        self.0.get("tcId").and_then(Value::as_u64).unwrap_or(0)
    }

    pub fn hex(&self, key: &str) -> Result<Vec<u8>, String> {
        let s = self.0.get(key).and_then(Value::as_str).ok_or_else(|| format!("test case has no '{key}'"))?;
        crate::hex::decode(s).map_err(|e| format!("'{key}': {e}"))
    }

    /// A hex field that may be absent (treated as empty), e.g. an empty context.
    pub fn hex_or_empty(&self, key: &str) -> Result<Vec<u8>, String> {
        if self.0.contains_key(key) {
            self.hex(key)
        } else {
            Ok(Vec::new())
        }
    }

    pub fn flag(&self, key: &str) -> Result<bool, String> {
        self.0.get(key).and_then(Value::as_bool).ok_or_else(|| format!("test case has no boolean '{key}'"))
    }

    pub fn text(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(Value::as_str)
    }
}
