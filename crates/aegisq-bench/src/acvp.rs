//! NIST ACVP vector sets, as published in `internalProjection.json`
//! (prompts and expected results in one file).

use serde::Deserialize;
use serde_json::{Map, Value};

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
    pub fn from_json(s: &str) -> Result<Self, String> {
        serde_json::from_str(s).map_err(|e| format!("not an ACVP internalProjection vector set: {e}"))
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
