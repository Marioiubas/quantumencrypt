//! AegisQ core: the shared vocabulary of the platform.
//!
//! * [`ai`] is the AI asset model of AI discovery (`aegisq scan --ai`,
//!   experimental and UNREVIEWED).
//! * [`algorithm`] classifies algorithm names, OIDs, cipher suites and
//!   protocol identifiers by classical strength and quantum exposure.
//! * [`clock`] limits the time that the analysis of one file takes.
//! * [`finding`] is the discovery data model shared by scanners, the risk
//!   engine and the report writers.
//! * [`kms_names`] maps cloud KMS key-spec names (AWS, Google Cloud, Azure,
//!   Terraform) into the algorithm taxonomy.
//! * [`one_reading`] checks that a JSON document repeats no key.
//! * [`recognised`] gives every algorithm that a name and an OID stand for.
//! * [`sizes`] holds the published key, ciphertext and signature sizes of
//!   the ML-KEM, ML-DSA and SLH-DSA parameter sets (constants only).
//! * [`untrusted`] makes names, excerpts and messages from outside safe to
//!   store and to show: no secrets, no control characters, no live links.
//!
//! Nothing in this crate implements cryptography.

#![forbid(unsafe_code)]

pub mod ai;
pub mod algorithm;
pub mod clock;
pub mod finding;
pub mod kms_names;
pub mod one_reading;
pub mod recognised;
pub mod sizes;
pub mod untrusted;

#[cfg(test)]
#[path = "../../../testing/growth.rs"]
mod growth;

pub use ai::{AiAsset, AiEndpoint, AiKind, AiRoute, McpTransport};
pub use algorithm::{identify, identify_all, Algorithm, Family, Primitive, QuantumStatus};
pub use finding::{
    fingerprint, AssetKind, CertificateInfo, Confidence, Finding, KeyMaterialKind, LibraryInfo, Location, ProtocolInfo, Usage,
};

/// Version of the AegisQ toolchain, embedded in reports.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
