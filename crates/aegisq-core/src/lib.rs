//! AegisQ core: the shared vocabulary of the platform.
//!
//! * [`algorithm`] classifies algorithm names, OIDs, cipher suites and
//!   protocol identifiers by classical strength and quantum exposure.
//! * [`finding`] is the discovery data model shared by scanners, the risk
//!   engine and the report writers.
//! * [`kms_names`] maps cloud KMS key-spec names (AWS, Google Cloud, Azure,
//!   Terraform) into the algorithm taxonomy.
//! * [`sizes`] holds the published key, ciphertext and signature sizes of
//!   the ML-KEM, ML-DSA and SLH-DSA parameter sets (constants only).
//!
//! Nothing in this crate implements cryptography.

#![forbid(unsafe_code)]

pub mod algorithm;
pub mod finding;
pub mod kms_names;
pub mod sizes;

pub use algorithm::{identify, identify_all, Algorithm, Family, Primitive, QuantumStatus};
pub use finding::{
    fingerprint, AssetKind, CertificateInfo, Confidence, Finding, KeyMaterialKind, LibraryInfo, Location, ProtocolInfo, Usage,
};

/// Version of the AegisQ toolchain, embedded in reports.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
