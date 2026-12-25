//! AegisQ policy and risk engine.
//!
//! * [`mosca`] models the harvest-now-decrypt-later threat as a probability,
//!   `P_breach = F_Z(X + Y)`, with an explicit, replaceable CRQC-arrival CDF.
//! * [`config`] loads `aegisq.toml`: default and per-scope Mosca parameters.
//! * [`risk`] turns findings into prioritised, explained migration actions.
//! * [`evidence`] is what a report says about its own completeness.
//! * [`rules`] evaluates declarative policy rules (`aegisq policy check`).
//! * [`data`] parses and lints the unified data-policy document
//!   (`schema_version = 2`; experimental, UNREVIEWED).

#![forbid(unsafe_code)]

pub mod config;
pub mod data;
pub mod evidence;
#[doc(hidden)]
pub mod fuzz;
pub mod mosca;
pub mod risk;
pub mod rules;

#[cfg(test)]
#[path = "../../../testing/growth.rs"]
mod growth;

pub use config::{Policy, Scope, Thresholds};
pub use evidence::{DeclaredScope, EvidenceCoverage, PolicyOrigin};
pub use risk::{assess, assess_all, assign_fingerprints, worst_status, AssessedFinding, Assessment, Priority};
