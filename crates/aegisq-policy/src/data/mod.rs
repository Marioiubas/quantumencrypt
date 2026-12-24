//! The unified data-policy document (`kind = "aegisq-policy"`,
//! `schema_version = 2`; docs/design/data-policy.md).
//!
//! Experimental and UNREVIEWED: the CLI exposes it only with the non-default
//! `experimental-data-policy` feature, outside the stability contract.
//!
//! * [`format`] parses and validates one document: a data policy (org or
//!   project level) or an org-pinned waiver file. A G-SEC path: it is a new
//!   parser of untrusted input.
//! * [`lint`] runs the checks of `aegisq policy lint` over a parsed
//!   document, optionally against its parent.
//! * [`resolve`] merges a project into its org (`aegisq policy resolve`).
//! * [`engine`] is the pure decision function of section 3; [`fixture`]
//!   parses `aegisq policy test` fixtures and [`replay`] runs them, with
//!   coverage and a baseline decision diff. G-SEC paths.
//!
//! Nothing here reads the network, the clock or any file other than the one
//! it is given; the evaluation date is always an argument.

pub mod engine;
pub mod fixture;
mod flowset;
pub mod format;
pub mod lint;
pub mod replay;
pub mod resolve;
