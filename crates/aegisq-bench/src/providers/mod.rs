//! Built-in providers.

pub mod aws_lc;
pub mod external;
pub mod rustcrypto;

use crate::provider::Provider;

/// Every built-in provider.
pub fn all() -> Vec<&'static dyn Provider> {
    vec![&aws_lc::AwsLc, &rustcrypto::RustCrypto]
}

/// A built-in provider by name.
pub fn by_name(name: &str) -> Option<&'static dyn Provider> {
    all().into_iter().find(|p| p.name() == name)
}
