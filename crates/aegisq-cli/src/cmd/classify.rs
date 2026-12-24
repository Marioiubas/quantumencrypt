//! `aegisq classify`: classify algorithm, cipher-suite, group or OID names.

use anyhow::{bail, Result};
use std::process::ExitCode;

// No doc comment here: the subcommand's help comes from its variant in main.rs.
#[derive(clap::Args)]
pub struct ClassifyArgs {
    /// Names such as RSA-2048, SHA256withECDSA, X25519MLKEM768, ecdh-sha2-nistp256, 1.3.101.112.
    names: Vec<String>,
}

pub fn run(a: ClassifyArgs) -> Result<ExitCode> {
    if a.names.is_empty() {
        bail!("give at least one name");
    }
    for n in a.names {
        let algos = if n.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) && n.contains('.') {
            aegisq_core::algorithm::from_oid(&n).unwrap_or_default()
        } else {
            aegisq_core::identify_all(&n)
        };
        if algos.is_empty() {
            println!("{n}: unrecognised");
            continue;
        }
        for a in algos {
            println!(
                "{n}: {} — {} [{}], classical {} bits, NIST PQ level {}",
                a.name,
                a.status.label(),
                a.primitive.as_cdx(),
                a.classical_bits.map(|b| b.to_string()).unwrap_or_else(|| "?".into()),
                a.nist_category().map(|c| c.to_string()).unwrap_or_else(|| "?".into())
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}
