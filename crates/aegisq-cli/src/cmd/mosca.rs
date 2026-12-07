//! `aegisq mosca`: Mosca's inequality for given lifetimes.

use aegisq_policy::mosca::{self, MoscaInputs};
use aegisq_policy::Policy;
use anyhow::{bail, Result};
use std::path::PathBuf;
use std::process::ExitCode;

// No doc comment here: the subcommand's help comes from its variant in main.rs.
#[derive(clap::Args)]
pub struct MoscaArgs {
    /// X: years the data must stay confidential.
    #[arg(long, short = 'x')]
    data_lifetime: f64,
    /// Y: years the migration will take.
    #[arg(long, short = 'y')]
    migration_years: f64,
    /// Policy file providing the CRQC arrival curve.
    #[arg(long)]
    config: Option<PathBuf>,
}

pub fn run(a: MoscaArgs) -> Result<ExitCode> {
    let (x, y) = (a.data_lifetime, a.migration_years);
    let policy = match a.config {
        Some(p) => Policy::from_file(&p)?,
        None => Policy::default(),
    };
    if !(0.0..=200.0).contains(&x) || !(0.0..=200.0).contains(&y) {
        bail!("lifetimes must be between 0 and 200 years");
    }
    let m = MoscaInputs { data_lifetime_years: x, migration_years: y, signature_validity_years: 0.0 };
    let c = mosca::confidentiality(&policy.cdf, &m);
    let auth = mosca::authentication(&policy.cdf, &m, None);
    println!("Mosca: X = {x} y (confidentiality), Y = {y} y (migration)");
    println!("  P(CRQC before X+Y = {:.1} y)  harvest-now-decrypt-later exposure: {:.1}%", c.horizon_years, c.probability * 100.0);
    println!("  P(CRQC before Y   = {:.1} y)  signature forgery before migration:   {:.1}%", auth.horizon_years, auth.probability * 100.0);
    println!("  Residual if migration were instant, F_Z(X):                     {:.1}%", policy.cdf.at(x) * 100.0);
    if policy.cdf_is_default {
        println!("  (CRQC arrival curve: illustrative default, not a forecast; pass --config to use your own)");
    }
    Ok(ExitCode::SUCCESS)
}
