//! Mosca's inequality as a probability model.
//!
//! Let `X` be how long data must stay confidential, `Y` how long the
//! migration takes, and `Z` the (unknown) time until a cryptographically
//! relevant quantum computer (CRQC) exists. Data protected today with a
//! quantum-vulnerable key establishment is exposed iff `Z < X + Y`, so with
//! `F_Z` the CDF of `Z`:
//!
//! ```text
//! P_breach(confidentiality) = F_Z(X + Y)
//! ```
//!
//! Signatures are not exposed retroactively: a forged signature only matters
//! while the vulnerable key is still trusted. The exposure horizon is the
//! shorter of the migration time and the key's remaining trust lifetime `L`:
//!
//! ```text
//! P_breach(authentication) = F_Z(min(Y, L))
//! ```
//!
//! For signatures that must stay non-repudiable for `S` years after they are
//! made (contracts, code signing, audit trails) the horizon is `Y + S`, the
//! same shape as the confidentiality case.
//!
//! `F_Z` is an *input*, not a fact. The default curve shipped here is
//! illustrative only; organisations should supply their own estimate.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A piecewise-linear cumulative distribution over "years from now".
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CrqcCdf {
    /// `(years, cumulative probability)` points, strictly increasing in years,
    /// non-decreasing in probability, probabilities within `[0, 1]`.
    pub points: Vec<(f64, f64)>,
}

impl Default for CrqcCdf {
    /// An **illustrative** curve, not a forecast. It is deliberately simple so
    /// that reports make the assumption visible. Replace it in `aegisq.toml`.
    fn default() -> Self {
        CrqcCdf {
            points: vec![(0.0, 0.0), (5.0, 0.05), (10.0, 0.20), (15.0, 0.45), (20.0, 0.65), (25.0, 0.80), (30.0, 0.90), (40.0, 0.97)],
        }
    }
}

impl CrqcCdf {
    pub fn new(mut points: Vec<(f64, f64)>) -> Result<Self, String> {
        if points.is_empty() {
            return Err("CRQC CDF needs at least one point".into());
        }
        if !points.iter().any(|(t, _)| *t == 0.0) {
            points.insert(0, (0.0, 0.0));
        }
        for w in points.windows(2) {
            let ((t0, p0), (t1, p1)) = (w[0], w[1]);
            if t1 <= t0 {
                return Err(format!("CRQC CDF years must be strictly increasing ({t0} then {t1})"));
            }
            if p1 < p0 {
                return Err(format!("CRQC CDF probabilities must be non-decreasing ({p0} then {p1})"));
            }
        }
        if points.iter().any(|(t, p)| !(0.0..=1.0).contains(p) || *t < 0.0 || !t.is_finite()) {
            return Err("CRQC CDF probabilities must lie in [0, 1] and years must be >= 0".into());
        }
        Ok(CrqcCdf { points })
    }

    /// `F_Z(t)`: probability that a CRQC exists within `t` years.
    pub fn at(&self, t: f64) -> f64 {
        if t <= 0.0 {
            return 0.0;
        }
        let pts = &self.points;
        if t <= pts[0].0 {
            return pts[0].1 * if pts[0].0 > 0.0 { t / pts[0].0 } else { 1.0 };
        }
        // A search, not a walk: the points come from a file and this runs
        // for every finding.
        match pts.partition_point(|(t1, _)| *t1 < t) {
            i if i == pts.len() => pts[i - 1].1,
            i => {
                let ((t0, p0), (t1, p1)) = (pts[i - 1], pts[i]);
                p0 + (p1 - p0) * (t - t0) / (t1 - t0)
            }
        }
    }
}

/// Inputs to the exposure calculation for one asset.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct MoscaInputs {
    /// `X`: years the protected data must remain confidential.
    pub data_lifetime_years: f64,
    /// `Y`: years needed to complete the migration.
    pub migration_years: f64,
    /// `S`: years a signature must remain non-repudiable (signing uses).
    pub signature_validity_years: f64,
}

/// Which formula applied, for transparent reporting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Horizon {
    /// `X + Y`
    Confidentiality,
    /// `min(Y, L)`
    Authentication,
    /// `Y + S`
    NonRepudiation,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Exposure {
    pub horizon: Horizon,
    /// Years over which a CRQC would cause harm.
    pub horizon_years: f64,
    /// `F_Z(horizon_years)`.
    pub probability: f64,
}

/// Retroactive (harvest-now-decrypt-later) exposure: `F_Z(X + Y)`.
pub fn confidentiality(cdf: &CrqcCdf, m: &MoscaInputs) -> Exposure {
    let h = m.data_lifetime_years + m.migration_years;
    Exposure { horizon: Horizon::Confidentiality, horizon_years: h, probability: cdf.at(h) }
}

/// Live-forgery exposure: `F_Z(min(Y, L))`; `remaining_trust_years` is `L`,
/// e.g. the remaining validity of a certificate (`None` = unbounded).
pub fn authentication(cdf: &CrqcCdf, m: &MoscaInputs, remaining_trust_years: Option<f64>) -> Exposure {
    let l = remaining_trust_years.unwrap_or(f64::INFINITY).max(0.0);
    let h = m.migration_years.min(l);
    Exposure { horizon: Horizon::Authentication, horizon_years: h, probability: cdf.at(h) }
}

/// Long-lived signature exposure: `F_Z(Y + S)`.
pub fn non_repudiation(cdf: &CrqcCdf, m: &MoscaInputs) -> Exposure {
    let h = m.migration_years + m.signature_validity_years;
    Exposure { horizon: Horizon::NonRepudiation, horizon_years: h, probability: cdf.at(h) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(x: f64, y: f64) -> MoscaInputs {
        MoscaInputs { data_lifetime_years: x, migration_years: y, signature_validity_years: 0.0 }
    }

    #[test]
    fn cdf_interpolates_and_clamps() {
        let c = CrqcCdf::default();
        assert_eq!(c.at(0.0), 0.0);
        assert_eq!(c.at(-3.0), 0.0);
        assert!((c.at(5.0) - 0.05).abs() < 1e-12);
        assert!((c.at(7.5) - 0.125).abs() < 1e-12);
        assert!((c.at(100.0) - 0.97).abs() < 1e-12);
    }

    #[test]
    fn cdf_is_monotone() {
        let c = CrqcCdf::default();
        let mut prev = 0.0;
        for i in 0..600 {
            let p = c.at(i as f64 / 10.0);
            assert!(p >= prev);
            prev = p;
        }
    }

    #[test]
    fn rejects_bad_curves() {
        assert!(CrqcCdf::new(vec![]).is_err());
        assert!(CrqcCdf::new(vec![(5.0, 0.5), (3.0, 0.6)]).is_err());
        assert!(CrqcCdf::new(vec![(5.0, 0.5), (6.0, 0.4)]).is_err());
        assert!(CrqcCdf::new(vec![(5.0, 1.5)]).is_err());
        let c = CrqcCdf::new(vec![(10.0, 0.5)]).unwrap();
        assert!((c.at(5.0) - 0.25).abs() < 1e-12);
    }

    #[test]
    fn mosca_confidentiality_is_f_of_x_plus_y() {
        let c = CrqcCdf::default();
        let e = confidentiality(&c, &inputs(10.0, 5.0));
        assert_eq!(e.horizon_years, 15.0);
        assert!((e.probability - 0.45).abs() < 1e-12);
    }

    #[test]
    fn shrinking_migration_time_never_increases_risk() {
        let c = CrqcCdf::default();
        let mut prev = f64::MAX;
        for y in (0..=20).rev() {
            let p = confidentiality(&c, &inputs(10.0, y as f64)).probability;
            assert!(p <= prev);
            prev = p;
        }
        // With Y -> 0 the residual risk is F_Z(X).
        assert_eq!(confidentiality(&c, &inputs(10.0, 0.0)).probability, c.at(10.0));
    }

    #[test]
    fn authentication_is_bounded_by_trust_lifetime() {
        let c = CrqcCdf::default();
        let m = inputs(10.0, 8.0);
        assert_eq!(authentication(&c, &m, None).horizon_years, 8.0);
        assert_eq!(authentication(&c, &m, Some(2.0)).horizon_years, 2.0);
        assert_eq!(authentication(&c, &m, Some(-1.0)).probability, 0.0);
    }
}
