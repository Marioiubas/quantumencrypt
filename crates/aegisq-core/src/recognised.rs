//! Every algorithm that a name and an OID stand for.
//!
//! A finding has one primary algorithm, but one name can say more:
//! `SHA1withRSA`, `RSA-OAEP-SHA1` and `PBEWithMD5AndDES` each name two, and an
//! OID beside a name can add another. Whoever decides by algorithm has to
//! look at all of them ([`recognised`]).

use crate::algorithm::{aes, chacha20_poly1305, from_oid, hash_from_oid, hmac, sha1, sha2};
use crate::untrusted::MAX_NAME;
use crate::{identify_all, Algorithm};

/// The algorithms an OID names, `Some` and empty for one that is known and
/// says no more than a name does. `None`: an OID this AegisQ does not know,
/// or no OID.
pub fn oid_algorithms(oid: &str) -> Option<Vec<Algorithm>> {
    if let Some(found) = from_oid(oid).or_else(|| hash_from_oid(oid).map(|h| vec![h])) {
        return Some(found);
    }
    // AES by key size and mode (NIST Computer Security Objects Register,
    // 2.16.840.1.101.3.4.1). `+1` and `01` are no arcs, though they parse as
    // numbers.
    if let Some(arc) = oid.strip_prefix("2.16.840.1.101.3.4.1.") {
        let n = arc.parse::<u16>().ok().filter(|n| n.to_string() == arc)?;
        let bits = [128, 192, 256].get(usize::from(n / 20))?;
        let mode = ["ecb", "cbc", "ofb", "cfb", "kw", "gcm", "ccm", "kwp"].get(usize::from(n % 20).checked_sub(1)?)?;
        return Some(vec![aes(Some(*bits), Some(mode))]);
    }
    Some(match oid {
        // HMAC (RFC 8018 appendix B.1.2).
        "1.2.840.113549.2.7" => vec![hmac(&sha1())],
        "1.2.840.113549.2.8" => vec![hmac(&sha2(224))],
        "1.2.840.113549.2.9" => vec![hmac(&sha2(256))],
        "1.2.840.113549.2.10" => vec![hmac(&sha2(384))],
        "1.2.840.113549.2.11" => vec![hmac(&sha2(512))],
        // RFC 8103.
        "1.2.840.113549.1.9.16.3.18" => vec![chacha20_poly1305()],
        // PBKDF2 (RFC 8018) and HKDF with a digest (RFC 8619).
        "1.2.840.113549.1.5.12" | "1.2.840.113549.1.9.16.3.28" | "1.2.840.113549.1.9.16.3.29" | "1.2.840.113549.1.9.16.3.30" => vec![],
        _ => return None,
    })
}

/// What the name and the OID of an algorithm give, each classified on its
/// own.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Recognised {
    /// Every algorithm the name names. Of a name longer than [`MAX_NAME`],
    /// what its first characters name.
    pub by_name: Vec<Algorithm>,
    /// Every algorithm the OID names, when it is not the one the name has in
    /// this taxonomy anyway: `RSA-2048` with the OID of RSA says nothing new.
    pub by_oid: Vec<Algorithm>,
}

/// Every algorithm named in the first [`MAX_NAME`] characters of `name`.
pub fn named(name: &str) -> Vec<Algorithm> {
    identify_all(name.char_indices().nth(MAX_NAME).map_or(name, |(end, _)| &name[..end]))
}

/// See [`Recognised`].
pub fn recognised(a: &Algorithm) -> Recognised {
    let by_name = named(&a.name);
    let by_oid = match a.oid.as_deref().map(str::trim) {
        Some(oid) if by_name.iter().all(|n| n.oid.as_deref() != Some(oid)) => oid_algorithms(oid).unwrap_or_default(),
        _ => Vec::new(),
    };
    Recognised { by_name, by_oid }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithm::rsa;
    use crate::{Family, QuantumStatus};

    fn families(name: &str, oid: Option<&str>) -> Vec<Family> {
        let r = recognised(&Algorithm { name: name.into(), oid: oid.map(str::to_string), ..rsa(None) });
        r.by_name.iter().chain(&r.by_oid).map(|a| a.family).collect()
    }

    #[test]
    fn a_name_gives_every_algorithm_in_it() {
        assert_eq!(families("SHA1withRSA", None), [Family::Rsa, Family::Sha1]);
        assert_eq!(families("RSA-with-SHA-1", rsa(None).oid.as_deref()), [Family::Rsa, Family::Sha1]);
        assert_eq!(families("RSA-2048", rsa(None).oid.as_deref()), [Family::Rsa], "the OID of the name adds nothing");
    }

    #[test]
    fn an_oid_adds_what_the_name_does_not_say() {
        assert_eq!(families("Signature-A", Some("1.2.840.113549.1.1.5")), [Family::Rsa, Family::Sha1]);
        assert_eq!(families("RSA", Some("1.2.840.113549.1.1.4")), [Family::Rsa, Family::Rsa, Family::Md5]);
        assert_eq!(families("Signature-A", Some("1.2.3")), []);
    }

    #[test]
    fn only_an_arc_as_it_is_written_is_an_aes_oid() {
        let name = |oid: &str| oid_algorithms(oid).map(|v| v.into_iter().map(|a| (a.name, a.status)).collect::<Vec<_>>());
        assert_eq!(name("2.16.840.1.101.3.4.1.46"), Some(vec![("AES-256-GCM".to_string(), QuantumStatus::QuantumResistant)]));
        for arc in ["+46", "046", "46 ", "", "0", "9", "99999", "46.1", "\u{664}6"] {
            assert_eq!(name(&format!("2.16.840.1.101.3.4.1.{arc}")), None, "{arc:?}");
        }
    }
}
