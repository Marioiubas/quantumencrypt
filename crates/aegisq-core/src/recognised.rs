//! Every algorithm that a name and an OID stand for.
//!
//! A finding has one primary algorithm, but one name can say more:
//! `SHA1withRSA`, `RSA-OAEP-SHA1` and `PBEWithMD5AndDES` each name two, and an
//! OID beside a name can add another. Whoever decides by algorithm has to
//! look at all of them ([`recognised`]).

use crate::algorithm::{
    aes, chacha20_poly1305, curve_oids, des, ec_public_key, ecdsa, from_oid, hash_from_oid, hmac, md5, rc4, rsa, sha1, sha2, triple_des,
};
use crate::untrusted::MAX_NAME;
use crate::{identify_all, Algorithm};

/// An OID without the mark that says it is one: `urn:oid:1.2.840`, `OID.1.2.840`.
fn bare_oid(text: &str) -> &str {
    let mut oid = text;
    for mark in ["urn:", "oid:", "oid."] {
        if oid.get(..mark.len()).is_some_and(|start| start.eq_ignore_ascii_case(mark)) {
            oid = oid[mark.len()..].trim_start();
        }
    }
    oid
}

/// The algorithms an OID names, `Some` and empty for one that is known and
/// says no more than a name does. `None`: an OID this AegisQ does not know,
/// or no OID.
pub fn oid_algorithms(oid: &str) -> Option<Vec<Algorithm>> {
    let oid = bare_oid(oid);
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
    // A named curve: which algorithm the key is for is not said.
    if curve_oids().any(|(curve, _)| curve == oid) {
        return Some(vec![ec_public_key(oid)]);
    }
    Some(match oid {
        // RSA as X.509 of 1988 called it, and OAEP as an old name of PKCS #1.
        "2.5.8.1.1" | "1.2.840.113549.1.1.6" => vec![rsa(None)],
        // ECDSA with the digest that is recommended for the size of the key.
        "1.2.840.10045.4.2" => vec![ecdsa(None)],
        // HMAC (RFC 8018 appendix B.1.2).
        "1.2.840.113549.2.7" => vec![hmac(&sha1())],
        "1.2.840.113549.2.8" => vec![hmac(&sha2(224))],
        "1.2.840.113549.2.9" => vec![hmac(&sha2(256))],
        "1.2.840.113549.2.10" => vec![hmac(&sha2(384))],
        "1.2.840.113549.2.11" => vec![hmac(&sha2(512))],
        "1.3.6.1.5.5.8.1.1" => vec![hmac(&md5())],
        "1.3.6.1.5.5.8.1.2" => vec![hmac(&sha1())],
        // Ciphers of RFC 8018 (appendix B.2) and of OIW, and the key wraps
        // of RFC 3370.
        "1.2.840.113549.3.7" | "1.2.840.113549.1.9.16.3.6" | "1.3.14.3.2.17" => vec![triple_des()],
        "1.2.840.113549.3.4" => vec![rc4()],
        "1.2.840.113549.3.2" | "1.2.840.113549.1.9.16.3.7" => identify_all("RC2"),
        "1.3.14.3.2.6" | "1.3.14.3.2.7" | "1.3.14.3.2.8" | "1.3.14.3.2.9" => vec![des()],
        // Password-based encryption: PBES1 (RFC 8018 appendix A.3) and
        // PKCS#12 (RFC 7292 appendix C). PBES2 has its cipher in its
        // parameters, which an OID does not show.
        "1.2.840.113549.1.5.1" => identify_all("PBEWithMD2AndDES"),
        "1.2.840.113549.1.5.3" => identify_all("PBEWithMD5AndDES"),
        "1.2.840.113549.1.5.4" => identify_all("PBEWithMD2AndRC2"),
        "1.2.840.113549.1.5.6" => identify_all("PBEWithMD5AndRC2"),
        "1.2.840.113549.1.5.10" => identify_all("PBEWithSHA1AndDES"),
        "1.2.840.113549.1.5.11" => identify_all("PBEWithSHA1AndRC2"),
        "1.2.840.113549.1.12.1.1" | "1.2.840.113549.1.12.1.2" => identify_all("PBEWithSHA1AndRC4"),
        "1.2.840.113549.1.12.1.3" | "1.2.840.113549.1.12.1.4" => identify_all("PBEWithSHA1And3DES"),
        "1.2.840.113549.1.12.1.5" | "1.2.840.113549.1.12.1.6" => identify_all("PBEWithSHA1AndRC2"),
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

/// Every algorithm named in the first [`MAX_NAME`] characters of `name`. Some
/// tools write an OID there.
pub fn named(name: &str) -> Vec<Algorithm> {
    let found = identify_all(name.char_indices().nth(MAX_NAME).map_or(name, |(end, _)| &name[..end]));
    if found.is_empty() {
        return oid_algorithms(name.trim()).unwrap_or_default();
    }
    found
}

/// See [`Recognised`].
pub fn recognised(a: &Algorithm) -> Recognised {
    let by_name = named(&a.name);
    let mut by_oid = match a.oid.as_deref().map(|oid| bare_oid(oid.trim())) {
        Some(oid) if by_name.iter().all(|n| n.oid.as_deref() != Some(oid)) => oid_algorithms(oid).unwrap_or_default(),
        _ => Vec::new(),
    };
    // The OID of its curve says nothing new of `ECDH-P256`.
    by_oid.retain(|o| o.curve.is_none() || by_name.iter().all(|n| n.curve != o.curve));
    Recognised { by_name, by_oid }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    /// V11-9: what an old cipher or a password-based encryption is called by
    /// its OID alone, beside the name or in its place.
    #[test]
    fn the_oid_of_a_weak_cipher_names_it() {
        use Family::*;
        for (oid, want) in [
            ("1.2.840.113549.3.7", &[TripleDes][..]),
            ("1.2.840.113549.3.4", &[Rc4]),
            ("1.3.14.3.2.7", &[Des]),
            ("1.2.840.113549.1.5.3", &[Kdf, Des]),
            ("1.2.840.113549.1.5.10", &[Kdf, Des]),
            ("1.2.840.113549.1.12.1.1", &[Kdf, Rc4]),
            ("1.2.840.113549.1.12.1.3", &[Kdf, TripleDes]),
        ] {
            assert_eq!(families("Cipher-A", Some(oid)), want, "{oid}");
            assert_eq!(families(oid, None), want, "{oid} as the name");
        }
        // Each of the list has a weak part.
        for oid in ["3.2", "3.4", "3.7", "1.5.1", "1.5.3", "1.5.4", "1.5.6", "1.5.10", "1.5.11", "1.9.16.3.6", "1.9.16.3.7"]
            .into_iter()
            .map(|tail| format!("1.2.840.113549.{tail}"))
            .chain((1..=6).map(|n| format!("1.2.840.113549.1.12.1.{n}")))
            .chain([6, 7, 8, 9, 17].map(|n| format!("1.3.14.3.2.{n}")))
        {
            let found = oid_algorithms(&oid).unwrap_or_default();
            assert!(found.iter().any(|a| a.status == QuantumStatus::ClassicallyBroken), "{oid}: {found:?}");
        }
        for no in ["1.2.840.113549.1.5.13", "1.2.840.113549.3.70", "1.2.840.113549.1.12.1.7", "1.3.14.3.2", "3.7"] {
            assert_eq!(oid_algorithms(no), None, "{no}");
        }
    }

    /// U9A-4: the usual ways to write an OID, curves, and old names.
    #[test]
    fn an_oid_is_recognised_however_it_is_written() {
        for mark in ["", "urn:oid:", "URN:OID:", "oid:", "OID.", "oid.", "OID: ", " oid:"] {
            for (oid, want) in [
                ("1.2.840.113549.1.1.5", &[Family::Rsa, Family::Sha1][..]),
                ("1.2.840.10045.3.1.7", &[Family::Ecdsa]),
                ("1.3.132.0.34", &[Family::Ecdsa]),
                ("1.2.840.10045.4.2", &[Family::Ecdsa]),
                ("1.2.840.113549.1.1.6", &[Family::Rsa]),
                ("2.5.8.1.1", &[Family::Rsa]),
            ] {
                let text = format!("{mark}{oid}");
                assert_eq!(families("Signature-A", Some(&text)), want, "{text}");
                assert_eq!(families(&text, None), want, "{text} as the name");
            }
        }
        let weak = oid_algorithms("1.2.840.10045.3.1.1").unwrap();
        assert_eq!(weak[0].status, QuantumStatus::ClassicallyBroken, "P-192");
        assert_eq!(families("RSA-2048", Some("urn:oid:1.2.840.113549.1.1.1")), [Family::Rsa], "it repeats the name");
        assert_eq!(families("ECDH-P256", Some("1.2.840.10045.3.1.7")), [Family::Ecdh], "it repeats the curve");
        assert_eq!(families("ECDH-P256", Some("1.3.132.0.34")), [Family::Ecdh, Family::Ecdsa]);
        for no in ["urn:", "oid:", "urn:oid:", "urn:uuid:1.2.840.113549.1.1.5", "oid\u{a0}1.2", "\u{fc}rn", "urn:oid:1.2.3"] {
            assert_eq!(oid_algorithms(no), None, "{no}");
        }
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
