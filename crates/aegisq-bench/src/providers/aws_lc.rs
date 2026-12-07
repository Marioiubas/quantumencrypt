//! aws-lc-rs: Rust bindings to AWS-LC, the library rustls (and `aegisq
//! probe`) uses. AWS-LC has FIPS 140-3 validated builds.
//!
//! Its public API is built for production use, so it deliberately exposes
//! no seeded key generation for ML-KEM, no caller-chosen randomness, and only
//! pure ML-DSA with an empty context. Those tests are reported as skipped.
//! aws-lc-rs 1.19 has no SLH-DSA at all, so every SLH-DSA test is skipped.

use crate::provider::{Answer, DsaInterface, DsaParam, KemParam, Provider, SignInput, SlhParam, SlhSignInput, SlhVerifyInput, VerifyInput};
use aws_lc_rs::encoding::AsRawBytes;
use aws_lc_rs::kem::{self, Ciphertext, DecapsulationKey, EncapsulationKey};
use aws_lc_rs::signature::{self, KeyPair, PqdsaKeyPair, UnparsedPublicKey};

pub struct AwsLc;

const NO_SLH_DSA: &str = "not exposed by aws-lc-rs 1.19";

fn kem_alg(p: KemParam) -> &'static kem::Algorithm<kem::AlgorithmId> {
    match p {
        KemParam::MlKem512 => &kem::ML_KEM_512,
        KemParam::MlKem768 => &kem::ML_KEM_768,
        KemParam::MlKem1024 => &kem::ML_KEM_1024,
    }
}

fn dsa_signing(p: DsaParam) -> &'static signature::PqdsaSigningAlgorithm {
    match p {
        DsaParam::MlDsa44 => &signature::ML_DSA_44_SIGNING,
        DsaParam::MlDsa65 => &signature::ML_DSA_65_SIGNING,
        DsaParam::MlDsa87 => &signature::ML_DSA_87_SIGNING,
    }
}

fn dsa_verifying(p: DsaParam) -> &'static signature::PqdsaVerificationAlgorithm {
    match p {
        DsaParam::MlDsa44 => &signature::ML_DSA_44,
        DsaParam::MlDsa65 => &signature::ML_DSA_65,
        DsaParam::MlDsa87 => &signature::ML_DSA_87,
    }
}

impl Provider for AwsLc {
    fn name(&self) -> &'static str {
        "aws-lc-rs"
    }

    fn about(&self) -> &'static str {
        "aws-lc-rs 1.19 (AWS-LC, C; the provider rustls uses)"
    }

    fn ml_kem_keygen(&self, _: KemParam, _: &[u8], _: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        Answer::Unsupported("no seeded key generation in the public API".into())
    }

    fn ml_kem_encaps(&self, _: KemParam, _: &[u8], _: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        Answer::Unsupported("encapsulation draws its own randomness; no deterministic interface".into())
    }

    fn ml_kem_decaps(&self, p: KemParam, dk: &[u8], c: &[u8]) -> Answer<Vec<u8>> {
        let key = match DecapsulationKey::new(kem_alg(p), dk) {
            Ok(k) => k,
            Err(e) => return Answer::Rejected(format!("decapsulation key: {e}")),
        };
        match key.decapsulate(Ciphertext::from(c)) {
            Ok(k) => Answer::Value(k.as_ref().to_vec()),
            Err(e) => Answer::Rejected(format!("decapsulate: {e}")),
        }
    }

    /// A key counts as accepted when an application can use it: import, then
    /// encapsulate. AWS-LC runs the FIPS 203 §7.2 modulus check in
    /// `encapsulate`, not in `EncapsulationKey::new`, which accepts any key
    /// of the right length.
    fn ml_kem_accepts_ek(&self, p: KemParam, ek: &[u8]) -> Answer<bool> {
        Answer::Value(EncapsulationKey::new(kem_alg(p), ek).is_ok_and(|k| k.encapsulate().is_ok()))
    }

    /// As for encapsulation keys: import, then use. `DecapsulationKey::new`
    /// documents that it checks only the length and that an invalid key "will
    /// cause `decapsulate` to fail".
    fn ml_kem_accepts_dk(&self, p: KemParam, dk: &[u8]) -> Answer<bool> {
        let probe = vec![0u8; p.ciphertext_len()];
        Answer::Value(DecapsulationKey::new(kem_alg(p), dk).map(|k| k.decapsulate(Ciphertext::from(&probe[..])).is_ok()).unwrap_or(false))
    }

    fn ml_dsa_keygen(&self, p: DsaParam, seed: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        let kp = match PqdsaKeyPair::from_seed(dsa_signing(p), seed) {
            Ok(k) => k,
            Err(e) => return Answer::Rejected(e.to_string()),
        };
        let pk = kp.public_key().as_ref().to_vec();
        match kp.private_key().as_raw_bytes() {
            Ok(sk) => Answer::Value((pk, sk.as_ref().to_vec())),
            Err(e) => Answer::Rejected(e.to_string()),
        }
    }

    fn ml_dsa_sign(&self, _: DsaParam, _: &SignInput<'_>) -> Answer<Vec<u8>> {
        Answer::Unsupported("signing draws its own randomness (hedged); no deterministic or caller-supplied rnd interface".into())
    }

    fn ml_dsa_verify(&self, p: DsaParam, i: &VerifyInput<'_>) -> Answer<bool> {
        if i.pre_hash.is_some() {
            return Answer::Unsupported("HashML-DSA (pre-hash) is not exposed".into());
        }
        match i.interface {
            DsaInterface::External if i.context.is_empty() => {}
            DsaInterface::External => return Answer::Unsupported("verification uses an empty context string only".into()),
            DsaInterface::Internal | DsaInterface::ExternalMu => {
                return Answer::Unsupported("no internal or external-μ verification interface".into())
            }
        }
        Answer::Value(UnparsedPublicKey::new(dsa_verifying(p), i.pk).verify(i.message, i.signature).is_ok())
    }

    fn slh_dsa_keygen(&self, _: SlhParam, _: &[u8], _: &[u8], _: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        Answer::Unsupported(NO_SLH_DSA.into())
    }

    fn slh_dsa_sign(&self, _: SlhParam, _: &SlhSignInput<'_>) -> Answer<Vec<u8>> {
        Answer::Unsupported(NO_SLH_DSA.into())
    }

    fn slh_dsa_verify(&self, _: SlhParam, _: &SlhVerifyInput<'_>) -> Answer<bool> {
        Answer::Unsupported(NO_SLH_DSA.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Backs the "hedged signing" skip reason: two signatures of the same
    /// message under the same key differ.
    #[test]
    fn signing_is_randomised() {
        let kp = PqdsaKeyPair::from_seed(&signature::ML_DSA_44_SIGNING, &[7u8; 32]).unwrap();
        let mut a = vec![0u8; signature::ML_DSA_44_SIGNING.signature_len()];
        let mut b = a.clone();
        kp.sign(b"same message", &mut a).unwrap();
        kp.sign(b"same message", &mut b).unwrap();
        assert_ne!(a, b);
    }

    /// Regression: the adapter used to judge encapsulation keys by
    /// `EncapsulationKey::new` alone, which accepts any key of the right
    /// length, and so reported ACVP tc 117 (a key failing the modulus
    /// check) as accepted. AWS-LC rejects it when the key is used.
    #[test]
    fn invalid_encapsulation_key_is_rejected_on_use() {
        let mut ek = vec![0xffu8; 800]; // every coefficient 4095 >= q: fails the modulus check
        ek[768..].fill(0); // rho
        assert!(EncapsulationKey::new(&kem::ML_KEM_512, &ek).is_ok(), "new() checks length only");
        assert_eq!(AwsLc.ml_kem_accepts_ek(KemParam::MlKem512, &ek), Answer::Value(false));
    }
}
