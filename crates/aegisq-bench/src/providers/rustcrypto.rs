//! RustCrypto `ml-kem` and `ml-dsa`: pure-Rust implementations that expose
//! the FIPS 203/204 internal functions, so most ACVP test types can run.
//! Neither crate has had an independent security audit.

use crate::provider::{Answer, DsaInterface, DsaParam, KemParam, Provider, SignInput, VerifyInput};
use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, SigningKey, VerifyingKey};
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding;
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024, MlKem512, MlKem768};

pub struct RustCrypto;

/// Copy a slice into a fixed-size array type, or say why it does not fit.
fn fixed<T: for<'a> TryFrom<&'a [u8]>>(what: &str, b: &[u8]) -> Result<T, String> {
    T::try_from(b).map_err(|_| format!("{what} has the wrong length ({} bytes)", b.len()))
}

/// One module of ML-KEM operations per parameter set (`ml-kem` does not
/// export its parameter trait, so the code cannot be generic).
macro_rules! kem_module {
    ($m:ident, $P:ty) => {
        #[allow(deprecated)]
        mod $m {
            use super::*;

            pub fn keygen(d: &[u8], z: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
                let seed: ml_kem::Seed = fixed("d || z", &[d, z].concat())?;
                let dk = DecapsulationKey::<$P>::from_seed(seed);
                Ok((dk.encapsulation_key().to_bytes().to_vec(), dk.to_expanded_bytes().to_vec()))
            }

            pub fn encaps(ek: &[u8], m: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
                let ek = EncapsulationKey::<$P>::new(&fixed("ek", ek)?).map_err(|_| "encapsulation key rejected".to_string())?;
                let (c, k) = ek.encapsulate_deterministic(&fixed("m", m)?);
                Ok((c.to_vec(), k.to_vec()))
            }

            pub fn decaps(dk: &[u8], c: &[u8]) -> Result<Vec<u8>, String> {
                let dk =
                    DecapsulationKey::<$P>::from_expanded_bytes(&fixed("dk", dk)?).map_err(|_| "decapsulation key rejected".to_string())?;
                Ok(dk.decapsulate(&fixed("c", c)?).to_vec())
            }

            pub fn accepts_ek(ek: &[u8]) -> bool {
                fixed("ek", ek).ok().is_some_and(|k| EncapsulationKey::<$P>::new(&k).is_ok())
            }

            pub fn accepts_dk(dk: &[u8]) -> bool {
                fixed("dk", dk).ok().is_some_and(|k| DecapsulationKey::<$P>::from_expanded_bytes(&k).is_ok())
            }
        }
    };
}

kem_module!(kem512, MlKem512);
kem_module!(kem768, MlKem768);
kem_module!(kem1024, MlKem1024);

macro_rules! kem_call {
    ($p:expr, $f:ident($($arg:expr),*)) => {
        match $p {
            KemParam::MlKem512 => kem512::$f($($arg),*),
            KemParam::MlKem768 => kem768::$f($($arg),*),
            KemParam::MlKem1024 => kem1024::$f($($arg),*),
        }
    };
}

fn answer<T>(r: Result<T, String>) -> Answer<T> {
    match r {
        Ok(v) => Answer::Value(v),
        Err(e) => Answer::Rejected(e),
    }
}

// ACVP vectors use the expanded secret-key encoding (FIPS 204 skEncode),
// which ml-dsa deprecates in favour of 32-byte seeds.
#[allow(deprecated)]
fn dsa_keygen<P: MlDsaParams>(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let sk = SigningKey::<P>::from_seed(&fixed("seed", seed)?);
    Ok((sk.expanded_key().verifying_key().encode().to_vec(), sk.expanded_key().to_expanded().to_vec()))
}

#[allow(deprecated)]
fn dsa_sign<P: MlDsaParams>(i: &SignInput<'_>) -> Answer<Vec<u8>> {
    if i.pre_hash.is_some() {
        return Answer::Unsupported("HashML-DSA (pre-hash) is not implemented");
    }
    let sk = match fixed("sk", i.sk) {
        Ok(b) => ExpandedSigningKey::<P>::from_expanded(&b),
        Err(e) => return Answer::Rejected(e),
    };
    let zero = [0u8; 32];
    let rnd = match fixed::<ml_dsa::B32>("rnd", i.rnd.unwrap_or(&zero)) {
        Ok(r) => r,
        Err(e) => return Answer::Rejected(e),
    };
    let sig = match (i.interface, i.rnd) {
        (DsaInterface::External, None) => match sk.sign_deterministic(i.message, i.context) {
            Ok(s) => s,
            Err(_) => return Answer::Rejected("context string longer than 255 bytes".into()),
        },
        (DsaInterface::External, Some(_)) => {
            // FIPS 204 Algorithm 2: M' = 0 || |ctx| || ctx || M.
            let Ok(len) = u8::try_from(i.context.len()) else {
                return Answer::Rejected("context string longer than 255 bytes".into());
            };
            sk.sign_internal(&[&[0, len], i.context, i.message], &rnd)
        }
        (DsaInterface::Internal, _) => sk.sign_internal(&[i.message], &rnd),
        (DsaInterface::ExternalMu, None) => match fixed("mu", i.message) {
            Ok(mu) => sk.sign_mu_deterministic(&mu),
            Err(e) => return Answer::Rejected(e),
        },
        (DsaInterface::ExternalMu, Some(_)) => return Answer::Unsupported("no external-μ signing with caller-supplied randomness"),
    };
    Answer::Value(sig.encode().to_vec())
}

fn dsa_verify<P: MlDsaParams>(i: &VerifyInput<'_>) -> Answer<bool> {
    if i.pre_hash.is_some() {
        return Answer::Unsupported("HashML-DSA (pre-hash) is not implemented");
    }
    let Ok(pk) = fixed("pk", i.pk) else { return Answer::Value(false) };
    let vk = VerifyingKey::<P>::decode(&pk);
    let Some(sig) = fixed("signature", i.signature).ok().and_then(|s| Signature::<P>::decode(&s)) else {
        return Answer::Value(false);
    };
    Answer::Value(match i.interface {
        DsaInterface::External => vk.verify_with_context(i.message, i.context, &sig),
        DsaInterface::Internal => vk.verify_internal(i.message, &sig),
        DsaInterface::ExternalMu => fixed("mu", i.message).ok().is_some_and(|mu| vk.verify_mu(&mu, &sig)),
    })
}

impl Provider for RustCrypto {
    fn name(&self) -> &'static str {
        "rustcrypto"
    }

    fn about(&self) -> &'static str {
        "RustCrypto ml-kem 0.3.4 and ml-dsa 0.1.2 (pure Rust, unaudited)"
    }

    fn ml_kem_keygen(&self, p: KemParam, d: &[u8], z: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        answer(kem_call!(p, keygen(d, z)))
    }

    fn ml_kem_encaps(&self, p: KemParam, ek: &[u8], m: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        answer(kem_call!(p, encaps(ek, m)))
    }

    fn ml_kem_decaps(&self, p: KemParam, dk: &[u8], c: &[u8]) -> Answer<Vec<u8>> {
        answer(kem_call!(p, decaps(dk, c)))
    }

    fn ml_kem_accepts_ek(&self, p: KemParam, ek: &[u8]) -> Answer<bool> {
        Answer::Value(kem_call!(p, accepts_ek(ek)))
    }

    fn ml_kem_accepts_dk(&self, p: KemParam, dk: &[u8]) -> Answer<bool> {
        Answer::Value(kem_call!(p, accepts_dk(dk)))
    }

    fn ml_dsa_keygen(&self, p: DsaParam, seed: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        answer(match p {
            DsaParam::MlDsa44 => dsa_keygen::<MlDsa44>(seed),
            DsaParam::MlDsa65 => dsa_keygen::<MlDsa65>(seed),
            DsaParam::MlDsa87 => dsa_keygen::<MlDsa87>(seed),
        })
    }

    fn ml_dsa_sign(&self, p: DsaParam, i: &SignInput<'_>) -> Answer<Vec<u8>> {
        match p {
            DsaParam::MlDsa44 => dsa_sign::<MlDsa44>(i),
            DsaParam::MlDsa65 => dsa_sign::<MlDsa65>(i),
            DsaParam::MlDsa87 => dsa_sign::<MlDsa87>(i),
        }
    }

    fn ml_dsa_verify(&self, p: DsaParam, i: &VerifyInput<'_>) -> Answer<bool> {
        match p {
            DsaParam::MlDsa44 => dsa_verify::<MlDsa44>(i),
            DsaParam::MlDsa65 => dsa_verify::<MlDsa65>(i),
            DsaParam::MlDsa87 => dsa_verify::<MlDsa87>(i),
        }
    }
}
