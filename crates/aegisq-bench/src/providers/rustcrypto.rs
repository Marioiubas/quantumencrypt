//! RustCrypto `ml-kem`, `ml-dsa` and `slh-dsa`: pure-Rust implementations
//! that expose the FIPS 203/204/205 internal functions, so most ACVP test
//! types can run. None of the three crates has had an independent security
//! audit.

use crate::provider::{
    Answer, DsaInterface, DsaParam, KemParam, Provider, SignInput, SlhInterface, SlhParam, SlhSignInput, SlhVerifyInput, VerifyInput,
};
use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, SigningKey, VerifyingKey};
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding;
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024, MlKem512, MlKem768};
use slh_dsa::{ParameterSet as SlhParameterSet, Signature as SlhSignature, SigningKey as SlhSigningKey, VerifyingKey as SlhVerifyingKey};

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

/// Whether every coefficient of s1 and s2 in an expanded signing key is in
/// range. FIPS 204 packs them as `eta - value` in a field that can hold more
/// than the 2*eta + 1 values allowed (Algorithm 25, skDecode, says so), and
/// `ExpandedSigningKey::from_expanded` panics on the others. t0 fills its
/// field, so any bytes will do there.
fn dsa_sk_in_range(p: DsaParam, sk: &[u8]) -> bool {
    // rho, K and tr come first; then l + k polynomials of 256 coefficients.
    const S1: usize = 32 + 32 + 64;
    let (polys, eta, bits) = match p {
        DsaParam::MlDsa44 => (4 + 4, 2u8, 3),
        DsaParam::MlDsa65 => (5 + 6, 4, 4),
        DsaParam::MlDsa87 => (7 + 8, 2, 3),
    };
    let Some(packed) = sk.get(S1..S1 + polys * 256 * bits / 8) else { return false };
    (0..polys * 256).all(|i| {
        let at = i * bits;
        let value = (0..bits).fold(0u8, |v, b| v | (packed[(at + b) / 8] >> ((at + b) % 8) & 1) << b);
        value <= 2 * eta
    })
}

#[allow(deprecated)]
fn dsa_sign<P: MlDsaParams>(p: DsaParam, i: &SignInput<'_>) -> Answer<Vec<u8>> {
    if i.pre_hash.is_some() {
        return Answer::Unsupported("HashML-DSA (pre-hash) is not implemented".into());
    }
    let sk = match fixed("sk", i.sk) {
        Ok(b) if dsa_sk_in_range(p, i.sk) => ExpandedSigningKey::<P>::from_expanded(&b),
        Ok(_) => return Answer::Rejected("sk holds a value out of range in s1 or s2".into()),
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
        (DsaInterface::ExternalMu, Some(_)) => return Answer::Unsupported("no external-μ signing with caller-supplied randomness".into()),
    };
    Answer::Value(sig.encode().to_vec())
}

fn dsa_verify<P: MlDsaParams>(i: &VerifyInput<'_>) -> Answer<bool> {
    if i.pre_hash.is_some() {
        return Answer::Unsupported("HashML-DSA (pre-hash) is not implemented".into());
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

// SLH-DSA (FIPS 205) through RustCrypto `slh-dsa`, which exposes
// slh_keygen_internal, slh_sign_internal and slh_verify_internal (published
// for known-answer tests), and the pure external interface with a context
// string. It has no HashSLH-DSA. Several of its functions panic on a seed or
// randomizer of the wrong length, so every length is checked first.

const NO_HASH_SLH_DSA: &str = "HashSLH-DSA (pre-hash) is not implemented by slh-dsa 0.2";

/// The security parameter n in bytes (FIPS 205, Table 2).
fn slh_n(p: SlhParam) -> usize {
    match p {
        SlhParam::Sha2_128s | SlhParam::Sha2_128f | SlhParam::Shake128s | SlhParam::Shake128f => 16,
        SlhParam::Sha2_192s | SlhParam::Sha2_192f | SlhParam::Shake192s | SlhParam::Shake192f => 24,
        SlhParam::Sha2_256s | SlhParam::Sha2_256f | SlhParam::Shake256s | SlhParam::Shake256f => 32,
    }
}

fn check_len(what: &str, b: &[u8], n: usize) -> Result<(), String> {
    if b.len() == n {
        Ok(())
    } else {
        Err(format!("{what} has the wrong length ({} bytes, expected {n})", b.len()))
    }
}

fn slh_keygen<P: SlhParameterSet>(n: usize, sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    check_len("SK.seed", sk_seed, n)?;
    check_len("SK.prf", sk_prf, n)?;
    check_len("PK.seed", pk_seed, n)?;
    let sk = SlhSigningKey::<P>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
    let pk: &SlhVerifyingKey<P> = sk.as_ref();
    Ok((pk.to_vec(), sk.to_vec()))
}

fn slh_sign<P: SlhParameterSet>(n: usize, i: &SlhSignInput<'_>) -> Answer<Vec<u8>> {
    if i.pre_hash.is_some() {
        return Answer::Unsupported(NO_HASH_SLH_DSA.into());
    }
    let Ok(sk) = SlhSigningKey::<P>::try_from(i.sk) else {
        return Answer::Rejected(format!("sk rejected ({} bytes)", i.sk.len()));
    };
    if let Some(r) = i.addrnd {
        if let Err(e) = check_len("additional randomness", r, n) {
            return Answer::Rejected(e);
        }
    }
    let sig = match i.interface {
        // FIPS 205 Algorithm 22 (slh_sign); opt_rand defaults to PK.seed.
        SlhInterface::External => match sk.try_sign_with_context(i.message, i.context, i.addrnd) {
            Ok(s) => s,
            Err(_) => return Answer::Rejected("context string longer than 255 bytes".into()),
        },
        SlhInterface::Internal => sk.slh_sign_internal(&[i.message], i.addrnd),
    };
    Answer::Value(sig.to_vec())
}

fn slh_verify<P: SlhParameterSet>(i: &SlhVerifyInput<'_>) -> Answer<bool> {
    if i.pre_hash.is_some() {
        return Answer::Unsupported(NO_HASH_SLH_DSA.into());
    }
    let Ok(vk) = SlhVerifyingKey::<P>::try_from(i.pk) else { return Answer::Value(false) };
    let Ok(sig) = SlhSignature::<P>::try_from(i.signature) else { return Answer::Value(false) };
    Answer::Value(match i.interface {
        SlhInterface::External => vk.try_verify_with_context(i.message, i.context, &sig).is_ok(),
        SlhInterface::Internal => vk.slh_verify_internal(&[i.message], &sig).is_ok(),
    })
}

/// Call `$f::<P>(args)` with `P` the `slh-dsa` type for an [`SlhParam`].
macro_rules! slh_call {
    ($p:expr, $f:ident($($arg:expr),*)) => {
        match $p {
            SlhParam::Sha2_128s => $f::<slh_dsa::Sha2_128s>($($arg),*),
            SlhParam::Sha2_128f => $f::<slh_dsa::Sha2_128f>($($arg),*),
            SlhParam::Sha2_192s => $f::<slh_dsa::Sha2_192s>($($arg),*),
            SlhParam::Sha2_192f => $f::<slh_dsa::Sha2_192f>($($arg),*),
            SlhParam::Sha2_256s => $f::<slh_dsa::Sha2_256s>($($arg),*),
            SlhParam::Sha2_256f => $f::<slh_dsa::Sha2_256f>($($arg),*),
            SlhParam::Shake128s => $f::<slh_dsa::Shake128s>($($arg),*),
            SlhParam::Shake128f => $f::<slh_dsa::Shake128f>($($arg),*),
            SlhParam::Shake192s => $f::<slh_dsa::Shake192s>($($arg),*),
            SlhParam::Shake192f => $f::<slh_dsa::Shake192f>($($arg),*),
            SlhParam::Shake256s => $f::<slh_dsa::Shake256s>($($arg),*),
            SlhParam::Shake256f => $f::<slh_dsa::Shake256f>($($arg),*),
        }
    };
}

impl Provider for RustCrypto {
    fn name(&self) -> &'static str {
        "rustcrypto"
    }

    fn about(&self) -> &'static str {
        "RustCrypto ml-kem 0.3.4, ml-dsa 0.1.2 and slh-dsa 0.2.0 (pure Rust, unaudited)"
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
            DsaParam::MlDsa44 => dsa_sign::<MlDsa44>(p, i),
            DsaParam::MlDsa65 => dsa_sign::<MlDsa65>(p, i),
            DsaParam::MlDsa87 => dsa_sign::<MlDsa87>(p, i),
        }
    }

    fn ml_dsa_verify(&self, p: DsaParam, i: &VerifyInput<'_>) -> Answer<bool> {
        match p {
            DsaParam::MlDsa44 => dsa_verify::<MlDsa44>(i),
            DsaParam::MlDsa65 => dsa_verify::<MlDsa65>(i),
            DsaParam::MlDsa87 => dsa_verify::<MlDsa87>(i),
        }
    }

    fn slh_dsa_keygen(&self, p: SlhParam, sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> Answer<(Vec<u8>, Vec<u8>)> {
        answer(slh_call!(p, slh_keygen(slh_n(p), sk_seed, sk_prf, pk_seed)))
    }

    fn slh_dsa_sign(&self, p: SlhParam, i: &SlhSignInput<'_>) -> Answer<Vec<u8>> {
        slh_call!(p, slh_sign(slh_n(p), i))
    }

    fn slh_dsa_verify(&self, p: SlhParam, i: &SlhVerifyInput<'_>) -> Answer<bool> {
        slh_call!(p, slh_verify(i))
    }
}
