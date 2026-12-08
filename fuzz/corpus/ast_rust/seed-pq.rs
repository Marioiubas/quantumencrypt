//! Rust syntax cases: RustCrypto curves and the ml-kem and ml-dsa crates.

use ed25519_dalek::SigningKey;
use k256::ecdsa::SigningKey as WalletKey;
use ml_dsa::{KeyGen, MlDsa65};
use ml_kem::{KemCore, MlKem1024};
use p256::{ecdh::EphemeralSecret, EncodedPoint};

fn session(rng: &mut OsRng) -> EphemeralSecret {
    EphemeralSecret::random(rng)
}

fn hybrid(rng: &mut OsRng) {
    let (dk, ek) = MlKem1024::generate(rng);
    let kp = MlDsa65::key_gen(rng);
}

const PLAN: &str = "migrate x25519_dalek::StaticSecret to MlKem768 by 2030";

fn rows() -> usize {
    <MlKem768Params as ParameterSet>::K::USIZE // not p384::ecdsa::SigningKey
}

fn tag(key: &[u8]) -> Hmac<Sha1> {
    Hmac::<Sha1>::new_from_slice(key).unwrap()
}
