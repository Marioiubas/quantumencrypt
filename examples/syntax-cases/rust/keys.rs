//! Rust syntax cases: RSA keys from the `rsa` and `openssl` crates.
//! The expected findings are listed in crates/aegisq-cli/tests/syntax_cases_rust.rs.

use rsa::{Pkcs1v15Encrypt, RsaPrivateKey};

const LEGACY_BITS: usize = 1024;
static ARCHIVE_BITS: u32 = 2048;
const NOTE: &str = "Never call RsaPrivateKey::new(&mut rng, 512) or md5::compute(data) again";

pub fn legacy_key(rng: &mut OsRng) -> Result<Key> {
    RsaPrivateKey::new(rng, LEGACY_BITS)
}

pub fn archive_key() -> Rsa<Private> {
    Rsa::generate(ARCHIVE_BITS)
        .expect("archive key generation")
}

pub fn split(rng: &mut OsRng) -> Result<Key> {
    RsaPrivateKey::new(
        rng,
        LEGACY_BITS,
    )
}

pub fn wrap(key: &PublicKey, rng: &mut OsRng, data: &[u8]) -> Vec<u8> {
    key.encrypt(rng, Pkcs1v15Encrypt, data).unwrap() // was md5::compute(data)
}

pub fn from_caller(rng: &mut OsRng, bits: usize) -> Result<Key> {
    RsaPrivateKey::new(rng, bits)
}

pub fn grown(rng: &mut OsRng) -> Result<Key> {
    let mut size = 1024;
    size *= 4;
    RsaPrivateKey::new(rng, size)
}

pub fn local(rng: &mut OsRng) -> Result<Key> {
    let modulus = 3072;
    RsaPrivateKey::new(rng, modulus)
}

pub fn wallet_group() -> EcGroup {
    EcGroup::from_curve_name(Nid::SECP256K1).unwrap()
}

pub fn fingerprint(data: &[u8]) -> DigestBytes {
    hash(MessageDigest::sha1(), data).unwrap()
}

pub fn legacy_ca() -> Rsa<Private> {
    Rsa::generate(LEGACY_BITS as u32).unwrap()
}

/*
   Retired in 2021: Dsa::generate(1024) for the old signer.
*/
pub const RETIRED: &str = r#"
    let k = Rsa::generate(768)?;
"#;
