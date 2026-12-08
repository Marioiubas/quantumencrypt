//! Rust syntax cases: rustls key-exchange groups and signature schemes,
//! ring and aws-lc-rs algorithms, and an OpenSSL groups list.

use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use rustls::crypto::aws_lc_rs::kx_group;

static PREFERRED: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::X25519, // fallback for peers without ML-KEM; was kx_group::SECP384R1
];

const SCHEMES: &[SignatureScheme] = &[SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::RSA_PKCS1_SHA1];

fn device_key(rng: &dyn SecureRandom) -> Document {
    EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng).unwrap()
}

fn seal() -> &'static aead::Algorithm {
    &aead::CHACHA20_POLY1305
}

fn legacy_fingerprint(cert: &[u8]) -> digest::Digest {
    digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, cert)
}

fn kem() -> &'static kem::Algorithm<kem::AlgorithmId> {
    &kem::ML_KEM_768
}

fn log_groups() {
    println!("offering kx_group::SECP256R1MLKEM768 and NamedGroup::secp256r1");
}

fn openssl_groups(ctx: &mut SslContextBuilder) {
    ctx.set_groups_list(GROUPS).unwrap();
}

const GROUPS: &str = "X25519MLKEM768:X25519";

fn server_key() -> KeyPair {
    RsaKeyPair::generate(KeySize::Rsa2048).unwrap()
}
