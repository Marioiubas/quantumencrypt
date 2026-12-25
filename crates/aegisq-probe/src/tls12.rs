//! TLS 1.2 acceptance detection.
//!
//! rustls offers only ECDHE suites with AEAD ciphers for TLS 1.2, and it
//! cannot finish a handshake with a server that requires a client
//! certificate. A server that takes TLS 1.2 with static RSA, DHE or CBC
//! suites, or only from clients it knows, would look like one without TLS
//! 1.2. So the probe asks as it does for TLS 1.0 and 1.1 ([`crate::legacy`]):
//! one connection, one fixed ClientHello, and only the version and the cipher
//! suite of the ServerHello and the certificates after it are read, which TLS
//! 1.2 sends in the clear. Nothing is sent after the ClientHello, and nothing
//! is decrypted or verified.
//!
//! A server can have one certificate for RSA and one for ECDSA or EdDSA, and
//! the cipher suite decides which it shows. When the first answer is for one
//! kind and no handshake has shown the other, the probe asks once more, with
//! the same ClientHello and only the suites of the other kind ([`Kind`]).
//!
//! The ClientHello differs from the one [`crate::legacy`] documents in:
//!
//! | Field | Value |
//! |---|---|
//! | client_version | 0x0303 (TLS 1.2) |
//! | random | the 32 ASCII bytes `aegisq probe: TLS 1.2 check only` |
//! | cipher suites | [`OFFERED_SUITES`] and the renegotiation SCSV |
//! | supported_groups | x25519, secp256r1, secp384r1, secp521r1, x448 |
//! | signature_algorithms | RSA PKCS#1 and PSS and ECDSA with SHA-256, SHA-384 and SHA-512, Ed25519, Ed448, and RSA PKCS#1 and ECDSA with SHA-1 |
//! | extended_master_secret | present (RFC 7627), since some servers require it |
//!
//! It has no `supported_versions` extension, so a server that speaks TLS 1.3
//! only refuses it with a `protocol_version` alert: "not accepted". A
//! `handshake_failure` is "not determined": the server may accept TLS 1.2
//! with suites that are not offered here (RC4, Camellia, CCM, PSK, anonymous).

use crate::legacy::{ask, Offer, Reply};
use std::net::TcpStream;

const RANDOM: &[u8; 32] = b"aegisq probe: TLS 1.2 check only";

/// The cipher suites offered, in order, with their IANA names. Those with
/// forward secrecy come first, as current clients send them, so a server that
/// follows the client's order and chooses another has none of them.
pub const OFFERED_SUITES: &[(u16, &str)] = &[
    (0xc02c, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    (0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xcca9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xc030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xc02f, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xcca8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xc024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
    (0xc023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xc028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
    (0xc027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0xc00a, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
    (0xc009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xc014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x009f, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0x009e, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xccaa, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0x006b, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"),
    (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x009d, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (0x003d, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
    (0x003c, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0xc008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0xc012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
];

/// The extensions after the server name.
const EXTENSIONS: &[u8] = &[
    // supported_groups: x25519, secp256r1, secp384r1, secp521r1, x448. No
    // ffdhe group: a server may then use DHE with its own parameters (RFC
    // 7919 section 4).
    0x00, 0x0a, 0x00, 0x0c, 0x00, 0x0a, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19, 0x00, 0x1e, //
    // ec_point_formats: uncompressed.
    0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, //
    // signature_algorithms: ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384,
    // ecdsa_secp521r1_sha512, ed25519, ed448, rsa_pss_rsae_sha256, _sha384,
    // _sha512, rsa_pkcs1_sha256, _sha384, _sha512, ecdsa_sha1, rsa_pkcs1_sha1.
    0x00, 0x0d, 0x00, 0x1c, 0x00, 0x1a, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x07, 0x08, 0x08, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06,
    0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x02, 0x03, 0x02, 0x01, //
    // extended_master_secret.
    0x00, 0x17, 0x00, 0x00,
];

/// The kind of key a server signs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Rsa,
    /// ECDSA or EdDSA.
    Ec,
}

impl Kind {
    pub fn other(self) -> Kind {
        match self {
            Kind::Rsa => Kind::Ec,
            Kind::Ec => Kind::Rsa,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Rsa => "RSA",
            Kind::Ec => "ECDSA or EdDSA",
        }
    }

    /// The kind that a suite of [`OFFERED_SUITES`] needs.
    pub fn of_suite(name: &str) -> Kind {
        match name.starts_with("TLS_ECDHE_ECDSA_") {
            true => Kind::Ec,
            false => Kind::Rsa,
        }
    }
}

/// What is offered: every suite, or those that need a key of `only`.
fn offer(only: Option<Kind>) -> Offer {
    let suites = OFFERED_SUITES.iter().filter(|(_, n)| only.is_none_or(|k| Kind::of_suite(n) == k)).copied().collect();
    Offer { version: 0x0303, label: "TLS 1.2", random: RANDOM, suites, extensions: EXTENSIONS }
}

/// The ClientHello, as one TLS record ([`crate::legacy::client_hello`]).
pub fn client_hello(host: &str) -> Vec<u8> {
    crate::legacy::hello(&offer(None), host)
}

/// Offer TLS 1.2 over a connection from `connect` and read the answer.
pub(crate) fn check(host: &str, only: Option<Kind>, connect: &mut dyn FnMut() -> std::io::Result<TcpStream>) -> Reply {
    ask(&offer(only), host, connect)
}

/// Whether the answer to a ClientHello that offers one [`Kind`] alone says
/// that the server has no certificate of it. It differs from one that the
/// server took in nothing else, so these alerts are about that:
/// handshake_failure, unsupported_certificate, access_denied (rustls) and
/// insufficient_security.
pub(crate) fn says_none(alert: u8) -> bool {
    matches!(alert, 40 | 43 | 49 | 71)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every length in the ClientHello covers what follows it.
    #[test]
    fn the_client_hello_is_well_formed() {
        let u16_at = |b: &[u8], i: usize| usize::from(u16::from_be_bytes([b[i], b[i + 1]]));
        for host in ["bank.example", "10.0.0.1", "::1"] {
            let h = client_hello(host);
            assert_eq!(&h[..3], &[22, 3, 1]);
            assert_eq!(u16_at(&h, 3), h.len() - 5);
            assert_eq!((h[5], h[6], u16_at(&h, 7)), (1, 0, h.len() - 9));
            assert_eq!(&h[9..11], &[3, 3]);
            assert_eq!(&h[11..43], RANDOM);
            assert_eq!((h[43], u16_at(&h, 44)), (0, 2 * (OFFERED_SUITES.len() + 1)));
            let mut at = 46 + 2 * (OFFERED_SUITES.len() + 1);
            assert_eq!(&h[at..at + 2], &[1, 0], "null compression only");
            assert_eq!(u16_at(&h, at + 2), h.len() - at - 4);
            at += 4;
            let mut types = Vec::new();
            while at < h.len() {
                types.push(u16_at(&h, at));
                let body = &h[at + 4..at + 4 + u16_at(&h, at + 2)];
                if matches!(types.last(), Some(0x0a | 0x0d)) {
                    assert_eq!(u16_at(body, 0), body.len() - 2);
                }
                at += 4 + body.len();
            }
            let expected: &[usize] = if host == "bank.example" { &[0, 0x0a, 0x0b, 0x0d, 0x17] } else { &[0x0a, 0x0b, 0x0d, 0x17] };
            assert_eq!(types, expected, "no supported_versions, no ALPN, no session ticket");
        }
    }

    #[test]
    fn no_suite_is_offered_twice() {
        for (i, (id, name)) in OFFERED_SUITES.iter().enumerate() {
            assert!(OFFERED_SUITES[..i].iter().all(|(o, n)| o != id && n != name), "{name}");
        }
    }
}
