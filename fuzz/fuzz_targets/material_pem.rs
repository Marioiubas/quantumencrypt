//! Fuzz target: PEM certificates, public keys and private-key headers (`material::scan_pem_text`).
//! The checks live in `aegisq_discovery::fuzz::fuzz_pem`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_pem(data));
