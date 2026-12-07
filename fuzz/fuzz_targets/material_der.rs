//! Fuzz target: DER certificates (`material::scan_der`).
//! The checks live in `aegisq_discovery::fuzz::fuzz_der`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_der(data));
