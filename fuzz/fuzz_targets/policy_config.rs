//! Fuzz target: `aegisq.toml` (`Policy::from_toml`).
//! The checks live in `aegisq_policy::fuzz::fuzz_config`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_policy::fuzz::fuzz_config(data));
