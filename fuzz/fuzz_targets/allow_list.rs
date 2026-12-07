//! Fuzz target: the probe allow-list (`AllowList::from_toml`).
//! The checks live in `aegisq_probe::fuzz::fuzz_allow_list`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_probe::fuzz::fuzz_allow_list(data));
