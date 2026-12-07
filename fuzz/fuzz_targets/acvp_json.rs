//! Fuzz target: ACVP vector sets for `bench kat --vectors` (`VectorSet::from_json`).
//! The checks live in `aegisq_bench::fuzz::fuzz_acvp`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_bench::fuzz::fuzz_acvp(data));
