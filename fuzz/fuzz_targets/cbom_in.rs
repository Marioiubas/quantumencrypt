//! Fuzz target: CycloneDX 1.6 CBOMs for `diff` and `policy check` (`cbom_in::read`).
//! The checks live in `aegisq_report::fuzz::fuzz_cbom_in`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_report::fuzz::fuzz_cbom_in(data));
