//! Fuzz target: unified data-policy documents and waiver files
//! (`data::format::parse` and `data::lint::lint`; experimental).
//! The checks live in `aegisq_policy::fuzz::fuzz_data_policy`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_policy::fuzz::fuzz_data_policy(data));
