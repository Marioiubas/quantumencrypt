//! Fuzz target: out-of-process provider responses for `bench kat --provider-cmd` (`read_line`, `parse_reply`, `External`).
//! The checks live in `aegisq_bench::fuzz::fuzz_external_reply`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_bench::fuzz::fuzz_external_reply(data));
