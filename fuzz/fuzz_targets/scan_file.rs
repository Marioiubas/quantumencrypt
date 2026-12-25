//! Fuzz target: one file through everything a scan does with it, the first
//! byte picking its name. The checks live in
//! `aegisq_discovery::fuzz::fuzz_scan_file`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_scan_file(data));
