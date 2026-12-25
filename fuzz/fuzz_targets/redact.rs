//! Fuzz target: the rules that keep secrets and unsafe characters out of
//! reports, on the text alone. The checks live in
//! `aegisq_discovery::fuzz::fuzz_redact`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_redact(data));
