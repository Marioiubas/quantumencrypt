//! Fuzz target: statements and SSHSIG signatures for `verify` (`check_statement`, `verify_sshsig`).
//! The checks live in `aegisq_report::fuzz::fuzz_attest_verify` (feature `signing`).

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_report::fuzz::fuzz_attest_verify(data));
