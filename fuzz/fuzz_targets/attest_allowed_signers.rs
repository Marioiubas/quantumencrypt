//! Fuzz target: OpenSSH allowed-signers files for `verify` and `diff --require-signed` (`AllowedSigners::parse`).
//! The checks live in `aegisq_report::fuzz::fuzz_allowed_signers` (feature `signing`).

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_report::fuzz::fuzz_allowed_signers(data));
