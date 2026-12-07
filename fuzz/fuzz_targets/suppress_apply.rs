//! Fuzz target: `aegisq:ignore` suppressions (`suppress::apply`).
//! The checks live in `aegisq_discovery::fuzz::fuzz_suppress`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_suppress(data));
