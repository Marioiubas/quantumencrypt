//! Fuzz target: `policy check` rule files (`RuleSet::from_bytes`).
//! The checks live in `aegisq_policy::fuzz::fuzz_rules`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_policy::fuzz::fuzz_rules(data));
