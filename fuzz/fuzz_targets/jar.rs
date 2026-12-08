//! Fuzz target: JAR, WAR and EAR archives (`binary::jar` over the in-memory
//! zip walker `binary::archive`): class constant pools, key-store magic,
//! nested archives and text members, within scaled-down limits.
//! The checks live in `aegisq_discovery::fuzz::fuzz_jar`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_jar(data));
