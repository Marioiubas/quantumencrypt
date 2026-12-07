//! Fuzz target: Cargo, npm, PyPI, Go and Maven/Gradle manifests (`deps::scan_manifest`).
//! The checks live in `aegisq_discovery::fuzz::fuzz_manifest`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_manifest(data));
