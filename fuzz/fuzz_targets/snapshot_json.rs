//! Fuzz target: native JSON reports for `diff` and `policy check` (`Snapshot::from_json`).
//! The checks live in `aegisq_report::fuzz::fuzz_snapshot_json`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_report::fuzz::fuzz_snapshot_json(data));
