//! Fuzz target: AWS, Google Cloud and Azure CLI JSON exports through the KMS
//! field allow-list (`kms::cli_json`), as an auto-detected `.json` file and
//! as a file named with `--kms-export`. The checks live in
//! `aegisq_discovery::fuzz::fuzz_kms_json`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_kms_json(data));
