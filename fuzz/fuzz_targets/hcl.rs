//! Fuzz target: Terraform `.tf` files through hcl-rs and the KMS resource
//! allow-list, and the same bytes as Terraform state (`kms::terraform`).
//! The checks live in `aegisq_discovery::fuzz::fuzz_hcl`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_hcl(data));
