//! Fuzz target: tar archives, gzip-compressed tar and container images
//! (`binary::oci`): tar headers, GNU long names, PAX records, links,
//! whiteouts, image manifests and layer members, within scaled-down limits.
//! The checks live in `aegisq_discovery::fuzz::fuzz_oci`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_oci(data));
