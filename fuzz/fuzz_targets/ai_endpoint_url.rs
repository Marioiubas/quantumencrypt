//! Fuzz target: the AI endpoint URL normaliser and the endpoint and model rules
//! (`ai::endpoint`; experimental-ai).
//! The checks live in `aegisq_discovery::fuzz::fuzz_ai_endpoint_url`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_ai_endpoint_url(data));
