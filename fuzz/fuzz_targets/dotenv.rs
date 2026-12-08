//! Fuzz target: `.env` files and the AI credential rules (`ai::credentials`; experimental-ai).
//! The checks live in `aegisq_discovery::fuzz::fuzz_dotenv`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_dotenv(data));
