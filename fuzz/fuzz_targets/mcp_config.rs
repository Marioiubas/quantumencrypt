//! Fuzz target: MCP client configuration (`ai::mcp`; experimental-ai).
//! The checks live in `aegisq_discovery::fuzz::fuzz_mcp_config`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_mcp_config(data));
