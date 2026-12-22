//! Fuzz target: the AI endpoint URL normaliser and the endpoint and model rules
//! (`ai::endpoint`; experimental-ai).
//! The checks live in `aegisq_discovery::fuzz::fuzz_ai_endpoint_url`.
//!
//! The seeds run once before the fuzzer starts (`init`): the regular
//! expressions behind the parser are compiled on first use, and libFuzzer
//! would count that work as coverage of whichever input came first. A replay
//! of the corpus in another order then seemed to lose 6 to 10% of it
//! (fuzz/COVERAGE_REPLAY.md).

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(
    init: {
        aegisq_discovery::fuzz::fuzz_ai_endpoint_url(include_bytes!("../corpus/ai_endpoint_url/seed-app.py"));
        aegisq_discovery::fuzz::fuzz_ai_endpoint_url(include_bytes!("../corpus/ai_endpoint_url/seed-ipv6"));
        aegisq_discovery::fuzz::fuzz_ai_endpoint_url(include_bytes!("../corpus/ai_endpoint_url/seed-server.ts"));
        aegisq_discovery::fuzz::fuzz_ai_endpoint_url(include_bytes!("../corpus/ai_endpoint_url/seed-settings.yaml"));
        aegisq_discovery::fuzz::fuzz_ai_endpoint_url(include_bytes!("../corpus/ai_endpoint_url/seed-url"));
    },
    |data: &[u8]| { aegisq_discovery::fuzz::fuzz_ai_endpoint_url(data) }
);
