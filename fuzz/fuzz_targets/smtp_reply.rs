//! Fuzz target: an SMTP server's replies, as `aegisq probe` reads them for an
//! `smtp-starttls` target. The checks live in `aegisq_probe::fuzz::fuzz_smtp_reply`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_probe::fuzz::fuzz_smtp_reply(data));
