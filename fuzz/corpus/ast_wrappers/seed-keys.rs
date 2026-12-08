use openssl::rsa::Rsa;

const LEGACY_BITS: u32 = 1024;

fn generate(bits: u32) -> Rsa<openssl::pkey::Private> {
    Rsa::generate(bits).unwrap()
}

fn generate_partner(bits: u32) -> Rsa<openssl::pkey::Private> {
    // Two levels deep: not followed.
    generate(bits)
}

fn keys() {
    let _legacy = generate(LEGACY_BITS);
    let _current = generate(3072);
    let _partner = generate_partner(512);
    let _usage = "generate(512) is only for tests"; // generate(768)
}
