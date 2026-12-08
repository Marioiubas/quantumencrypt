static mut M: u32 = 2048;
const G: &[u8] = b"X25519";
fn f<'a, const N: usize>(x: &'a str) -> char {
    let k = Rsa::generate(M as u32)
        .unwrap();
    println!("{} {:?}", Rsa::generate(N), vec![MessageDigest::sha1()]);
    match x { b if b.len() > N => 'x', _ => '\'' }
}
