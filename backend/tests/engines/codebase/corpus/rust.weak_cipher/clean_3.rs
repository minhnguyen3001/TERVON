// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use aes::Aes128;

fn enc(key: [u8; 16], iv: [u8; 16]) {
    let e = cbc::Encryptor::<Aes128>::new(&key.into(), &iv.into());
    drop(e);
}
