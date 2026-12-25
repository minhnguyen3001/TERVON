// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use openssl::symm::{encrypt, Cipher};

fn seal(k: &[u8], iv: &[u8], d: &[u8]) -> Vec<u8> {
    encrypt(Cipher::des_ede3_cbc(), k, Some(iv), d).unwrap()
}
