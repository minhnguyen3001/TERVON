// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use openssl::hash::{hash, MessageDigest};

fn fingerprint(d: &[u8]) -> Vec<u8> {
    hash(MessageDigest::sha256(), d).unwrap().to_vec()
}
