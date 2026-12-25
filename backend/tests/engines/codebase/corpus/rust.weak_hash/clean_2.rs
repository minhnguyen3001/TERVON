// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use sha2::{Digest, Sha512};

fn sign(data: &[u8]) -> Vec<u8> {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize().to_vec()
}
