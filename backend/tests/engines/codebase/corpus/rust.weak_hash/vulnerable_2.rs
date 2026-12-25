// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use sha1::{Digest, Sha1};

fn sign(data: &[u8]) -> Vec<u8> {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize().to_vec()
}
