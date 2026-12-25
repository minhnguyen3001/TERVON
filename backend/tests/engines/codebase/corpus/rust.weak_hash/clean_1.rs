// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use sha2::{Digest, Sha256};

fn etag(body: &[u8]) -> String {
    format!("{:x}", Sha256::digest(body))
}
