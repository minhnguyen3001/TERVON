// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use jsonwebtoken::{Algorithm, Validation};

fn validation() -> Validation {
    let mut v = Validation::new(Algorithm::HS256);
    v.insecure_disable_signature_validation();
    v
}
