// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use jsonwebtoken::{Algorithm, Validation};

fn validation() -> Validation {
    let mut v = Validation::new(Algorithm::HS256);
    v.validate_exp = true;
    v
}
