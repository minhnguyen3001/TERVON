// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use jsonwebtoken::dangerous_insecure_decode;

fn claims(token: &str) {
    let _ = dangerous_insecure_decode::<Claims>(token);
}
