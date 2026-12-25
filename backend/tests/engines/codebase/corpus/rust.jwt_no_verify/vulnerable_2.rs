// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

fn claims(token: &str) {
    let _ = jsonwebtoken::dangerous_insecure_decode::<Claims>(token);
}
