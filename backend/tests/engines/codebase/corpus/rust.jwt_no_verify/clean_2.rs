// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

fn claims(token: &str, key: &jsonwebtoken::DecodingKey) {
    let v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    let _ = jsonwebtoken::decode::<Claims>(token, key, &v);
}
