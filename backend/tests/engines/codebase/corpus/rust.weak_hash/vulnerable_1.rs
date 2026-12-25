// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

fn etag(body: &[u8]) -> String {
    let digest = md5::compute(body);
    format!("{:x}", digest)
}
