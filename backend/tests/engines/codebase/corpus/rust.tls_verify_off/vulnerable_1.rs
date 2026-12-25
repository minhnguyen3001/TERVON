// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
}
