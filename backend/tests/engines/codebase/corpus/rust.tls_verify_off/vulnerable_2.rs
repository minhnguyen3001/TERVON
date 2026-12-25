// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

fn connector() -> native_tls::TlsConnector {
    native_tls::TlsConnector::builder().danger_accept_invalid_hostnames(true).build().unwrap()
}
