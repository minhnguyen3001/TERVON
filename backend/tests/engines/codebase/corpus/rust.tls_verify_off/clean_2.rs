// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

fn connector(strict: bool) -> native_tls::TlsConnector {
    native_tls::TlsConnector::builder().danger_accept_invalid_hostnames(!strict).build().unwrap()
}
