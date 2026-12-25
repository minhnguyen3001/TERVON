// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

fn build() -> native_tls::TlsConnector {
    native_tls::TlsConnector::builder()
        .min_protocol_version(Some(native_tls::Protocol::Tlsv10))
        .build()
        .unwrap()
}
