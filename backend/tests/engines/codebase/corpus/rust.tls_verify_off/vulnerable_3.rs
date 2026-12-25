// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

fn connector() -> SslConnector {
    let mut b = SslConnector::builder(SslMethod::tls()).unwrap();
    b.set_verify(SslVerifyMode::NONE);
    b.build()
}
