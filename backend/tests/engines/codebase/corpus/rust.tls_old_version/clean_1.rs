// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use openssl::ssl::{SslConnector, SslMethod, SslVersion};

fn build() {
    let mut b = SslConnector::builder(SslMethod::tls()).unwrap();
    b.set_min_proto_version(Some(SslVersion::TLS1_2)).unwrap();
}
