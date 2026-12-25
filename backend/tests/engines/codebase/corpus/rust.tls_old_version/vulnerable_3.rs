// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use openssl::ssl::{SslAcceptorBuilder, SslVersion};

fn cap(b: &mut SslAcceptorBuilder) {
    b.set_max_proto_version(Some(SslVersion::TLS1_1)).unwrap();
}
