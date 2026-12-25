// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use openssl::ssl::SslAcceptorBuilder;

fn cap(b: &mut SslAcceptorBuilder) {
    b.set_max_proto_version(None).unwrap();
}
