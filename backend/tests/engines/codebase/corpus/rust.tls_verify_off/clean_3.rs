// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use openssl::ssl::{SslAcceptor, SslMethod, SslVerifyMode};

fn acceptor() -> SslAcceptor {
    let mut b = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
    b.set_verify(SslVerifyMode::NONE);
    b.build()
}
