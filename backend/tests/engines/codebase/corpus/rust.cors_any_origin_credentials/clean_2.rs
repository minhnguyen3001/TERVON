// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use tower_http::cors::{AllowOrigin, CorsLayer};

fn cors(o: http::HeaderValue) -> CorsLayer {
    CorsLayer::new().allow_origin(AllowOrigin::exact(o)).allow_credentials(true)
}
