// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use tower_http::cors::{Any, CorsLayer};

fn cors() -> CorsLayer {
    CorsLayer::new().allow_origin(Any)
}
