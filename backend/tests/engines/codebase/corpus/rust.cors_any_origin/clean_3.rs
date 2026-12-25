// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use http::header::{HeaderMap, HeaderValue, ACCESS_CONTROL_ALLOW_ORIGIN};

fn add(h: &mut HeaderMap) {
    h.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("https://app.example"));
}
