// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

use cookie::Cookie;

fn session(v: String) -> Cookie<'static> {
    Cookie::build(("sid", v)).path("/").secure(true).http_only(true).build()
}
