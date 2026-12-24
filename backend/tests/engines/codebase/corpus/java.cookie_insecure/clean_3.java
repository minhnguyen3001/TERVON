// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import org.springframework.http.ResponseCookie;

class Login {
    ResponseCookie session(String id) {
        return ResponseCookie.from("sid", id).httpOnly(true).secure(true).build();
    }
}
