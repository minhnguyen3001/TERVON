// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import javax.servlet.http.Cookie;

class Login {
    Cookie session(String id) {
        Cookie c = new Cookie("sid", id);
        c.setHttpOnly(true);
        return c;
    }
}
