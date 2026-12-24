// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import io.jsonwebtoken.Jwts;

class Tokens {
    Object read(String token) {
        return Jwts.parser().parseClaimsJwt(token).getBody();
    }
}
