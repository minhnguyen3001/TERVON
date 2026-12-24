// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import io.jsonwebtoken.Jwts;

class Tokens {
    Object read(String token, byte[] key) {
        return Jwts.parser().setSigningKey(key).parseClaimsJws(token).getBody();
    }
}
