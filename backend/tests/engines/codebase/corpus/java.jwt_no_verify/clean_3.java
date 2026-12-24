// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;

class Tokens {
    String make(String user, String secret) {
        return JWT.create().withSubject(user).sign(Algorithm.HMAC256(secret));
    }
}
