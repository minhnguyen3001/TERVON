// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.security.SecureRandom;

class Tokens {
    private final SecureRandom random = new SecureRandom();

    String next() {
        return Long.toHexString(random.nextLong());
    }
}
