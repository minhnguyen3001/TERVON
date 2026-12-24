// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.security.MessageDigest;

class Passwords {
    byte[] hash(byte[] password) throws Exception {
        return MessageDigest.getInstance("MD5").digest(password);
    }
}
