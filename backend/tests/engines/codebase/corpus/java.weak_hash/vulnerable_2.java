// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.security.MessageDigest;

class Signer {
    byte[] digest(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        return md.digest(data);
    }
}
