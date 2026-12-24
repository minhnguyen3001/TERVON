// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.security.SecureRandom;

class Keys {
    byte[] key() throws Exception {
        byte[] out = new byte[32];
        SecureRandom.getInstanceStrong().nextBytes(out);
        return out;
    }
}
