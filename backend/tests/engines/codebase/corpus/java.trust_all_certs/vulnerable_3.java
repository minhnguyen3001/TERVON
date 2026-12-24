// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import javax.net.ssl.*;

class Setup {
    static HostnameVerifier any() {
        return new HostnameVerifier() {
            public boolean verify(String host, SSLSession session) {
                return true;
            }
        };
    }
}
