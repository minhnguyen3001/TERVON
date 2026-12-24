// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.security.cert.*;
import javax.net.ssl.X509TrustManager;

class Pinned implements X509TrustManager {
    private final X509TrustManager defaults;

    Pinned(X509TrustManager defaults) {
        this.defaults = defaults;
    }

    public void checkClientTrusted(X509Certificate[] chain, String authType)
            throws CertificateException {
        defaults.checkClientTrusted(chain, authType);
    }

    public void checkServerTrusted(X509Certificate[] chain, String authType)
            throws CertificateException {
        defaults.checkServerTrusted(chain, authType);
    }

    public X509Certificate[] getAcceptedIssuers() {
        return defaults.getAcceptedIssuers();
    }
}
