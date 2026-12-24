// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import javax.net.ssl.*;

class Logged implements HostnameVerifier {
    public boolean verify(String host, SSLSession session) {
        return HttpsURLConnection.getDefaultHostnameVerifier().verify(host, session);
    }
}
