// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import javax.net.ssl.HttpsURLConnection;

class Setup {
    static void insecure() {
        HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true);
    }
}
