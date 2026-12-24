// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.util.Set;
import javax.net.ssl.HttpsURLConnection;

class Setup {
    static void restrict(HttpsURLConnection conn, Set<String> allowed) {
        conn.setHostnameVerifier((host, session) -> allowed.contains(host));
    }
}
