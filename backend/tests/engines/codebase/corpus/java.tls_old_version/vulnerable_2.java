// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import javax.net.ssl.SSLSocket;

class Tls {
    void limit(SSLSocket socket) {
        socket.setEnabledProtocols(new String[] {"TLSv1.1", "TLSv1.2"});
    }
}
