// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;

class Admin {
    HttpServer start(String host) throws Exception {
        return HttpServer.create(new InetSocketAddress(host, 9000), 0);
    }
}
