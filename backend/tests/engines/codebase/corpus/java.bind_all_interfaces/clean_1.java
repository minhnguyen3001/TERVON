// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.net.InetSocketAddress;
import java.nio.channels.ServerSocketChannel;

class Server {
    void open(int port) throws Exception {
        ServerSocketChannel.open().bind(new InetSocketAddress("127.0.0.1", port));
    }
}
