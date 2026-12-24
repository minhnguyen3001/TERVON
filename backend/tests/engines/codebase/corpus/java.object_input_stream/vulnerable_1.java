// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.io.*;
import java.net.Socket;

class Receiver {
    Object receive(Socket socket) throws Exception {
        return new ObjectInputStream(socket.getInputStream()).readObject();
    }
}
