// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.io.*;

class Store {
    void save(OutputStream out, Serializable o) throws IOException {
        new ObjectOutputStream(out).writeObject(o);
    }
}
