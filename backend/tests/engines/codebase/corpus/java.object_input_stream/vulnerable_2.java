// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.io.*;

class Store {
    Object load(File f) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new FileInputStream(f))) {
            return in.readObject();
        }
    }
}
