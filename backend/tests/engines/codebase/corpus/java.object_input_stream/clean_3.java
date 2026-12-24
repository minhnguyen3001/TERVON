// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.io.*;

class Store {
    Object load(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.Order;!*"));
        return ois.readObject();
    }
}
