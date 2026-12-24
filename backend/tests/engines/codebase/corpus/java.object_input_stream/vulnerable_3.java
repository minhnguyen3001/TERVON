// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.io.*;
import javax.servlet.http.HttpServletRequest;

class Upload {
    Object read(HttpServletRequest request) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(request.getInputStream());
        return ois.readObject();
    }
}
