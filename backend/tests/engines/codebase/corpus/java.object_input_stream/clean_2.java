// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;

class Orders {
    private final ObjectMapper mapper = new ObjectMapper();

    Order read(InputStream in) throws Exception {
        return mapper.readValue(in, Order.class);
    }
}
