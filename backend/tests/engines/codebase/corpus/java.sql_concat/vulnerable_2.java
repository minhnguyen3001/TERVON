// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.sql.*;

class Orders {
    PreparedStatement byId(Connection conn, String id) throws SQLException {
        return conn.prepareStatement("SELECT * FROM orders WHERE id = " + id);
    }
}
