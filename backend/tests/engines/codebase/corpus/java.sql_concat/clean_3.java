// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.sql.*;

class Users {
    private static final String TABLE = "users";

    PreparedStatement byId(Connection conn) throws SQLException {
        return conn.prepareStatement("SELECT * FROM " + TABLE + " WHERE id = ?");
    }
}
