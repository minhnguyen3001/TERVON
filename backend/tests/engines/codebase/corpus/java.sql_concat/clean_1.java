// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.sql.*;

class Users {
    ResultSet byName(Connection conn, String name) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, name);
        return ps.executeQuery();
    }
}
