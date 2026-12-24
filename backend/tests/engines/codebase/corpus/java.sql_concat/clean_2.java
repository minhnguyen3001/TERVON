// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.sql.*;

class Users {
    ResultSet all(Statement stmt) throws SQLException {
        return stmt.executeQuery("SELECT id, name " + "FROM users ORDER BY id");
    }
}
