// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.sql.*;

class Users {
    ResultSet byName(Statement stmt, String name) throws SQLException {
        return stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }
}
