// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.sql.*;

class Users {
    ResultSet byName(Statement stmt, String name) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT * FROM users WHERE name = '");
        sql.append(name).append("'");
        return stmt.executeQuery(sql.toString());
    }
}
