// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import java.sql.*;

class Cleanup {
    void remove(Statement stmt, String id) throws SQLException {
        stmt.execute(String.format("DELETE FROM items WHERE id = %s", id));
    }
}
