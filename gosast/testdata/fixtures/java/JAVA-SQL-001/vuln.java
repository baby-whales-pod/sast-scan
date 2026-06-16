import java.sql.*;

public class VulnerableQuery {
    // VULN: string concatenation in executeQuery — SQL injection
    public static ResultSet query(Connection conn, String userId) throws SQLException {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT * FROM users WHERE id = '" + userId + "'");
    }
}
