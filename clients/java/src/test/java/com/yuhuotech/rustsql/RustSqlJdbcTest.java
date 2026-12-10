package com.yuhuotech.rustsql;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.Savepoint;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.LocalDateTime;
import java.util.Arrays;

/**
 * Exhaustive standalone end-to-end test suite for the RustSQL JDBC 4.3 Driver.
 */
public final class RustSqlJdbcTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FAILED: " + msg);
    }

    public static void main(String[] args) throws Exception {
        String dsn = System.getenv("RUSTSQL_TEST_DSN");
        if (dsn == null || dsn.isEmpty()) {
            System.out.println("RUSTSQL_TEST_DSN not set, skipping Java JDBC live tests.");
            return;
        }
        String jdbcUrl = dsn.startsWith("jdbc:") ? dsn : "jdbc:" + dsn;

        // 1. Auto-discovery via META-INF/services/java.sql.Driver
        try (Connection conn = DriverManager.getConnection(jdbcUrl)) {
            check(conn.isValid(5), "isValid(5) must succeed");
            check("default".equals(conn.getCatalog()), "catalog should be default");

            // 2. DDL + Statement batch + getGeneratedKeys()
            try (Statement st = conn.createStatement()) {
                st.execute("DROP TABLE IF EXISTS java_orders");
                st.execute("CREATE TABLE java_orders (" +
                        "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
                        "region TEXT NOT NULL, " +
                        "amount REAL NOT NULL, " +
                        "active INTEGER NOT NULL, " +
                        "payload BLOB, " +
                        "created_at TEXT)");

                int upd = st.executeUpdate(
                        "INSERT INTO java_orders (region, amount, active, payload, created_at) " +
                                "VALUES ('APAC', 100.5, 1, X'DEADBEEF', '2026-06-15 10:20:30')",
                        Statement.RETURN_GENERATED_KEYS
                );
                check(upd == 1, "expected 1 row inserted");
                try (ResultSet keys = st.getGeneratedKeys()) {
                    check(keys.next() && keys.getLong(1) == 1L, "expected generated key 1");
                }
            }

            // 3. PreparedStatement + executeBatch + ParameterMetaData + Transaction + Savepoint
            conn.setAutoCommit(false);
            try (PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO java_orders (region, amount, active, payload, created_at) VALUES (?, ?, ?, ?, ?)")) {
                check(ps.getParameterMetaData().getParameterCount() == 5, "expected 5 params");

                String[] regions = {"APAC", "EMEA", "NA"};
                for (int i = 0; i < 60; i++) {
                    ps.setString(1, regions[i % 3]);
                    ps.setBigDecimal(2, BigDecimal.valueOf((i + 1) * 1.5));
                    ps.setBoolean(3, i % 2 == 0);
                    ps.setBytes(4, new byte[]{1, 2, (byte) i});
                    ps.setTimestamp(5, Timestamp.valueOf("2026-06-15 12:00:00"));
                    ps.addBatch();
                }
                int[] counts = ps.executeBatch();
                check(counts.length == 60, "expected 60 batch updates");

                // Savepoint rollback inside transaction must not leak rows
                Savepoint sp = conn.setSavepoint("sp_abort");
                ps.setString(1, "GHOST");
                ps.setDouble(2, 9999.0);
                ps.setBoolean(3, false);
                ps.setNull(4, Types.BLOB);
                ps.setString(5, "2026-01-01 00:00:00");
                ps.executeUpdate();
                conn.rollback(sp);
                conn.releaseSavepoint(sp);
            }
            conn.commit();
            conn.setAutoCommit(true);

            // 4. SQLIntegrityConstraintViolationException (SQLState 23000)
            boolean caughtIntegrity = false;
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("INSERT INTO java_orders (id, region, amount, active) VALUES (1, 'DUP', 1.0, 1)");
            } catch (SQLIntegrityConstraintViolationException e) {
                caughtIntegrity = "23000".equals(e.getSQLState());
            }
            check(caughtIntegrity, "expected SQLIntegrityConstraintViolationException with SQLState 23000");

            // 5. ResultSet scroll + getters + ResultSetMetaData + Java Time getObject
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT id, region, amount, active, payload, created_at FROM java_orders WHERE id = ?")) {
                ps.setLong(1, 1L);
                try (ResultSet rs = ps.executeQuery()) {
                    ResultSetMetaData md = rs.getMetaData();
                    check(md.getColumnCount() == 6, "expected 6 columns");
                    check("INTEGER".equals(md.getColumnTypeName(1)), "col 1 type INTEGER");
                    check("TEXT".equals(md.getColumnTypeName(2)), "col 2 type TEXT");
                    check("REAL".equals(md.getColumnTypeName(3)), "col 3 type REAL");
                    check(rs.next(), "expected row 1");
                    check(rs.getLong("ID") == 1L, "case-insensitive column lookup");
                    check("APAC".equals(rs.getString("region")), "region APAC");
                    check(rs.getBoolean("active"), "active true");
                    check(Arrays.equals(rs.getBytes("payload"), new byte[]{(byte) 0xDE, (byte) 0xAD, (byte) 0xBE, (byte) 0xEF}), "blob bytes");
                    LocalDateTime ldt = rs.getObject("created_at", LocalDateTime.class);
                    check(ldt.getYear() == 2026 && ldt.getMonthValue() == 6, "LocalDateTime conversion");
                }
            }

            // 6. DatabaseMetaData introspection (getTables, getColumns, getPrimaryKeys)
            DatabaseMetaData dmd = conn.getMetaData();
            boolean foundTable = false;
            try (ResultSet tables = dmd.getTables(null, null, "java_%", new String[]{"TABLE"})) {
                while (tables.next()) {
                    if ("java_orders".equals(tables.getString("TABLE_NAME"))) foundTable = true;
                }
            }
            check(foundTable, "DatabaseMetaData.getTables must find java_orders");

            int colCount = 0;
            try (ResultSet cols = dmd.getColumns(null, null, "java_orders", "%")) {
                while (cols.next()) colCount++;
            }
            check(colCount == 6, "DatabaseMetaData.getColumns expected 6, got " + colCount);

            String pkCol = null;
            try (ResultSet pks = dmd.getPrimaryKeys(null, null, "java_orders")) {
                if (pks.next()) pkCol = pks.getString("COLUMN_NAME");
            }
            check("id".equals(pkCol), "DatabaseMetaData.getPrimaryKeys expected id, got " + pkCol);

            // 7. OLAP aggregation + unwrap(RustSqlConnection) + serialize() + backup()
            RustSqlConnection rsConn = conn.unwrap(RustSqlConnection.class);
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery(
                         "/*+ ENGINE(OLAP) */ SELECT region, COUNT(*) AS cnt FROM java_orders GROUP BY region ORDER BY region")) {
                check("OLAP".equals(rsConn.getLastEngine()), "expected OLAP engine, got " + rsConn.getLastEngine());
                check(rs.next() && "APAC".equals(rs.getString(1)) && rs.getLong(2) == 21L, "APAC count=21");
                check(rs.next() && "EMEA".equals(rs.getString(1)) && rs.getLong(2) == 20L, "EMEA count=20");
                check(rs.next() && "NA".equals(rs.getString(1)) && rs.getLong(2) == 20L, "NA count=20");
                check(!rs.next(), "must not see rolled-back savepoint GHOST row");
            }

            byte[] snapshot = rsConn.serialize();
            String header = new String(snapshot, 0, 16, StandardCharsets.ISO_8859_1);
            check("SQLite format 3\0".equals(header), "serialize() must produce valid SQLite header");

            Path backupFile = Files.createTempFile("rustsql_java_backup_", ".db");
            try {
                long written = rsConn.backup(backupFile);
                check(written == snapshot.length, "backup length matches serialize length");
            } finally {
                Files.deleteIfExists(backupFile);
            }
        }

        // 8. DataSource + Real CA-verified TLS test (if RUSTSQL_TEST_TLS_DSN is provided)
        String tlsDsn = System.getenv("RUSTSQL_TEST_TLS_DSN");
        String caPem = System.getenv("RUSTSQL_TEST_CA_PEM");
        if (tlsDsn != null && !tlsDsn.isEmpty()) {
            RustSqlDataSource ds = new RustSqlDataSource(tlsDsn);
            if (caPem != null && !caPem.isEmpty()) {
                ds.setCaPemPath(Path.of(caPem));
            }
            try (Connection tlsConn = ds.getConnection();
                 Statement st = tlsConn.createStatement();
                 ResultSet rs = st.executeQuery("SELECT 2026")) {
                check(rs.next() && rs.getInt(1) == 2026, "Java TLS query expected 2026");
            }
            System.out.println("Java JDBC TLS (CA-verified DataSource) PASSED!");
        }

        System.out.println("Exhaustive Java JDBC 4.3 suite PASSED!");
    }
}
