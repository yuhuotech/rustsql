package com.yuhuotech.rustsql;

import java.io.ByteArrayInputStream;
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
import java.sql.SQLException;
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
        // 0. Offline unit checks for DSN / percent-decoding / sqlLikeMatch / URL redaction
        WireProtocol.DsnConfig plusCfg = WireProtocol.parseDsn("jdbc:rustsql://alice:a+b%2Bc@127.0.0.1:6330/my%20db?tls=1&timeout_ms=2500", null);
        check("a+b+c".equals(plusCfg.password), "password '+' must not become space: " + plusCfg.password);
        check("my db".equals(plusCfg.database), "database percent-decode failed: " + plusCfg.database);
        check("require".equals(plusCfg.tlsMode), "tls=1 must map to require");
        check(plusCfg.timeoutMs == 2500, "timeout_ms expected 2500");

        WireProtocol.DsnConfig ipv6Cfg = WireProtocol.parseDsn("jdbc:rustsql://[::1]:6330/default", null);
        check("::1".equals(ipv6Cfg.host), "IPv6 host brackets must be stripped: " + ipv6Cfg.host);

        boolean rejectedBadTls = false;
        try {
            WireProtocol.parseDsn("jdbc:rustsql://127.0.0.1:6330/default?tls=bogus", null);
        } catch (SQLException e) {
            rejectedBadTls = true;
        }
        check(rejectedBadTls, "unknown tls mode must fail-fast");

        boolean rejectedZeroTimeout = false;
        try {
            WireProtocol.parseDsn("jdbc:rustsql://127.0.0.1:6330/default?timeout_ms=0", null);
        } catch (SQLException e) {
            rejectedZeroTimeout = true;
        }
        check(rejectedZeroTimeout, "timeout_ms=0 must fail-fast");

        check(!RustSqlDatabaseMetaData.sqlLikeMatch("abc", "[a-z]"), "sqlLikeMatch must escape regex metacharacters");
        check(RustSqlDatabaseMetaData.sqlLikeMatch("a[1]b", "a[1]%"), "sqlLikeMatch must match literal brackets");
        check(!WireProtocol.redactUrl("jdbc:rustsql://root:secret123@127.0.0.1:6330/default").contains("secret123"), "URL password must be redacted");
        // JAVA2-03: schemeless jdbc:rustsql: URL redaction & secret-free percent-decode error
        check(!WireProtocol.redactUrl("jdbc:rustsql:root:mysecret@127.0.0.1:6330/default").contains("mysecret"), "JAVA2-03 schemeless URL password must be redacted");
        try {
            WireProtocol.percentDecode("pw%ZZsecret");
            check(false, "JAVA2-03 invalid percent encoding must throw");
        } catch (SQLException e) {
            check(!e.getMessage().contains("pw%ZZsecret"), "JAVA2-03 percentDecode error must not leak password");
        }
        // JAVA2-06: port 0 & empty ca_pem rejected
        try {
            WireProtocol.parseDsn("jdbc:rustsql://127.0.0.1:0/default", null);
            check(false, "JAVA2-06 port 0 must fail");
        } catch (SQLException ignored) {}
        try {
            WireProtocol.parseDsn("jdbc:rustsql://127.0.0.1:6330/default?ca_pem=", null);
            check(false, "JAVA2-06 empty ca_pem must fail");
        } catch (SQLException ignored) {}

        // Multi-host failover DSN parsing (IPv4 + default port + IPv6)
        WireProtocol.DsnConfig mhCfg = WireProtocol.parseDsn(
                "jdbc:rustsql://alice:pw123@10.0.0.1:6330,10.0.0.2,[::1]:6332/analytics?timeout_ms=3000", null);
        check(mhCfg.endpoints.size() == 3, "expected 3 multi-host endpoints, got " + mhCfg.endpoints.size());
        check("10.0.0.1".equals(mhCfg.endpoints.get(0).host) && mhCfg.endpoints.get(0).port == 6330, "mh ep0 mismatch");
        check("10.0.0.2".equals(mhCfg.endpoints.get(1).host) && mhCfg.endpoints.get(1).port == 6330, "mh ep1 mismatch");
        check("::1".equals(mhCfg.endpoints.get(2).host) && mhCfg.endpoints.get(2).port == 6332, "mh ep2 mismatch");
        check("alice".equals(mhCfg.username) && "pw123".equals(mhCfg.password) && "analytics".equals(mhCfg.database), "mh creds mismatch");
        try {
            WireProtocol.parseDsn("jdbc:rustsql://alice:topsecret@10.0.0.1:6330,,10.0.0.2:6330/default", null);
            check(false, "empty multi-host endpoint must fail");
        } catch (SQLException e) {
            check(!e.getMessage().contains("topsecret"), "multi-host DSN error must redact password");
        }

        String dsn = System.getenv("RUSTSQL_TEST_DSN");
        // 0b. Offline tls=prefer fatal-alert downgrade protection check
        try (java.net.ServerSocket alertSrv = new java.net.ServerSocket(0, 4, java.net.InetAddress.getByName("127.0.0.1"))) {
            java.util.concurrent.atomic.AtomicInteger alertAccepts = new java.util.concurrent.atomic.AtomicInteger(0);
            int alertPort = alertSrv.getLocalPort();
            Thread srvThread = new Thread(() -> {
                while (!alertSrv.isClosed()) {
                    try (java.net.Socket s = alertSrv.accept()) {
                        alertAccepts.incrementAndGet();
                        byte[] peek = new byte[5];
                        int ignored = s.getInputStream().read(peek);
                        s.getOutputStream().write(new byte[]{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28});
                        s.getOutputStream().flush();
                    } catch (Exception ignored) {
                        break;
                    }
                }
            });
            srvThread.setDaemon(true);
            srvThread.start();
            boolean alertFailed = false;
            try {
                WireProtocol.connect(
                        WireProtocol.parseDsn(
                                "jdbc:rustsql://root:root@127.0.0.1:" + alertPort + "/default?tls=prefer&timeout_ms=1000",
                                null),
                        null);
            } catch (SQLException expected) {
                alertFailed = true;
            }
            Thread.sleep(60);
            check(alertFailed, "Java tls=prefer must fail on TLS fatal alert");
            check(alertAccepts.get() == 1,
                    "Java tls=prefer must NOT downgrade to plaintext after TLS fatal alert, accepts=" + alertAccepts.get());
        }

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

            // 7b. Regression checks: setAsciiStream as TEXT, negative generated key, ResultSet SQLException, metadata URL redaction
            try (PreparedStatement ps = conn.prepareStatement("SELECT typeof(?), ?")) {
                ps.setAsciiStream(1, new ByteArrayInputStream("hello-ascii".getBytes(StandardCharsets.US_ASCII)));
                ps.setAsciiStream(2, new ByteArrayInputStream("hello-ascii".getBytes(StandardCharsets.US_ASCII)));
                try (ResultSet rs = ps.executeQuery()) {
                    check(rs.next() && "text".equals(rs.getString(1)) && "hello-ascii".equals(rs.getString(2)),
                            "setAsciiStream must bind as TEXT, not BLOB");
                }
            }
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("INSERT INTO java_orders (id, region, amount, active) VALUES (-5, 'NEG', 1.0, 1)");
                try (ResultSet keys = st.getGeneratedKeys()) {
                    check(keys.next() && keys.getLong(1) == -5L, "getGeneratedKeys must support negative rowid");
                }
            }
            boolean caughtBadNum = false;
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery("SELECT 'not-a-number'")) {
                check(rs.next(), "expected row");
                try {
                    rs.getLong(1);
                } catch (SQLException e) {
                    caughtBadNum = true;
                }
            }
            check(caughtBadNum, "ResultSet.getLong on non-numeric string must throw SQLException");
            check(!dmd.supportsNamedParameters(), "supportsNamedParameters must be false");
            WireProtocol.DsnConfig liveCfg = WireProtocol.parseDsn(jdbcUrl, null);
            if (!liveCfg.password.isEmpty()) {
                check(dmd.getURL().contains(":***@") && !dmd.getURL().contains(":" + liveCfg.password + "@"),
                        "DatabaseMetaData.getURL must redact password, got: " + dmd.getURL());
            }

            // 7c. Round 2 JDBC regressions (JAVA2-02, JAVA2-04, JAVA2-05, JAVA2-06)
            // JAVA2-02: lossless BigDecimal > 2^53 and high-precision decimal
            BigDecimal bigIntBd = new BigDecimal("9007199254740993");
            BigDecimal hiPrecBd = new BigDecimal("12345678901234567890.123456789");
            try (PreparedStatement ps = conn.prepareStatement("SELECT ?, ?")) {
                ps.setBigDecimal(1, bigIntBd);
                ps.setBigDecimal(2, hiPrecBd);
                try (ResultSet rs = ps.executeQuery()) {
                    check(rs.next(), "expected BigDecimal row");
                    check(rs.getBigDecimal(1).compareTo(bigIntBd) == 0, "JAVA2-02 bigIntBd precision lost");
                    check(rs.getBigDecimal(2).compareTo(hiPrecBd) == 0, "JAVA2-02 hiPrecBd precision lost");
                }
                // JAVA2-04: clearParameters & parameter index bounds
                ps.clearParameters();
                boolean caughtOob = false;
                try { ps.setInt(3, 1); } catch (SQLException e) { caughtOob = true; }
                check(caughtOob, "JAVA2-04 out-of-bounds parameter index must throw");
                // JAVA2-05: PreparedStatement SQL-taking methods must throw
                boolean caughtPsSql = false;
                try { ps.executeQuery("SELECT 1"); } catch (SQLException e) { caughtPsSql = true; }
                check(caughtPsSql, "JAVA2-05 PreparedStatement.executeQuery(String) must throw");
                // JAVA2-04: negative stream length rejected
                boolean caughtNegLen = false;
                try { ps.setBinaryStream(1, new ByteArrayInputStream(new byte[]{1}), -1); } catch (SQLException e) { caughtNegLen = true; }
                check(caughtNegLen, "JAVA2-04 negative stream length must throw");
            }
            // JAVA2-04: DatabaseMetaData ESCAPE '\' for underscore & empty "" pattern
            try (ResultSet rs = dmd.getTables(null, null, "java\\_orders", new String[]{"TABLE"})) {
                check(rs.next() && "java_orders".equals(rs.getString("TABLE_NAME")), "JAVA2-04 ESCAPE '\\' must find java_orders");
            }
            try (ResultSet rs = dmd.getTables(null, null, "", new String[]{"TABLE"})) {
                check(!rs.next(), "JAVA2-04 empty tableNamePattern must return 0 rows");
            }
            // JAVA2-05 & JAVA2-06: ResultSet boolean(0.5), int overflow, offset timestamp, RSMD bounds
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery("SELECT 0.5, 3000000000, '2026-06-15T12:00:00+08:00'")) {
                check(rs.next(), "expected row");
                check(rs.getBoolean(1), "JAVA2-05 getBoolean(0.5) must be true");
                boolean caughtIntOv = false;
                try { rs.getInt(2); } catch (SQLException e) { caughtIntOv = "22003".equals(e.getSQLState()); }
                check(caughtIntOv, "JAVA2-05 getInt overflow must throw SQLState 22003");
                Timestamp tsUtc = rs.getTimestamp(3);
                check(tsUtc.toInstant().equals(java.time.Instant.parse("2026-06-15T04:00:00Z")),
                        "JAVA2-05 offset timestamp must preserve UTC instant, got " + tsUtc.toInstant());
                boolean caughtMdOob = false;
                try { rs.getMetaData().isNullable(99); } catch (SQLException e) { caughtMdOob = true; }
                check(caughtMdOob, "JAVA2-06 RSMD out-of-bounds must throw");
                boolean caughtNullType = false;
                try { rs.getObject(1, (Class<String>) null); } catch (SQLException e) { caughtNullType = true; }
                check(caughtNullType, "JAVA2-05 getObject(1, null) must throw SQLException");
            }
            // JAVA2-05: setTransactionIsolation validation & savepoint autoCommit check
            boolean caughtBadIso = false;
            try { conn.setTransactionIsolation(9999); } catch (SQLException e) { caughtBadIso = true; }
            check(caughtBadIso, "JAVA2-05 invalid isolation level must throw");
            check(conn.getHoldability() == ResultSet.CLOSE_CURSORS_AT_COMMIT &&
                    dmd.getResultSetHoldability() == ResultSet.CLOSE_CURSORS_AT_COMMIT,
                    "JAVA2-06 holdability must be consistent");
            // FIX-05: strict CREATE [TEMP] TRIGGER splitter must not swallow statements on identifier collisions
            check(RustSqlConnection.splitSqlStatements("SELECT create, trigger, begin FROM t; BEGIN").size() == 2,
                    "FIX-05 loose CREATE/TRIGGER/BEGIN must split into 2 statements");
            check(RustSqlConnection.splitSqlStatements("SELECT 1; -- trailing comment").size() == 1,
                    "FIX-05 trailing comment-only segment must be ignored");
            // FIX-06a: redactUrl handles leading whitespace & query ://, underscore hostname, implicit ca_pem TLS
            String r1 = DsnParser.redactUrl("  jdbc:rustsql:root:s3cr3t@host:6330/db");
            check(!r1.contains("s3cr3t") && r1.contains("root:***@host:6330/db"), "FIX-06a redactUrl trimmed: " + r1);
            String r2 = DsnParser.redactUrl("jdbc:rustsql:root:s3cr3t@host:6330/db?ca_pem=file:///tmp/ca.pem");
            check(!r2.contains("s3cr3t") && r2.contains("root:***@host:6330/db"), "FIX-06a redactUrl with file://: " + r2);
            WireProtocol.DsnConfig underCfg = DsnParser.parseDsn("jdbc:rustsql://u:p@rustsql_primary:6331/mydb?ca_pem=/tmp/ca.pem", null);
            check("rustsql_primary".equals(underCfg.host) && underCfg.port == 6331 && "require".equals(underCfg.tlsMode),
                    "FIX-06a underscore host & implicit tls=require failed");
            WireProtocol.DsnConfig offCfg = DsnParser.parseDsn("jdbc:rustsql://u:p@rustsql_primary:6331/mydb?tls=off&ca_pem=/tmp/ca.pem", null);
            check("off".equals(offCfg.tlsMode), "FIX-06a explicit tls=off must be respected");
            // FIX-09: rollback() recovers cleanly after SQLite ON CONFLICT ROLLBACK auto-rollback
            conn.setAutoCommit(false);
            try (Statement st = conn.createStatement()) {
                st.executeUpdate("CREATE TABLE IF NOT EXISTS java_ar_t (id INTEGER PRIMARY KEY)");
                st.executeUpdate("DELETE FROM java_ar_t");
                st.executeUpdate("INSERT INTO java_ar_t VALUES (1)");
            }
            conn.commit();
            try (Statement st = conn.createStatement()) {
                boolean caughtAr = false;
                try {
                    st.executeUpdate("INSERT OR ROLLBACK INTO java_ar_t VALUES (1)");
                } catch (SQLException e) {
                    caughtAr = true;
                }
                check(caughtAr, "FIX-09 expected PK conflict on INSERT OR ROLLBACK");
            }
            // Must NOT throw "no transaction is active" and must leave connection usable
            conn.rollback();
            // Failed multi-statement BEGIN + invalid stmt must track inTx so rollback cleans up server tx
            try (Statement st = conn.createStatement()) {
                boolean caughtMultiFail = false;
                try {
                    st.execute("BEGIN; INSERT INTO no_such_table_xyz VALUES (1)");
                } catch (SQLException e) {
                    caughtMultiFail = true;
                }
                check(caughtMultiFail, "expected multi-statement failure");
            }
            conn.rollback();
            conn.setAutoCommit(true);

            // FIX-13: OOM-safe getLong on huge exponents, LocalTime/Time precision,
            //         setBytes defensive clone, BigInteger, null SQL, batch generated keys, metadata indexes/FKs
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery(
                         "SELECT '1e999999999', '1e-999999999', '12:34:56.789', '2026-06-15 12:30'")) {
                check(rs.next(), "FIX-13 expected row");
                boolean caughtHugeExp = false;
                try {
                    rs.getLong(1);
                } catch (SQLException e) {
                    caughtHugeExp = "22003".equals(e.getSQLState());
                }
                check(caughtHugeExp, "FIX-13 getLong('1e999999999') must throw SQLState 22003 without OOM");
                check(rs.getLong(2) == 0L, "FIX-13 getLong('1e-999999999') must truncate to 0 without OOM");
                java.time.LocalTime lt = rs.getObject(3, java.time.LocalTime.class);
                check(lt.getNano() == 789_000_000, "FIX-13 LocalTime must preserve sub-second nanos, got " + lt);
                java.sql.Time tSub = rs.getTime(3);
                check(tSub.getTime() % 1000 == 789 || Math.floorMod(tSub.getTime(), 1000) == 789,
                        "FIX-13 getTime must preserve milliseconds, got " + tSub.getTime());
                java.sql.Time tNoSec = rs.getTime(4);
                check(tNoSec.toLocalTime().equals(java.time.LocalTime.of(12, 30)),
                        "FIX-13 getTime must parse YYYY-MM-DD HH:mm without seconds");
            }

            // FIX-13: null SQL throws SQLException (not NullPointerException)
            boolean caughtNullPrep = false;
            try { conn.prepareStatement(null); } catch (SQLException e) { caughtNullPrep = true; }
            check(caughtNullPrep, "FIX-13 prepareStatement(null) must throw SQLException");

            // FIX-13: BigInteger lossless binding & setBytes defensive copy across batch + all batch generated keys
            try (Statement st = conn.createStatement()) {
                st.execute("CREATE TABLE IF NOT EXISTS java_fix13_parent (id INTEGER PRIMARY KEY)");
                st.execute("CREATE TABLE IF NOT EXISTS java_fix13_child ("
                        + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                        + "parent_id INTEGER REFERENCES java_fix13_parent(id), "
                        + "payload BLOB, big_val INTEGER)");
                st.execute("CREATE INDEX IF NOT EXISTS idx_fix13_child_parent ON java_fix13_child(parent_id)");
                st.execute("DELETE FROM java_fix13_child");
                st.execute("DELETE FROM java_fix13_parent");
                st.execute("INSERT INTO java_fix13_parent VALUES (1)");
            }
            byte[] mutableBuf = new byte[]{0x01, 0x02};
            try (PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO java_fix13_child (parent_id, payload, big_val) VALUES (?, ?, ?)")) {
                ps.setInt(1, 1);
                ps.setBytes(2, mutableBuf);
                ps.setObject(3, java.math.BigInteger.valueOf(9007199254740993L));
                ps.addBatch();
                mutableBuf[0] = 0x7F; // mutate caller array after addBatch
                ps.setInt(1, 1);
                ps.setBytes(2, mutableBuf);
                ps.setObject(3, java.math.BigInteger.valueOf(9007199254740994L));
                ps.addBatch();
                int[] bc = ps.executeBatch();
                check(bc.length == 2 && bc[0] == 1 && bc[1] == 1, "FIX-13 batch counts");
                java.util.List<Long> batchKeys = new java.util.ArrayList<>();
                try (ResultSet gk = ps.getGeneratedKeys()) {
                    while (gk.next()) batchKeys.add(gk.getLong(1));
                }
                check(batchKeys.size() == 2 && batchKeys.get(0) < batchKeys.get(1),
                        "FIX-13 executeBatch getGeneratedKeys must return all generated keys, got " + batchKeys);
            }
            try (Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery(
                         "SELECT payload, typeof(big_val), big_val FROM java_fix13_child ORDER BY id")) {
                check(rs.next(), "FIX-13 row 1");
                check(rs.getBytes(1)[0] == 0x01, "FIX-13 setBytes must defensively clone input array");
                check("integer".equals(rs.getString(2)) && rs.getLong(3) == 9007199254740993L,
                        "FIX-13 BigInteger within int64 must bind as INTEGER");
                check(rs.next(), "FIX-13 row 2");
                check(rs.getBytes(1)[0] == 0x7F, "FIX-13 row 2 mutated bytes");
                check("integer".equals(rs.getString(2)) && rs.getLong(3) == 9007199254740994L,
                        "FIX-13 row 2 BigInteger");
            }
            // FIX-13: DatabaseMetaData.getIndexInfo and getImportedKeys return live metadata
            boolean foundIdx = false;
            try (ResultSet idxRs = dmd.getIndexInfo(null, null, "java_fix13_child", false, false)) {
                while (idxRs.next()) {
                    if ("idx_fix13_child_parent".equals(idxRs.getString("INDEX_NAME"))
                            && "parent_id".equals(idxRs.getString("COLUMN_NAME"))) {
                        foundIdx = true;
                    }
                }
            }
            check(foundIdx, "FIX-13 getIndexInfo must discover idx_fix13_child_parent");
            boolean foundFk = false;
            try (ResultSet fkRs = dmd.getImportedKeys(null, null, "java_fix13_child")) {
                while (fkRs.next()) {
                    if ("java_fix13_parent".equals(fkRs.getString("PKTABLE_NAME"))
                            && "parent_id".equals(fkRs.getString("FKCOLUMN_NAME"))) {
                        foundFk = true;
                    }
                }
            }
            check(foundFk, "FIX-13 getImportedKeys must discover FK to java_fix13_parent");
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
