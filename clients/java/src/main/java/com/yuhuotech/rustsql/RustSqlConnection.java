package com.yuhuotech.rustsql;

import java.io.BufferedOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.sql.Array;
import java.sql.Blob;
import java.sql.CallableStatement;
import java.sql.Clob;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.NClob;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLClientInfoException;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.SQLWarning;
import java.sql.SQLXML;
import java.sql.Savepoint;
import java.sql.Statement;
import java.sql.Struct;
import java.util.Collections;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * JDBC 4.3 {@link Connection} implementation for RustSQL, exposing extended RustSQL
 * features ({@link #serialize()}, {@link #backup(Path)}, {@link #getLastEngine()}) via {@code unwrap}.
 */
public final class RustSqlConnection implements Connection {
    private final String url;
    private final WireProtocol wire;
    private final Object txLock = new Object();
    private volatile boolean autoCommit = true;
    private volatile boolean inTx = false;
    private volatile boolean readOnly = false;
    private volatile int isolationLevel = Connection.TRANSACTION_SERIALIZABLE;
    private final AtomicInteger savepointSeq = new AtomicInteger(1);
    private final Properties clientInfo = new Properties();

    RustSqlConnection(String url, WireProtocol wire) {
        this.url = url;
        this.wire = wire;
    }

    WireProtocol wire() { return wire; }
    String url() { return url; }

    private void ensureOpen() throws SQLException {
        if (wire.isClosed()) {
            throw new SQLException("Connection is closed", "08003");
        }
    }

    void ensureTransactionIfNeeded(String sql) throws SQLException {
        synchronized (txLock) {
            if (!autoCommit && !inTx) {
                String trimmed = sql == null ? "" : sql.trim().toUpperCase(java.util.Locale.ROOT);
                if (!trimmed.startsWith("BEGIN") && !trimmed.startsWith("COMMIT")
                        && !trimmed.startsWith("END") && !trimmed.startsWith("ROLLBACK")) {
                    wire.query("BEGIN", null, (byte) 2);
                    inTx = true;
                }
            }
        }
    }

    void updateTxStateAfterSql(String sql) {
        if (sql == null) return;
        String trimmed = stripLeadingSqlComments(sql).toUpperCase(java.util.Locale.ROOT);
        synchronized (txLock) {
            if (trimmed.startsWith("BEGIN")) {
                inTx = true;
            } else if (trimmed.startsWith("COMMIT") || trimmed.startsWith("END")) {
                inTx = false;
            } else if (trimmed.startsWith("ROLLBACK") && !trimmed.startsWith("ROLLBACK TO")) {
                String rest = trimmed.substring("ROLLBACK".length()).trim();
                if (!rest.startsWith("TO")) {
                    inTx = false;
                }
            }
        }
    }

    private static String stripLeadingSqlComments(String sql) {
        int i = 0;
        int n = sql.length();
        while (i < n) {
            while (i < n && Character.isWhitespace(sql.charAt(i))) i++;
            if (i + 1 < n && sql.charAt(i) == '-' && sql.charAt(i + 1) == '-') {
                i += 2;
                while (i < n && sql.charAt(i) != '\n') i++;
            } else if (i + 1 < n && sql.charAt(i) == '/' && sql.charAt(i + 1) == '*') {
                i += 2;
                while (i + 1 < n && !(sql.charAt(i) == '*' && sql.charAt(i + 1) == '/')) i++;
                i = (i + 1 < n) ? i + 2 : n;
            } else {
                break;
            }
        }
        return sql.substring(i);
    }

    // --- Extended RustSQL-specific methods (accessible via conn.unwrap(RustSqlConnection.class)) ---

    public long getSessionId() { return wire.sessionId; }
    public String getLastEngine() { return wire.lastEngine; }
    public long getLastElapsedUs() { return wire.lastElapsedUs; }

    /**
     * Download a consistent SQLite binary snapshot of the remote database via online Backup API.
     */
    public byte[] serialize() throws SQLException {
        ensureOpen();
        return wire.dumpDatabase();
    }

    /**
     * Download a consistent remote SQLite snapshot and write it atomically to {@code destPath}.
     */
    public long backup(Path destPath) throws SQLException {
        ensureOpen();
        Path absDest = destPath.toAbsolutePath();
        Path parent = absDest.getParent();
        Path tmp = null;
        boolean moved = false;
        try {
            if (parent != null) Files.createDirectories(parent);
            tmp = Files.createTempFile(parent, ".rustsql-backup-", ".tmp");
            long written;
            try (FileOutputStream fos = new FileOutputStream(tmp.toFile());
                 BufferedOutputStream bos = new BufferedOutputStream(fos, 65536)) {
                written = wire.dumpDatabaseTo(bos);
                bos.flush();
                fos.getChannel().force(true);
            }
            try {
                Files.move(tmp, absDest, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, absDest, StandardCopyOption.REPLACE_EXISTING);
            }
            moved = true;
            return written;
        } catch (SQLException e) {
            throw e;
        } catch (IOException e) {
            throw new SQLException("Failed writing backup file: " + e.getMessage(), e);
        } finally {
            if (!moved && tmp != null) {
                try { Files.deleteIfExists(tmp); } catch (IOException ignored) {}
            }
        }
    }

    public void useDatabase(String database) throws SQLException {
        ensureOpen();
        wire.useDatabase(database);
    }

    // --- Standard JDBC 4.3 Connection methods ---

    @Override
    public Statement createStatement() throws SQLException {
        ensureOpen();
        return new RustSqlStatement(this);
    }

    @Override public Statement createStatement(int rsType, int rsConcurrency) throws SQLException { return createStatement(); }
    @Override public Statement createStatement(int rsType, int rsConcurrency, int rsHoldability) throws SQLException { return createStatement(); }

    @Override
    public PreparedStatement prepareStatement(String sql) throws SQLException {
        ensureOpen();
        return new RustSqlPreparedStatement(this, sql);
    }

    @Override public PreparedStatement prepareStatement(String sql, int rsType, int rsConcurrency) throws SQLException { return prepareStatement(sql); }
    @Override public PreparedStatement prepareStatement(String sql, int rsType, int rsConcurrency, int rsHoldability) throws SQLException { return prepareStatement(sql); }
    @Override public PreparedStatement prepareStatement(String sql, int autoGeneratedKeys) throws SQLException { return prepareStatement(sql); }
    @Override public PreparedStatement prepareStatement(String sql, int[] columnIndexes) throws SQLException { return prepareStatement(sql); }
    @Override public PreparedStatement prepareStatement(String sql, String[] columnNames) throws SQLException { return prepareStatement(sql); }

    @Override
    public CallableStatement prepareCall(String sql) throws SQLException {
        throw new SQLFeatureNotSupportedException("SQLite does not support stored procedures");
    }

    @Override public CallableStatement prepareCall(String sql, int t, int c) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public CallableStatement prepareCall(String sql, int t, int c, int h) throws SQLException { throw new SQLFeatureNotSupportedException(); }

    @Override
    public String nativeSQL(String sql) {
        return sql;
    }

    @Override
    public void setAutoCommit(boolean autoCommit) throws SQLException {
        ensureOpen();
        synchronized (txLock) {
            if (this.autoCommit == autoCommit) return;
            if (autoCommit && inTx) {
                wire.query("COMMIT", null, (byte) 2);
                inTx = false;
            }
            this.autoCommit = autoCommit;
        }
    }

    @Override
    public boolean getAutoCommit() throws SQLException {
        ensureOpen();
        return autoCommit;
    }

    @Override
    public void commit() throws SQLException {
        ensureOpen();
        synchronized (txLock) {
            if (autoCommit) {
                throw new SQLException("Cannot commit when autoCommit is enabled");
            }
            if (inTx) {
                wire.query("COMMIT", null, (byte) 2);
                inTx = false;
            }
        }
    }

    @Override
    public void rollback() throws SQLException {
        ensureOpen();
        synchronized (txLock) {
            if (autoCommit) {
                throw new SQLException("Cannot rollback when autoCommit is enabled");
            }
            if (inTx) {
                wire.query("ROLLBACK", null, (byte) 2);
                inTx = false;
            }
        }
    }

    @Override
    public Savepoint setSavepoint() throws SQLException {
        ensureOpen();
        synchronized (txLock) {
            if (autoCommit) throw new SQLException("Savepoints require autoCommit=false");
            ensureTransactionIfNeeded("SAVEPOINT");
            RustSqlSavepoint sp = new RustSqlSavepoint(savepointSeq.getAndIncrement());
            wire.query("SAVEPOINT \"" + sp.internalName() + "\"", null, (byte) 2);
            return sp;
        }
    }

    @Override
    public Savepoint setSavepoint(String name) throws SQLException {
        ensureOpen();
        synchronized (txLock) {
            if (autoCommit) throw new SQLException("Savepoints require autoCommit=false");
            if (name == null || name.isEmpty()) throw new SQLException("Savepoint name cannot be empty");
            ensureTransactionIfNeeded("SAVEPOINT");
            String escaped = name.replace("\"", "\"\"");
            wire.query("SAVEPOINT \"" + escaped + "\"", null, (byte) 2);
            return new RustSqlSavepoint(name);
        }
    }

    @Override
    public void rollback(Savepoint savepoint) throws SQLException {
        ensureOpen();
        synchronized (txLock) {
            if (!(savepoint instanceof RustSqlSavepoint)) {
                throw new SQLException("Foreign Savepoint instance");
            }
            String escaped = ((RustSqlSavepoint) savepoint).internalName().replace("\"", "\"\"");
            wire.query("ROLLBACK TO SAVEPOINT \"" + escaped + "\"", null, (byte) 2);
        }
    }

    @Override
    public void releaseSavepoint(Savepoint savepoint) throws SQLException {
        ensureOpen();
        synchronized (txLock) {
            if (!(savepoint instanceof RustSqlSavepoint)) {
                throw new SQLException("Foreign Savepoint instance");
            }
            String escaped = ((RustSqlSavepoint) savepoint).internalName().replace("\"", "\"\"");
            wire.query("RELEASE SAVEPOINT \"" + escaped + "\"", null, (byte) 2);
        }
    }

    @Override
    public void close() {
        wire.close();
    }

    @Override
    public boolean isClosed() {
        return wire.isClosed();
    }

    @Override
    public DatabaseMetaData getMetaData() throws SQLException {
        ensureOpen();
        return new RustSqlDatabaseMetaData(this);
    }

    @Override public void setReadOnly(boolean readOnly) throws SQLException { ensureOpen(); this.readOnly = readOnly; }
    @Override public boolean isReadOnly() throws SQLException { ensureOpen(); return readOnly; }

    @Override
    public void setCatalog(String catalog) throws SQLException {
        ensureOpen();
        if (catalog != null && !catalog.isEmpty() && !catalog.equals(wire.database)) {
            wire.useDatabase(catalog);
        }
    }

    @Override
    public String getCatalog() throws SQLException {
        ensureOpen();
        return wire.database;
    }

    @Override
    public void setTransactionIsolation(int level) throws SQLException {
        ensureOpen();
        this.isolationLevel = level;
    }

    @Override
    public int getTransactionIsolation() throws SQLException {
        ensureOpen();
        return isolationLevel;
    }

    @Override public SQLWarning getWarnings() { return null; }
    @Override public void clearWarnings() {}
    @Override public Map<String, Class<?>> getTypeMap() { return Collections.emptyMap(); }
    @Override public void setTypeMap(Map<String, Class<?>> map) {}
    @Override public void setHoldability(int holdability) {}
    @Override public int getHoldability() { return ResultSet.HOLD_CURSORS_OVER_COMMIT; }

    @Override
    public boolean isValid(int timeout) throws SQLException {
        if (timeout < 0) throw new SQLException("Timeout must be >= 0");
        if (wire.isClosed()) return false;
        try {
            wire.ping(timeout);
            return true;
        } catch (SQLException e) {
            return false;
        }
    }

    @Override public void setClientInfo(String name, String value) { if (value == null) clientInfo.remove(name); else clientInfo.setProperty(name, value); }
    @Override public void setClientInfo(Properties properties) { clientInfo.clear(); if (properties != null) clientInfo.putAll(properties); }
    @Override public String getClientInfo(String name) { return clientInfo.getProperty(name); }
    @Override public Properties getClientInfo() { Properties cp = new Properties(); cp.putAll(clientInfo); return cp; }

    @Override public void setSchema(String schema) {}
    @Override public String getSchema() { return null; }
    @Override public void abort(Executor executor) { wire.close(); }
    @Override
    public void setNetworkTimeout(Executor executor, int milliseconds) throws SQLException {
        ensureOpen();
        wire.setNetworkTimeout(milliseconds);
    }

    @Override
    public int getNetworkTimeout() throws SQLException {
        ensureOpen();
        return wire.getNetworkTimeout();
    }

    @Override public Clob createClob() throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public Blob createBlob() throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public NClob createNClob() throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public SQLXML createSQLXML() throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public Array createArrayOf(String typeName, Object[] elements) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public Struct createStruct(String typeName, Object[] attributes) throws SQLException { throw new SQLFeatureNotSupportedException(); }

    @Override
    public <T> T unwrap(Class<T> iface) throws SQLException {
        if (iface.isInstance(this)) return iface.cast(this);
        throw new SQLException("Cannot unwrap to " + iface.getName());
    }

    @Override
    public boolean isWrapperFor(Class<?> iface) {
        return iface.isInstance(this);
    }
}
