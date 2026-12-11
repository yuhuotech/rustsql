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
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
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
    private boolean explicitTx = false;
    private final List<String> savepoints = new ArrayList<>();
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
                List<String> toks = leadingSqlTokens(sql == null ? "" : sql, 1);
                String first = toks.isEmpty() ? "" : toks.get(0);
                if (!"BEGIN".equals(first) && !"COMMIT".equals(first)
                        && !"END".equals(first) && !"ROLLBACK".equals(first)) {
                    wire.query("BEGIN", null, (byte) 2);
                    inTx = true;
                    explicitTx = true;
                }
            }
        }
    }

    private void releaseSavepointNameLocked(String name) {
        String lower = name == null ? "" : name.toLowerCase(Locale.ROOT);
        int pos = -1;
        for (int i = savepoints.size() - 1; i >= 0; i--) {
            if (savepoints.get(i).equals(lower)) {
                pos = i;
                break;
            }
        }
        if (pos >= 0) {
            savepoints.subList(pos, savepoints.size()).clear();
        } else if (!savepoints.isEmpty()) {
            savepoints.remove(savepoints.size() - 1);
        }
        if (!explicitTx && savepoints.isEmpty()) {
            inTx = false;
        }
    }

    private void rollbackToSavepointNameLocked(String name) {
        String lower = name == null ? "" : name.toLowerCase(Locale.ROOT);
        for (int i = savepoints.size() - 1; i >= 0; i--) {
            if (savepoints.get(i).equals(lower)) {
                savepoints.subList(i + 1, savepoints.size()).clear();
                return;
            }
        }
    }

    private static List<String> lexStmtHeadTokens(String sql, int maxTokens) {
        List<String> out = new ArrayList<>(maxTokens);
        int i = 0;
        int n = sql.length();
        while (i < n && out.size() < maxTokens) {
            char ch = sql.charAt(i);
            if (Character.isWhitespace(ch)) {
                i++;
            } else if (ch == '-' && i + 1 < n && sql.charAt(i + 1) == '-') {
                i += 2;
                while (i < n && sql.charAt(i) != '\n') i++;
            } else if (ch == '/' && i + 1 < n && sql.charAt(i + 1) == '*') {
                i += 2;
                while (i + 1 < n && !(sql.charAt(i) == '*' && sql.charAt(i + 1) == '/')) i++;
                i = (i + 1 < n) ? i + 2 : n;
            } else if (ch == '"' || ch == '`' || ch == '\'') {
                char q = ch;
                i++;
                StringBuilder sb = new StringBuilder();
                while (i < n) {
                    if (sql.charAt(i) == q) {
                        if (i + 1 < n && sql.charAt(i + 1) == q) {
                            sb.append(q);
                            i += 2;
                            continue;
                        }
                        i++;
                        break;
                    }
                    sb.append(sql.charAt(i++));
                }
                out.add(sb.toString());
            } else if (ch == '[') {
                int end = sql.indexOf(']', i + 1);
                if (end < 0) {
                    out.add(sql.substring(i + 1));
                    i = n;
                } else {
                    out.add(sql.substring(i + 1, end));
                    i = end + 1;
                }
            } else if (Character.isLetter(ch) || ch == '_') {
                int start = i++;
                while (i < n && (Character.isLetterOrDigit(sql.charAt(i)) || sql.charAt(i) == '_')) i++;
                out.add(sql.substring(start, i));
            } else {
                break;
            }
        }
        return out;
    }

    void markTxIfFailedMultiStmt(String sql) {
        if (sql == null) return;
        List<String> stmts = splitSqlStatements(sql);
        if (stmts.size() <= 1) return;
        synchronized (txLock) {
            for (String stmt : stmts) {
                List<String> toks = leadingSqlTokens(stmt, 1);
                if (toks.isEmpty()) continue;
                if ("BEGIN".equals(toks.get(0))) {
                    inTx = true;
                    explicitTx = true;
                } else if ("SAVEPOINT".equals(toks.get(0))) {
                    inTx = true;
                }
            }
        }
    }

    void updateTxStateAfterSql(String sql) {
        if (sql == null) return;
        List<String> stmts = splitSqlStatements(sql);
        synchronized (txLock) {
            for (String stmt : stmts) {
                List<String> toks = lexStmtHeadTokens(stmt, 5);
                if (toks.isEmpty()) continue;
                String kw = toks.get(0).toUpperCase(Locale.ROOT);
                if ("BEGIN".equals(kw)) {
                    inTx = true;
                    explicitTx = true;
                } else if ("SAVEPOINT".equals(kw)) {
                    inTx = true;
                    savepoints.add((toks.size() >= 2 ? toks.get(1) : "").toLowerCase(Locale.ROOT));
                } else if ("RELEASE".equals(kw)) {
                    String name = (toks.size() >= 3 && "SAVEPOINT".equalsIgnoreCase(toks.get(1)))
                            ? toks.get(2)
                            : (toks.size() >= 2 ? toks.get(1) : "");
                    releaseSavepointNameLocked(name);
                } else if ("COMMIT".equals(kw) || "END".equals(kw)) {
                    inTx = false;
                    explicitTx = false;
                    savepoints.clear();
                } else if ("ROLLBACK".equals(kw)) {
                    int idx = 1;
                    if (idx < toks.size() && "TRANSACTION".equalsIgnoreCase(toks.get(idx))) idx++;
                    if (idx < toks.size() && "TO".equalsIgnoreCase(toks.get(idx))) {
                        idx++;
                        if (idx < toks.size() && "SAVEPOINT".equalsIgnoreCase(toks.get(idx))) idx++;
                        if (idx < toks.size()) {
                            rollbackToSavepointNameLocked(toks.get(idx));
                        }
                    } else {
                        inTx = false;
                        explicitTx = false;
                        savepoints.clear();
                    }
                }
            }
        }
    }

    private static List<String> leadingSqlTokens(String sql, int maxTokens) {
        List<String> out = new ArrayList<>(maxTokens);
        int i = 0;
        int n = sql.length();
        while (i < n && out.size() < maxTokens) {
            char ch = sql.charAt(i);
            if (Character.isWhitespace(ch)) {
                i++;
            } else if (ch == '-' && i + 1 < n && sql.charAt(i + 1) == '-') {
                i += 2;
                while (i < n && sql.charAt(i) != '\n') i++;
            } else if (ch == '/' && i + 1 < n && sql.charAt(i + 1) == '*') {
                i += 2;
                while (i + 1 < n && !(sql.charAt(i) == '*' && sql.charAt(i + 1) == '/')) i++;
                i = (i + 1 < n) ? i + 2 : n;
            } else if (Character.isLetter(ch) || ch == '_') {
                int start = i++;
                while (i < n && (Character.isLetterOrDigit(sql.charAt(i)) || sql.charAt(i) == '_')) i++;
                out.add(sql.substring(start, i).toUpperCase(Locale.ROOT));
            } else {
                break;
            }
        }
        return out;
    }

    private static boolean isTriggerHeader(List<String> words) {
        if (words.size() >= 2 && "CREATE".equals(words.get(0)) && "TRIGGER".equals(words.get(1))) {
            return true;
        }
        return words.size() >= 3
                && "CREATE".equals(words.get(0))
                && ("TEMP".equals(words.get(1)) || "TEMPORARY".equals(words.get(1)))
                && "TRIGGER".equals(words.get(2));
    }

    private static String stripLeadingComments(String sql) {
        int n = sql.length();
        int i = 0;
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

    static List<String> splitSqlStatements(String sql) {
        List<String> out = new ArrayList<>();
        int n = sql.length();
        int start = 0;
        boolean inSq = false, inDq = false, inBt = false, inBr = false, inLine = false, inBlock = false;
        List<String> stmtWords = new ArrayList<>(4);
        boolean isTriggerStmt = false, inTriggerBody = false;
        int caseDepth = 0;
        for (int i = 0; i < n; i++) {
            char ch = sql.charAt(i);
            if (inLine) { if (ch == '\n') inLine = false; continue; }
            if (inBlock) { if (ch == '*' && i + 1 < n && sql.charAt(i + 1) == '/') { inBlock = false; i++; } continue; }
            if (inSq) { if (ch == '\'' && i + 1 < n && sql.charAt(i + 1) == '\'') { i++; } else if (ch == '\'') { inSq = false; } continue; }
            if (inDq) { if (ch == '"' && i + 1 < n && sql.charAt(i + 1) == '"') { i++; } else if (ch == '"') { inDq = false; } continue; }
            if (inBt) { if (ch == '`' && i + 1 < n && sql.charAt(i + 1) == '`') { i++; } else if (ch == '`') { inBt = false; } continue; }
            if (inBr) { if (ch == ']') inBr = false; continue; }
            if (ch == '-' && i + 1 < n && sql.charAt(i + 1) == '-') { inLine = true; i++; continue; }
            if (ch == '/' && i + 1 < n && sql.charAt(i + 1) == '*') { inBlock = true; i++; continue; }
            if (ch == '\'') { inSq = true; continue; }
            if (ch == '"') { inDq = true; continue; }
            if (ch == '`') { inBt = true; continue; }
            if (ch == '[') { inBr = true; continue; }
            if (Character.isLetter(ch) || ch == '_') {
                int j = i + 1;
                while (j < n && (Character.isLetterOrDigit(sql.charAt(j)) || sql.charAt(j) == '_')) j++;
                String w = sql.substring(i, j).toUpperCase(Locale.ROOT);
                if (stmtWords.size() < 4) {
                    stmtWords.add(w);
                    if (!isTriggerStmt && isTriggerHeader(stmtWords)) {
                        isTriggerStmt = true;
                    }
                }
                if (isTriggerStmt) {
                    if (!inTriggerBody && "BEGIN".equals(w)) {
                        inTriggerBody = true;
                        caseDepth = 0;
                    } else if (inTriggerBody) {
                        if ("CASE".equals(w)) {
                            caseDepth++;
                        } else if ("END".equals(w)) {
                            if (caseDepth > 0) caseDepth--;
                            else inTriggerBody = false;
                        }
                    }
                }
                i = j - 1;
                continue;
            }
            if (ch == ';' && !inTriggerBody) {
                String seg = sql.substring(start, i).trim();
                if (!stripLeadingComments(seg).trim().isEmpty()) out.add(seg);
                start = i + 1;
                stmtWords.clear();
                isTriggerStmt = false;
                inTriggerBody = false;
                caseDepth = 0;
            }
        }
        String tail = sql.substring(start).trim();
        if (!stripLeadingComments(tail).trim().isEmpty()) out.add(tail);
        return out;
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
        if (sql == null) {
            throw new SQLException("SQL string cannot be null");
        }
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
                explicitTx = false;
                savepoints.clear();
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
                explicitTx = false;
                savepoints.clear();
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
                try {
                    wire.query("ROLLBACK", null, (byte) 2);
                } catch (SQLException e) {
                    String msg = e.getMessage();
                    if (msg == null || !msg.toLowerCase(Locale.ROOT).contains("no transaction is active")) {
                        throw e;
                    }
                }
                inTx = false;
                explicitTx = false;
                savepoints.clear();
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
            savepoints.add(sp.internalName().toLowerCase(Locale.ROOT));
            return sp;
        }
    }

    @Override
    public Savepoint setSavepoint(String name) throws SQLException {
        ensureOpen();
        synchronized (txLock) {
            if (autoCommit) throw new SQLException("Savepoints require autoCommit=false");
            if (name == null || name.isEmpty()) throw new SQLException("Savepoint name cannot be empty");
            if (name.indexOf('\0') >= 0) throw new SQLException("Savepoint name cannot contain NUL character");
            ensureTransactionIfNeeded("SAVEPOINT");
            String escaped = name.replace("\"", "\"\"");
            wire.query("SAVEPOINT \"" + escaped + "\"", null, (byte) 2);
            savepoints.add(name.toLowerCase(Locale.ROOT));
            return new RustSqlSavepoint(name);
        }
    }

    @Override
    public void rollback(Savepoint savepoint) throws SQLException {
        ensureOpen();
        synchronized (txLock) {
            if (autoCommit) throw new SQLException("Savepoints require autoCommit=false");
            if (!(savepoint instanceof RustSqlSavepoint)) {
                throw new SQLException("Foreign Savepoint instance");
            }
            String spName = ((RustSqlSavepoint) savepoint).internalName();
            String escaped = spName.replace("\"", "\"\"");
            wire.query("ROLLBACK TO SAVEPOINT \"" + escaped + "\"", null, (byte) 2);
            rollbackToSavepointNameLocked(spName);
        }
    }

    @Override
    public void releaseSavepoint(Savepoint savepoint) throws SQLException {
        ensureOpen();
        synchronized (txLock) {
            if (autoCommit) throw new SQLException("Savepoints require autoCommit=false");
            if (!(savepoint instanceof RustSqlSavepoint)) {
                throw new SQLException("Foreign Savepoint instance");
            }
            String spName = ((RustSqlSavepoint) savepoint).internalName();
            String escaped = spName.replace("\"", "\"\"");
            wire.query("RELEASE SAVEPOINT \"" + escaped + "\"", null, (byte) 2);
            releaseSavepointNameLocked(spName);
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
        switch (level) {
            case Connection.TRANSACTION_NONE:
            case Connection.TRANSACTION_READ_UNCOMMITTED:
            case Connection.TRANSACTION_READ_COMMITTED:
            case Connection.TRANSACTION_REPEATABLE_READ:
            case Connection.TRANSACTION_SERIALIZABLE:
                this.isolationLevel = level;
                break;
            default:
                throw new SQLException("Unsupported transaction isolation level: " + level, "HY000");
        }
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
    @Override public void setHoldability(int holdability) throws SQLException {
        ensureOpen();
        if (holdability != ResultSet.CLOSE_CURSORS_AT_COMMIT && holdability != ResultSet.HOLD_CURSORS_OVER_COMMIT) {
            throw new SQLException("Invalid holdability: " + holdability);
        }
    }
    @Override public int getHoldability() { return ResultSet.CLOSE_CURSORS_AT_COMMIT; }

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
