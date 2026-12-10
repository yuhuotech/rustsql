package com.yuhuotech.rustsql;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.math.BigDecimal;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.sql.Array;
import java.sql.BatchUpdateException;
import java.sql.Blob;
import java.sql.Clob;
import java.sql.Date;
import java.sql.NClob;
import java.sql.ParameterMetaData;
import java.sql.PreparedStatement;
import java.sql.Ref;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.RowId;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.SQLXML;
import java.sql.Time;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.List;

/**
 * JDBC 4.3 {@link PreparedStatement} backed by RustSQL server-side {@code Prepare}/{@code Execute}/{@code CloseStmt}.
 */
final class RustSqlPreparedStatement extends RustSqlStatement implements PreparedStatement {
    private final String sql;
    private final int stmtId;
    private final int paramCount;
    private final List<Object> params;
    private final List<List<Object>> paramBatches = new ArrayList<>();

    RustSqlPreparedStatement(RustSqlConnection conn, String sql) throws SQLException {
        super(conn);
        this.sql = sql;
        WireProtocol.PreparedInfo info = conn.wire().prepare(sql);
        this.stmtId = info.stmtId;
        this.paramCount = info.paramCount;
        this.params = new ArrayList<>(Collections.nCopies(paramCount, null));
    }

    private void setParam(int parameterIndex, Object value) throws SQLException {
        ensureOpen();
        if (parameterIndex < 1) {
            throw new SQLException("Parameter index must be >= 1, got " + parameterIndex);
        }
        while (params.size() < parameterIndex) {
            params.add(null);
        }
        params.set(parameterIndex - 1, value);
    }

    @Override
    public ResultSet executeQuery() throws SQLException {
        ensureOpen();
        conn.ensureTransactionIfNeeded(sql);
        WireProtocol.QueryResponse resp = conn.wire().executePrepared(stmtId, params, conn.wire().defaultEngineHint, queryTimeout);
        applyResponse(resp, sql);
        if (currentResultSet == null) {
            return new RustSqlResultSet(this, List.of(), List.of());
        }
        return currentResultSet;
    }

    @Override
    public int executeUpdate() throws SQLException {
        return (int) executeLargeUpdate();
    }

    @Override
    public long executeLargeUpdate() throws SQLException {
        ensureOpen();
        conn.ensureTransactionIfNeeded(sql);
        WireProtocol.QueryResponse resp = conn.wire().executePrepared(stmtId, params, conn.wire().defaultEngineHint, queryTimeout);
        applyResponse(resp, sql);
        return Math.max(0L, resp.rowsAffected);
    }

    @Override
    public boolean execute() throws SQLException {
        ensureOpen();
        conn.ensureTransactionIfNeeded(sql);
        WireProtocol.QueryResponse resp = conn.wire().executePrepared(stmtId, params, conn.wire().defaultEngineHint, queryTimeout);
        applyResponse(resp, sql);
        return resp.hasResultSet;
    }

    @Override
    public void addBatch() throws SQLException {
        ensureOpen();
        paramBatches.add(new ArrayList<>(params));
    }

    @Override
    public void clearBatch() throws SQLException {
        ensureOpen();
        paramBatches.clear();
    }

    @Override
    public int[] executeBatch() throws SQLException {
        ensureOpen();
        if (paramBatches.isEmpty()) {
            return new int[0];
        }
        conn.ensureTransactionIfNeeded(sql);
        int[] counts = new int[paramBatches.size()];
        for (int i = 0; i < paramBatches.size(); i++) {
            try {
                WireProtocol.QueryResponse resp = conn.wire().executePrepared(
                        stmtId, paramBatches.get(i), conn.wire().defaultEngineHint, queryTimeout
                );
                applyResponse(resp, sql);
                counts[i] = (int) Math.max(0L, resp.rowsAffected);
            } catch (SQLException e) {
                int[] partial = new int[i];
                System.arraycopy(counts, 0, partial, 0, i);
                paramBatches.clear();
                throw new BatchUpdateException(e.getMessage(), e.getSQLState(), e.getErrorCode(), partial, e);
            }
        }
        paramBatches.clear();
        return counts;
    }

    @Override
    public void clearParameters() throws SQLException {
        ensureOpen();
        for (int i = 0; i < params.size(); i++) params.set(i, null);
    }

    @Override
    public void close() throws SQLException {
        if (!closed) {
            conn.wire().closePrepared(stmtId);
            paramBatches.clear();
        }
        super.close();
    }

    @Override public void setNull(int i, int sqlType) throws SQLException { setParam(i, null); }
    @Override public void setNull(int i, int sqlType, String typeName) throws SQLException { setParam(i, null); }
    @Override public void setBoolean(int i, boolean x) throws SQLException { setParam(i, x ? 1L : 0L); }
    @Override public void setByte(int i, byte x) throws SQLException { setParam(i, (long) x); }
    @Override public void setShort(int i, short x) throws SQLException { setParam(i, (long) x); }
    @Override public void setInt(int i, int x) throws SQLException { setParam(i, (long) x); }
    @Override public void setLong(int i, long x) throws SQLException { setParam(i, x); }
    @Override public void setFloat(int i, float x) throws SQLException { setParam(i, (double) x); }
    @Override public void setDouble(int i, double x) throws SQLException { setParam(i, x); }
    @Override public void setBigDecimal(int i, BigDecimal x) throws SQLException { setParam(i, x == null ? null : x.doubleValue()); }
    @Override public void setString(int i, String x) throws SQLException { setParam(i, x); }
    @Override public void setNString(int i, String x) throws SQLException { setParam(i, x); }
    @Override public void setBytes(int i, byte[] x) throws SQLException { setParam(i, x); }
    @Override public void setDate(int i, Date x) throws SQLException { setParam(i, x == null ? null : x.toString()); }
    @Override
    public void setDate(int i, Date x, Calendar cal) throws SQLException {
        if (x == null) { setParam(i, null); return; }
        if (cal == null || cal.getTimeZone() == null) { setDate(i, x); return; }
        ZonedDateTime zdt = Instant.ofEpochMilli(x.getTime()).atZone(cal.getTimeZone().toZoneId());
        setParam(i, zdt.toLocalDate().toString());
    }
    @Override public void setTime(int i, Time x) throws SQLException { setParam(i, x == null ? null : x.toString()); }
    @Override
    public void setTime(int i, Time x, Calendar cal) throws SQLException {
        if (x == null) { setParam(i, null); return; }
        if (cal == null || cal.getTimeZone() == null) { setTime(i, x); return; }
        ZonedDateTime zdt = Instant.ofEpochMilli(x.getTime()).atZone(cal.getTimeZone().toZoneId());
        setParam(i, zdt.toLocalTime().format(DateTimeFormatter.ofPattern("HH:mm:ss")));
    }
    @Override public void setTimestamp(int i, Timestamp x) throws SQLException { setParam(i, x == null ? null : x.toString()); }
    @Override
    public void setTimestamp(int i, Timestamp x, Calendar cal) throws SQLException {
        if (x == null) { setParam(i, null); return; }
        if (cal == null || cal.getTimeZone() == null) { setTimestamp(i, x); return; }
        ZonedDateTime zdt = x.toInstant().atZone(cal.getTimeZone().toZoneId());
        String base = zdt.toLocalDateTime().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
        int nanos = x.getNanos();
        if (nanos != 0) {
            String frac = String.format("%09d", nanos).replaceAll("0+$", "");
            setParam(i, base + "." + frac);
        } else {
            setParam(i, base);
        }
    }
    @Override public void setURL(int i, URL x) throws SQLException { setParam(i, x == null ? null : x.toString()); }

    @Override
    public void setObject(int i, Object x) throws SQLException {
        if (x == null) {
            setParam(i, null);
        } else if (x instanceof Boolean) {
            setBoolean(i, (Boolean) x);
        } else if (x instanceof Byte || x instanceof Short || x instanceof Integer || x instanceof Long) {
            setParam(i, ((Number) x).longValue());
        } else if (x instanceof Float || x instanceof Double) {
            setParam(i, ((Number) x).doubleValue());
        } else if (x instanceof BigDecimal) {
            setBigDecimal(i, (BigDecimal) x);
        } else if (x instanceof String || x instanceof byte[]) {
            setParam(i, x);
        } else if (x instanceof Date) {
            setDate(i, (Date) x);
        } else if (x instanceof Time) {
            setTime(i, (Time) x);
        } else if (x instanceof Timestamp) {
            setTimestamp(i, (Timestamp) x);
        } else if (x instanceof LocalDate || x instanceof LocalTime || x instanceof LocalDateTime || x instanceof Instant) {
            setParam(i, x.toString());
        } else {
            setParam(i, x.toString());
        }
    }

    @Override public void setObject(int i, Object x, int targetSqlType) throws SQLException { setObject(i, x); }
    @Override public void setObject(int i, Object x, int targetSqlType, int scaleOrLength) throws SQLException { setObject(i, x); }

    @Override
    public void setBinaryStream(int i, InputStream x, long length) throws SQLException {
        if (x == null) { setParam(i, null); return; }
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            long remaining = length;
            while (remaining != 0) {
                int toRead = remaining < 0 ? buf.length : (int) Math.min(buf.length, remaining);
                int n = x.read(buf, 0, toRead);
                if (n < 0) break;
                out.write(buf, 0, n);
                if (remaining > 0) remaining -= n;
            }
            setParam(i, out.toByteArray());
        } catch (IOException e) {
            throw new SQLException("Failed reading binary stream: " + e.getMessage(), e);
        }
    }

    @Override public void setBinaryStream(int i, InputStream x, int length) throws SQLException { setBinaryStream(i, x, (long) length); }
    @Override public void setBinaryStream(int i, InputStream x) throws SQLException { setBinaryStream(i, x, -1L); }
    @Override public void setAsciiStream(int i, InputStream x, int length) throws SQLException { setAsciiStream(i, x, (long) length); }
    @Override
    public void setAsciiStream(int i, InputStream x, long length) throws SQLException {
        if (x == null) { setParam(i, null); return; }
        setCharacterStream(i, new InputStreamReader(x, StandardCharsets.US_ASCII), length);
    }
    @Override public void setAsciiStream(int i, InputStream x) throws SQLException { setAsciiStream(i, x, -1L); }
    @Override
    @SuppressWarnings("deprecation")
    public void setUnicodeStream(int i, InputStream x, int length) throws SQLException {
        if (x == null) { setParam(i, null); return; }
        setCharacterStream(i, new InputStreamReader(x, StandardCharsets.UTF_8), (long) length);
    }

    @Override
    public void setCharacterStream(int i, Reader reader, long length) throws SQLException {
        if (reader == null) { setParam(i, null); return; }
        try {
            StringBuilder sb = new StringBuilder();
            char[] buf = new char[4096];
            long remaining = length;
            while (remaining != 0) {
                int toRead = remaining < 0 ? buf.length : (int) Math.min(buf.length, remaining);
                int n = reader.read(buf, 0, toRead);
                if (n < 0) break;
                sb.append(buf, 0, n);
                if (remaining > 0) remaining -= n;
            }
            setParam(i, sb.toString());
        } catch (IOException e) {
            throw new SQLException("Failed reading character stream: " + e.getMessage(), e);
        }
    }

    @Override public void setCharacterStream(int i, Reader r, int length) throws SQLException { setCharacterStream(i, r, (long) length); }
    @Override public void setCharacterStream(int i, Reader r) throws SQLException { setCharacterStream(i, r, -1L); }
    @Override public void setNCharacterStream(int i, Reader r, long length) throws SQLException { setCharacterStream(i, r, length); }
    @Override public void setNCharacterStream(int i, Reader r) throws SQLException { setCharacterStream(i, r, -1L); }
    @Override public void setBlob(int i, InputStream s, long length) throws SQLException { setBinaryStream(i, s, length); }
    @Override public void setBlob(int i, InputStream s) throws SQLException { setBinaryStream(i, s, -1L); }
    @Override public void setBlob(int i, Blob x) throws SQLException { setParam(i, x == null ? null : x.getBytes(1, (int) x.length())); }
    @Override public void setClob(int i, Reader r, long length) throws SQLException { setCharacterStream(i, r, length); }
    @Override public void setClob(int i, Reader r) throws SQLException { setCharacterStream(i, r, -1L); }
    @Override public void setClob(int i, Clob x) throws SQLException { setParam(i, x == null ? null : x.getSubString(1, (int) x.length())); }
    @Override public void setNClob(int i, Reader r, long length) throws SQLException { setCharacterStream(i, r, length); }
    @Override public void setNClob(int i, Reader r) throws SQLException { setCharacterStream(i, r, -1L); }
    @Override public void setNClob(int i, NClob x) throws SQLException { setClob(i, x); }

    @Override public void setRef(int i, Ref x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void setArray(int i, Array x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void setRowId(int i, RowId x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void setSQLXML(int i, SQLXML x) throws SQLException { throw new SQLFeatureNotSupportedException(); }

    @Override
    public ResultSetMetaData getMetaData() throws SQLException {
        return currentResultSet != null ? currentResultSet.getMetaData() : null;
    }

    @Override
    public ParameterMetaData getParameterMetaData() {
        return new ParameterMetaData() {
            @Override public int getParameterCount() { return paramCount; }
            @Override public int isNullable(int param) { return parameterNullable; }
            @Override public boolean isSigned(int param) { return true; }
            @Override public int getPrecision(int param) { return 0; }
            @Override public int getScale(int param) { return 0; }
            @Override public int getParameterType(int param) { return Types.VARCHAR; }
            @Override public String getParameterTypeName(int param) { return "TEXT"; }
            @Override public String getParameterClassName(int param) { return Object.class.getName(); }
            @Override public int getParameterMode(int param) { return parameterModeIn; }
            @Override public <T> T unwrap(Class<T> iface) throws SQLException {
                if (iface.isInstance(this)) return iface.cast(this);
                throw new SQLException("Cannot unwrap");
            }
            @Override public boolean isWrapperFor(Class<?> iface) { return iface.isInstance(this); }
        };
    }
}
