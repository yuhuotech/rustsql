package com.yuhuotech.rustsql;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.Reader;
import java.io.StringReader;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.sql.Array;
import java.sql.Blob;
import java.sql.Clob;
import java.sql.Date;
import java.sql.NClob;
import java.sql.Ref;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.RowId;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.SQLWarning;
import java.sql.SQLXML;
import java.sql.Statement;
import java.sql.Time;
import java.sql.Timestamp;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.OffsetTime;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.util.Calendar;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Full JDBC 4.3 {@link ResultSet} implementation backed by RustSQL row batches.
 */
final class RustSqlResultSet implements ResultSet {
    private final Statement statement;
    private final List<WireProtocol.ColumnDef> columns;
    private final List<Object[]> rows;
    private final Map<String, Integer> lowerNameMap;
    private final RustSqlResultSetMetaData metaData;
    private int cursor = -1;
    private boolean lastWasNull = false;
    private boolean closed = false;
    private int fetchSize = 0;

    RustSqlResultSet(Statement statement, List<WireProtocol.ColumnDef> columns, List<Object[]> rows) {
        this.statement = statement;
        this.columns = columns;
        this.rows = rows;
        this.lowerNameMap = new HashMap<>(columns.size() * 2);
        for (int i = 0; i < columns.size(); i++) {
            String lower = columns.get(i).name.toLowerCase(Locale.ROOT);
            this.lowerNameMap.putIfAbsent(lower, i + 1);
        }
        this.metaData = new RustSqlResultSetMetaData(columns, rows);
    }

    private void ensureOpen() throws SQLException {
        if (closed) throw new SQLException("ResultSet is closed");
    }

    private Object rawGet(int columnIndex) throws SQLException {
        ensureOpen();
        if (cursor < 0 || cursor >= rows.size()) {
            throw new SQLException("ResultSet cursor is not positioned on a valid row");
        }
        if (columnIndex < 1 || columnIndex > columns.size()) {
            throw new SQLException("Column index out of bounds: " + columnIndex);
        }
        Object v = rows.get(cursor)[columnIndex - 1];
        lastWasNull = (v == null);
        return v;
    }

    @Override
    public int findColumn(String columnLabel) throws SQLException {
        ensureOpen();
        if (columnLabel == null) throw new SQLException("Column label is null");
        for (int i = 0; i < columns.size(); i++) {
            if (columns.get(i).name.equals(columnLabel)) return i + 1;
        }
        Integer idx = lowerNameMap.get(columnLabel.toLowerCase(Locale.ROOT));
        if (idx == null) throw new SQLException("Column not found: " + columnLabel);
        return idx;
    }

    @Override
    public boolean next() throws SQLException {
        ensureOpen();
        if (cursor < rows.size()) cursor++;
        return cursor >= 0 && cursor < rows.size();
    }

    @Override
    public void close() {
        closed = true;
    }

    private static final BigDecimal BD_LONG_MIN = BigDecimal.valueOf(Long.MIN_VALUE);
    private static final BigDecimal BD_LONG_MAX = BigDecimal.valueOf(Long.MAX_VALUE);

    @Override
    public boolean wasNull() throws SQLException {
        ensureOpen();
        return lastWasNull;
    }

    @Override
    public String getString(int columnIndex) throws SQLException {
        Object v = rawGet(columnIndex);
        if (v == null) return null;
        if (v instanceof byte[]) return new String((byte[]) v, StandardCharsets.UTF_8);
        return v.toString();
    }

    @Override
    public boolean getBoolean(int columnIndex) throws SQLException {
        Object v = rawGet(columnIndex);
        if (v == null) return false;
        if (v instanceof Boolean) return (Boolean) v;
        if (v instanceof Number) return ((Number) v).doubleValue() != 0.0;
        String s = v.toString().trim().toLowerCase(Locale.ROOT);
        return "1".equals(s) || "true".equals(s) || "t".equals(s) || "yes".equals(s);
    }

    @Override
    public byte getByte(int columnIndex) throws SQLException {
        long v = getLong(columnIndex);
        if (v < Byte.MIN_VALUE || v > Byte.MAX_VALUE) {
            throw new SQLException("Value out of byte range: " + v, "22003");
        }
        return (byte) v;
    }

    @Override
    public short getShort(int columnIndex) throws SQLException {
        long v = getLong(columnIndex);
        if (v < Short.MIN_VALUE || v > Short.MAX_VALUE) {
            throw new SQLException("Value out of short range: " + v, "22003");
        }
        return (short) v;
    }

    @Override
    public int getInt(int columnIndex) throws SQLException {
        long v = getLong(columnIndex);
        if (v < Integer.MIN_VALUE || v > Integer.MAX_VALUE) {
            throw new SQLException("Value out of int range: " + v, "22003");
        }
        return (int) v;
    }

    @Override
    public long getLong(int columnIndex) throws SQLException {
        Object v = rawGet(columnIndex);
        if (v == null) return 0L;
        if (v instanceof Long || v instanceof Integer || v instanceof Short || v instanceof Byte) {
            return ((Number) v).longValue();
        }
        if (v instanceof Double || v instanceof Float) {
            double d = ((Number) v).doubleValue();
            if (!Double.isFinite(d) || d < -9223372036854775808.0 || d >= 9223372036854775808.0) {
                throw new SQLException("Floating value out of long range: " + d, "22003");
            }
            return (long) d;
        }
        if (v instanceof Number) {
            return ((Number) v).longValue();
        }
        String s = v.toString().trim();
        try {
            return Long.parseLong(s);
        } catch (NumberFormatException e) {
            try {
                BigDecimal bd = new BigDecimal(s);
                if (bd.signum() == 0) return 0L;
                // Check order of magnitude in O(1) before setScale() to prevent BigInteger allocation DoS
                long msd = (long) bd.precision() - (long) bd.scale();
                if (msd <= 0L) return 0L;
                if (msd > 20L) {
                    throw new SQLException("Value out of long range: " + v, "22003");
                }
                BigDecimal truncated = bd.setScale(0, RoundingMode.DOWN);
                if (truncated.compareTo(BD_LONG_MIN) < 0 || truncated.compareTo(BD_LONG_MAX) > 0) {
                    throw new SQLException("Value out of long range: " + v, "22003");
                }
                return truncated.longValueExact();
            } catch (NumberFormatException | ArithmeticException e2) {
                throw new SQLException("Cannot convert value to long: " + v, "22003", e2);
            }
        }
    }

    @Override
    public float getFloat(int columnIndex) throws SQLException {
        return (float) getDouble(columnIndex);
    }

    @Override
    public double getDouble(int columnIndex) throws SQLException {
        Object v = rawGet(columnIndex);
        if (v == null) return 0.0;
        if (v instanceof Number) return ((Number) v).doubleValue();
        try {
            return Double.parseDouble(v.toString().trim());
        } catch (NumberFormatException e) {
            throw new SQLException("Cannot convert value to double: " + v, "22003", e);
        }
    }

    @Override
    @SuppressWarnings("deprecation")
    public BigDecimal getBigDecimal(int columnIndex, int scale) throws SQLException {
        BigDecimal bd = getBigDecimal(columnIndex);
        if (bd == null) return null;
        try {
            return bd.setScale(scale, RoundingMode.HALF_UP);
        } catch (ArithmeticException e) {
            throw new SQLException("Cannot scale BigDecimal: " + e.getMessage(), "22003", e);
        }
    }

    @Override
    public BigDecimal getBigDecimal(int columnIndex) throws SQLException {
        Object v = rawGet(columnIndex);
        if (v == null) return null;
        if (v instanceof Long) return BigDecimal.valueOf((Long) v);
        if (v instanceof Double) {
            double d = (Double) v;
            if (Double.isNaN(d) || Double.isInfinite(d)) {
                throw new SQLException("Cannot convert non-finite double to BigDecimal: " + d, "22003");
            }
            return BigDecimal.valueOf(d);
        }
        try {
            return new BigDecimal(v.toString().trim());
        } catch (NumberFormatException e) {
            throw new SQLException("Cannot convert value to BigDecimal: " + v, "22003", e);
        }
    }

    @Override
    public byte[] getBytes(int columnIndex) throws SQLException {
        Object v = rawGet(columnIndex);
        if (v == null) return null;
        if (v instanceof byte[]) return ((byte[]) v).clone();
        return v.toString().getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public Date getDate(int columnIndex) throws SQLException {
        return getDate(columnIndex, null);
    }

    @Override
    public Time getTime(int columnIndex) throws SQLException {
        return getTime(columnIndex, null);
    }

    @Override
    public Timestamp getTimestamp(int columnIndex) throws SQLException {
        return getTimestamp(columnIndex, null);
    }

    @Override
    public InputStream getAsciiStream(int columnIndex) throws SQLException {
        String s = getString(columnIndex);
        return s == null ? null : new ByteArrayInputStream(s.getBytes(StandardCharsets.US_ASCII));
    }

    @Override
    @SuppressWarnings("deprecation")
    public InputStream getUnicodeStream(int columnIndex) throws SQLException {
        String s = getString(columnIndex);
        return s == null ? null : new ByteArrayInputStream(s.getBytes(StandardCharsets.UTF_8));
    }

    @Override
    public InputStream getBinaryStream(int columnIndex) throws SQLException {
        byte[] b = getBytes(columnIndex);
        return b == null ? null : new ByteArrayInputStream(b);
    }

    @Override public String getString(String columnLabel) throws SQLException { return getString(findColumn(columnLabel)); }
    @Override public boolean getBoolean(String columnLabel) throws SQLException { return getBoolean(findColumn(columnLabel)); }
    @Override public byte getByte(String columnLabel) throws SQLException { return getByte(findColumn(columnLabel)); }
    @Override public short getShort(String columnLabel) throws SQLException { return getShort(findColumn(columnLabel)); }
    @Override public int getInt(String columnLabel) throws SQLException { return getInt(findColumn(columnLabel)); }
    @Override public long getLong(String columnLabel) throws SQLException { return getLong(findColumn(columnLabel)); }
    @Override public float getFloat(String columnLabel) throws SQLException { return getFloat(findColumn(columnLabel)); }
    @Override public double getDouble(String columnLabel) throws SQLException { return getDouble(findColumn(columnLabel)); }
    @Override @SuppressWarnings("deprecation") public BigDecimal getBigDecimal(String columnLabel, int scale) throws SQLException { return getBigDecimal(findColumn(columnLabel), scale); }
    @Override public BigDecimal getBigDecimal(String columnLabel) throws SQLException { return getBigDecimal(findColumn(columnLabel)); }
    @Override public byte[] getBytes(String columnLabel) throws SQLException { return getBytes(findColumn(columnLabel)); }
    @Override public Date getDate(String columnLabel) throws SQLException { return getDate(findColumn(columnLabel)); }
    @Override public Time getTime(String columnLabel) throws SQLException { return getTime(findColumn(columnLabel)); }
    @Override public Timestamp getTimestamp(String columnLabel) throws SQLException { return getTimestamp(findColumn(columnLabel)); }
    @Override public InputStream getAsciiStream(String columnLabel) throws SQLException { return getAsciiStream(findColumn(columnLabel)); }
    @Override @SuppressWarnings("deprecation") public InputStream getUnicodeStream(String columnLabel) throws SQLException { return getUnicodeStream(findColumn(columnLabel)); }
    @Override public InputStream getBinaryStream(String columnLabel) throws SQLException { return getBinaryStream(findColumn(columnLabel)); }
    @Override public Reader getCharacterStream(int columnIndex) throws SQLException { String s = getString(columnIndex); return s == null ? null : new StringReader(s); }
    @Override public Reader getCharacterStream(String columnLabel) throws SQLException { return getCharacterStream(findColumn(columnLabel)); }

    @Override
    public Object getObject(int columnIndex) throws SQLException {
        return rawGet(columnIndex);
    }

    @Override
    public Object getObject(String columnLabel) throws SQLException {
        return getObject(findColumn(columnLabel));
    }

    @Override
    public <T> T getObject(int columnIndex, Class<T> type) throws SQLException {
        if (type == null) {
            throw new SQLException("Target type cannot be null");
        }
        Object v = rawGet(columnIndex);
        if (v == null) return null;
        if (type == Object.class) return type.cast(v);
        if (type == String.class) return type.cast(getString(columnIndex));
        if (type == Long.class) return type.cast(getLong(columnIndex));
        if (type == Integer.class) return type.cast(getInt(columnIndex));
        if (type == Short.class) return type.cast(getShort(columnIndex));
        if (type == Byte.class) return type.cast(getByte(columnIndex));
        if (type == Double.class) return type.cast(getDouble(columnIndex));
        if (type == Float.class) return type.cast(getFloat(columnIndex));
        if (type == Boolean.class) return type.cast(getBoolean(columnIndex));
        if (type == BigDecimal.class) return type.cast(getBigDecimal(columnIndex));
        if (type == byte[].class) return type.cast(getBytes(columnIndex));
        if (type == Date.class) return type.cast(getDate(columnIndex));
        if (type == Time.class) return type.cast(getTime(columnIndex));
        if (type == Timestamp.class) return type.cast(getTimestamp(columnIndex));
        if (type == LocalDate.class) return type.cast(getDate(columnIndex).toLocalDate());
        if (type == LocalTime.class) return type.cast(parseLocalTime(columnIndex));
        if (type == LocalDateTime.class) return type.cast(getTimestamp(columnIndex).toLocalDateTime());
        if (type == Instant.class) return type.cast(getTimestamp(columnIndex).toInstant());
        if (type.isInstance(v)) return type.cast(v);
        throw new SQLException("Unsupported getObject target type: " + type.getName());
    }

    @Override
    public <T> T getObject(String columnLabel, Class<T> type) throws SQLException {
        return getObject(findColumn(columnLabel), type);
    }

    @Override public ResultSetMetaData getMetaData() throws SQLException { ensureOpen(); return metaData; }
    @Override public SQLWarning getWarnings() { return null; }
    @Override public void clearWarnings() {}
    @Override public String getCursorName() throws SQLException { throw new SQLFeatureNotSupportedException(); }

    @Override public boolean isBeforeFirst() throws SQLException { ensureOpen(); return !rows.isEmpty() && cursor < 0; }
    @Override public boolean isAfterLast() throws SQLException { ensureOpen(); return !rows.isEmpty() && cursor >= rows.size(); }
    @Override public boolean isFirst() throws SQLException { ensureOpen(); return !rows.isEmpty() && cursor == 0; }
    @Override public boolean isLast() throws SQLException { ensureOpen(); return !rows.isEmpty() && cursor == rows.size() - 1; }
    @Override public void beforeFirst() throws SQLException { ensureOpen(); cursor = -1; }
    @Override public void afterLast() throws SQLException { ensureOpen(); cursor = rows.size(); }
    @Override public boolean first() throws SQLException { ensureOpen(); if (rows.isEmpty()) return false; cursor = 0; return true; }
    @Override public boolean last() throws SQLException { ensureOpen(); if (rows.isEmpty()) return false; cursor = rows.size() - 1; return true; }
    @Override public int getRow() throws SQLException { ensureOpen(); return (cursor >= 0 && cursor < rows.size()) ? cursor + 1 : 0; }

    @Override
    public boolean absolute(int row) throws SQLException {
        ensureOpen();
        if (row == 0) { cursor = -1; return false; }
        int target = row > 0 ? row - 1 : rows.size() + row;
        if (target < 0) { cursor = -1; return false; }
        if (target >= rows.size()) { cursor = rows.size(); return false; }
        cursor = target;
        return true;
    }

    @Override
    public boolean relative(int delta) throws SQLException {
        ensureOpen();
        long target = (long) cursor + (long) delta;
        if (target < 0L) { cursor = -1; return false; }
        if (target >= rows.size()) { cursor = rows.size(); return false; }
        cursor = (int) target;
        return true;
    }

    @Override
    public boolean previous() throws SQLException {
        ensureOpen();
        if (cursor >= 0) cursor--;
        return cursor >= 0 && cursor < rows.size();
    }

    @Override public void setFetchDirection(int direction) {}
    @Override public int getFetchDirection() { return FETCH_FORWARD; }
    @Override public void setFetchSize(int rows) { this.fetchSize = rows; }
    @Override public int getFetchSize() { return fetchSize; }
    @Override public int getType() { return TYPE_SCROLL_INSENSITIVE; }
    @Override public int getConcurrency() { return CONCUR_READ_ONLY; }
    @Override public Statement getStatement() { return statement; }
    @Override public boolean isClosed() { return closed; }
    @Override public int getHoldability() { return CLOSE_CURSORS_AT_COMMIT; }

    @Override
    public Date getDate(int columnIndex, Calendar cal) throws SQLException {
        Object v = rawGet(columnIndex);
        if (v == null) return null;
        if (v instanceof Number) return new Date(((Number) v).longValue());
        String s = v.toString().trim();
        String datePart = s.length() >= 10 ? s.substring(0, 10) : s;
        try {
            if (cal != null && cal.getTimeZone() != null) {
                LocalDate ld = LocalDate.parse(datePart);
                return new Date(ld.atStartOfDay(cal.getTimeZone().toZoneId()).toInstant().toEpochMilli());
            }
            return Date.valueOf(datePart);
        } catch (IllegalArgumentException | DateTimeException e) {
            throw new SQLException("Cannot convert value to Date: " + v, "22007", e);
        }
    }

    @Override public Date getDate(String columnLabel, Calendar cal) throws SQLException { return getDate(findColumn(columnLabel), cal); }

    private LocalTime parseLocalTime(int columnIndex) throws SQLException {
        Object v = rawGet(columnIndex);
        if (v == null) return null;
        if (v instanceof Number) {
            return Instant.ofEpochMilli(((Number) v).longValue()).atZone(ZoneId.systemDefault()).toLocalTime();
        }
        String s = v.toString().trim();
        try {
            if (s.length() >= 16 && (s.charAt(10) == 'T' || s.charAt(10) == ' ')) {
                String iso = s.charAt(10) == ' ' ? s.substring(0, 10) + 'T' + s.substring(11) : s;
                try {
                    return OffsetDateTime.parse(iso).toLocalTime();
                } catch (DateTimeParseException ignored) {
                    return LocalDateTime.parse(iso).toLocalTime();
                }
            }
            try {
                return OffsetTime.parse(s).toLocalTime();
            } catch (DateTimeParseException ignored) {
            }
            return LocalTime.parse(s);
        } catch (IllegalArgumentException | DateTimeException e) {
            throw new SQLException("Cannot convert value to LocalTime: " + v, "22007", e);
        }
    }

    private static Time localTimeToSqlTime(LocalTime lt, Calendar cal) {
        ZoneId zone = (cal != null && cal.getTimeZone() != null)
                ? cal.getTimeZone().toZoneId()
                : ZoneId.systemDefault();
        long ms = LocalDate.of(1970, 1, 1).atTime(lt).atZone(zone).toInstant().toEpochMilli();
        return new Time(ms);
    }

    @Override
    public Time getTime(int columnIndex, Calendar cal) throws SQLException {
        Object v = rawGet(columnIndex);
        if (v == null) return null;
        if (v instanceof Number) return new Time(((Number) v).longValue());
        String s = v.toString().trim();
        try {
            // Try full ISO-8601 timestamp (including HH:mm without seconds)
            if (s.length() >= 16 && (s.charAt(10) == 'T' || s.charAt(10) == ' ')) {
                String iso = s.charAt(10) == ' ' ? s.substring(0, 10) + 'T' + s.substring(11) : s;
                try {
                    OffsetDateTime odt = OffsetDateTime.parse(iso);
                    return new Time(odt.toInstant().toEpochMilli());
                } catch (DateTimeParseException ignored) {
                    LocalDateTime ldt = LocalDateTime.parse(iso);
                    if (cal != null && cal.getTimeZone() != null) {
                        return new Time(ldt.atZone(cal.getTimeZone().toZoneId()).toInstant().toEpochMilli());
                    }
                    return localTimeToSqlTime(ldt.toLocalTime(), null);
                }
            }
            // Try OffsetTime (e.g. 12:30:00+08:00 or 12:30:00Z)
            try {
                OffsetTime ot = OffsetTime.parse(s);
                return new Time(ot.atDate(LocalDate.of(1970, 1, 1)).toInstant().toEpochMilli());
            } catch (DateTimeParseException ignored) {
            }
            LocalTime lt = LocalTime.parse(s);
            return localTimeToSqlTime(lt, cal);
        } catch (IllegalArgumentException | DateTimeException e) {
            throw new SQLException("Cannot convert value to Time: " + v, "22007", e);
        }
    }

    @Override public Time getTime(String columnLabel, Calendar cal) throws SQLException { return getTime(findColumn(columnLabel), cal); }

    @Override
    public Timestamp getTimestamp(int columnIndex, Calendar cal) throws SQLException {
        Object v = rawGet(columnIndex);
        if (v == null) return null;
        if (v instanceof Number) return new Timestamp(((Number) v).longValue());
        String s = v.toString().trim();
        try {
            if (s.length() == 10) {
                LocalDate ld = LocalDate.parse(s);
                if (cal != null && cal.getTimeZone() != null) {
                    return Timestamp.from(ld.atStartOfDay(cal.getTimeZone().toZoneId()).toInstant());
                }
                return Timestamp.valueOf(ld.atStartOfDay());
            }
            String iso = (s.length() > 10 && s.charAt(10) == ' ')
                    ? s.substring(0, 10) + 'T' + s.substring(11)
                    : s;
            // Parse ISO-8601 instant / offset timestamp preserving exact UTC instant (Z or +HH:MM/-HH:MM)
            try {
                Instant inst = OffsetDateTime.parse(iso).toInstant();
                return Timestamp.from(inst);
            } catch (DateTimeParseException ignored) {
            }
            try {
                LocalDateTime ldt = LocalDateTime.parse(iso);
                if (cal != null && cal.getTimeZone() != null) {
                    return Timestamp.from(ldt.atZone(cal.getTimeZone().toZoneId()).toInstant());
                }
                return Timestamp.valueOf(ldt);
            } catch (DateTimeParseException ignored) {
            }
            Timestamp ts = Timestamp.valueOf(s.replace('T', ' '));
            if (cal != null && cal.getTimeZone() != null) {
                return Timestamp.from(ts.toLocalDateTime().atZone(cal.getTimeZone().toZoneId()).toInstant());
            }
            return ts;
        } catch (IllegalArgumentException | DateTimeException e) {
            throw new SQLException("Cannot convert value to Timestamp: " + v, "22007", e);
        }
    }

    @Override public Timestamp getTimestamp(String columnLabel, Calendar cal) throws SQLException { return getTimestamp(findColumn(columnLabel), cal); }
    @Override public String getNString(int columnIndex) throws SQLException { return getString(columnIndex); }
    @Override public String getNString(String columnLabel) throws SQLException { return getString(columnLabel); }
    @Override public Reader getNCharacterStream(int columnIndex) throws SQLException { return getCharacterStream(columnIndex); }
    @Override public Reader getNCharacterStream(String columnLabel) throws SQLException { return getCharacterStream(columnLabel); }

    @Override
    public URL getURL(int columnIndex) throws SQLException {
        String s = getString(columnIndex);
        if (s == null) return null;
        try { return URI.create(s).toURL(); } catch (MalformedURLException | IllegalArgumentException e) { throw new SQLException(e); }
    }

    @Override public URL getURL(String columnLabel) throws SQLException { return getURL(findColumn(columnLabel)); }

    @Override public Object getObject(int columnIndex, Map<String, Class<?>> map) throws SQLException { return getObject(columnIndex); }
    @Override public Object getObject(String columnLabel, Map<String, Class<?>> map) throws SQLException { return getObject(columnLabel); }
    @Override public Ref getRef(int columnIndex) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public Ref getRef(String columnLabel) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public Blob getBlob(int columnIndex) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public Blob getBlob(String columnLabel) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public Clob getClob(int columnIndex) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public Clob getClob(String columnLabel) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public Array getArray(int columnIndex) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public Array getArray(String columnLabel) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public RowId getRowId(int columnIndex) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public RowId getRowId(String columnLabel) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public NClob getNClob(int columnIndex) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public NClob getNClob(String columnLabel) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public SQLXML getSQLXML(int columnIndex) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public SQLXML getSQLXML(String columnLabel) throws SQLException { throw new SQLFeatureNotSupportedException(); }

    // Read-only ResultSet mutation methods
    @Override public boolean rowUpdated() { return false; }
    @Override public boolean rowInserted() { return false; }
    @Override public boolean rowDeleted() { return false; }
    @Override public void updateNull(int i) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBoolean(int i, boolean x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateByte(int i, byte x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateShort(int i, short x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateInt(int i, int x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateLong(int i, long x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateFloat(int i, float x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateDouble(int i, double x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBigDecimal(int i, BigDecimal x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateString(int i, String x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBytes(int i, byte[] x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateDate(int i, Date x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateTime(int i, Time x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateTimestamp(int i, Timestamp x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateAsciiStream(int i, InputStream x, int l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBinaryStream(int i, InputStream x, int l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateCharacterStream(int i, Reader x, int l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateObject(int i, Object x, int s) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateObject(int i, Object x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateNull(String s) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBoolean(String s, boolean x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateByte(String s, byte x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateShort(String s, short x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateInt(String s, int x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateLong(String s, long x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateFloat(String s, float x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateDouble(String s, double x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBigDecimal(String s, BigDecimal x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateString(String s, String x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBytes(String s, byte[] x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateDate(String s, Date x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateTime(String s, Time x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateTimestamp(String s, Timestamp x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateAsciiStream(String s, InputStream x, int l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBinaryStream(String s, InputStream x, int l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateCharacterStream(String s, Reader x, int l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateObject(String s, Object x, int sc) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateObject(String s, Object x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void insertRow() throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateRow() throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void deleteRow() throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void refreshRow() throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void cancelRowUpdates() throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void moveToInsertRow() throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void moveToCurrentRow() throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateRef(int i, Ref x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateRef(String s, Ref x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBlob(int i, Blob x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBlob(String s, Blob x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateClob(int i, Clob x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateClob(String s, Clob x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateArray(int i, Array x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateArray(String s, Array x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateRowId(int i, RowId x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateRowId(String s, RowId x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateNString(int i, String s) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateNString(String l, String s) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateNClob(int i, NClob x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateNClob(String s, NClob x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateSQLXML(int i, SQLXML x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateSQLXML(String s, SQLXML x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateNCharacterStream(int i, Reader x, long l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateNCharacterStream(String s, Reader x, long l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateAsciiStream(int i, InputStream x, long l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBinaryStream(int i, InputStream x, long l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateCharacterStream(int i, Reader x, long l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateAsciiStream(String s, InputStream x, long l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBinaryStream(String s, InputStream x, long l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateCharacterStream(String s, Reader x, long l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBlob(int i, InputStream x, long l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBlob(String s, InputStream x, long l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateClob(int i, Reader x, long l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateClob(String s, Reader x, long l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateNClob(int i, Reader x, long l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateNClob(String s, Reader x, long l) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateNCharacterStream(int i, Reader x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateNCharacterStream(String s, Reader x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateAsciiStream(int i, InputStream x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBinaryStream(int i, InputStream x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateCharacterStream(int i, Reader x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateAsciiStream(String s, InputStream x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBinaryStream(String s, InputStream x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateCharacterStream(String s, Reader x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBlob(int i, InputStream x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateBlob(String s, InputStream x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateClob(int i, Reader x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateClob(String s, Reader x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateNClob(int i, Reader x) throws SQLException { throw new SQLFeatureNotSupportedException(); }
    @Override public void updateNClob(String s, Reader x) throws SQLException { throw new SQLFeatureNotSupportedException(); }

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
