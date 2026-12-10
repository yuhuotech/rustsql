package com.yuhuotech.rustsql;

import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Types;
import java.util.List;
import java.util.Locale;

/**
 * JDBC {@link ResultSetMetaData} backed by RustSQL column declarations and runtime SQLite affinity.
 */
final class RustSqlResultSetMetaData implements ResultSetMetaData {
    private final List<WireProtocol.ColumnDef> columns;
    private final List<Object[]> rows;

    RustSqlResultSetMetaData(List<WireProtocol.ColumnDef> columns, List<Object[]> rows) {
        this.columns = columns;
        this.rows = rows;
    }

    private WireProtocol.ColumnDef col(int column) throws SQLException {
        if (column < 1 || column > columns.size()) {
            throw new SQLException("Column index out of range: " + column);
        }
        return columns.get(column - 1);
    }

    @Override
    public int getColumnCount() {
        return columns.size();
    }

    @Override public boolean isAutoIncrement(int column) throws SQLException { col(column); return false; }
    @Override public boolean isCaseSensitive(int column) throws SQLException { col(column); return true; }
    @Override public boolean isSearchable(int column) throws SQLException { col(column); return true; }
    @Override public boolean isCurrency(int column) throws SQLException { col(column); return false; }
    @Override public int isNullable(int column) throws SQLException { col(column); return columnNullable; }

    @Override
    public boolean isSigned(int column) throws SQLException {
        int t = getColumnType(column);
        return t == Types.BIGINT || t == Types.INTEGER || t == Types.DOUBLE || t == Types.REAL || t == Types.NUMERIC;
    }

    @Override public int getColumnDisplaySize(int column) throws SQLException { col(column); return 64; }

    @Override
    public String getColumnLabel(int column) throws SQLException {
        return col(column).name;
    }

    @Override
    public String getColumnName(int column) throws SQLException {
        return col(column).name;
    }

    @Override public String getSchemaName(int column) throws SQLException { col(column); return ""; }
    @Override public int getPrecision(int column) throws SQLException { col(column); return 0; }
    @Override public int getScale(int column) throws SQLException { col(column); return 0; }
    @Override public String getTableName(int column) throws SQLException { col(column); return ""; }
    @Override public String getCatalogName(int column) throws SQLException { col(column); return ""; }

    @Override
    public int getColumnType(int column) throws SQLException {
        String dt = getColumnTypeName(column).toUpperCase(Locale.ROOT);
        if (dt.contains("INT") || dt.contains("BOOL")) return Types.BIGINT;
        if (dt.contains("REAL") || dt.contains("FLOA") || dt.contains("DOUB")) return Types.DOUBLE;
        if (dt.contains("DEC") || dt.contains("NUM")) return Types.NUMERIC;
        if (dt.contains("BLOB") || dt.contains("BIN") || dt.contains("BYTE")) return Types.BLOB;
        if (dt.contains("CHAR") || dt.contains("CLOB") || dt.contains("TEXT") || dt.contains("DATE") || dt.contains("TIME")) {
            return Types.VARCHAR;
        }
        return Types.OTHER;
    }

    @Override
    public String getColumnTypeName(int column) throws SQLException {
        WireProtocol.ColumnDef c = col(column);
        if (c.declType != null && !c.declType.isEmpty()) {
            return c.declType.toUpperCase(Locale.ROOT);
        }
        int idx = column - 1;
        for (Object[] row : rows) {
            if (idx < row.length && row[idx] != null) {
                Object v = row[idx];
                if (v instanceof Long || v instanceof Integer) return "INTEGER";
                if (v instanceof Double || v instanceof Float) return "REAL";
                if (v instanceof String) return "TEXT";
                if (v instanceof byte[]) return "BLOB";
            }
        }
        return "TEXT";
    }

    @Override public boolean isReadOnly(int column) throws SQLException { col(column); return false; }
    @Override public boolean isWritable(int column) throws SQLException { col(column); return true; }
    @Override public boolean isDefinitelyWritable(int column) throws SQLException { col(column); return false; }

    @Override
    public String getColumnClassName(int column) throws SQLException {
        switch (getColumnType(column)) {
            case Types.BIGINT:
            case Types.INTEGER: return Long.class.getName();
            case Types.DOUBLE:
            case Types.REAL:
            case Types.NUMERIC: return Double.class.getName();
            case Types.BLOB: return byte[].class.getName();
            case Types.VARCHAR: return String.class.getName();
            default: return Object.class.getName();
        }
    }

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
