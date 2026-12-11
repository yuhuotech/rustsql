package com.yuhuotech.rustsql;

import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.sql.RowIdLifetime;
import java.sql.SQLException;
import java.sql.Types;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * JDBC {@link DatabaseMetaData} backed by live SQLite {@code sqlite_master} and {@code PRAGMA} introspection
 * for seamless Hibernate, MyBatis, jOOQ, Spring JDBC, and IDE metadata discovery.
 */
final class RustSqlDatabaseMetaData implements DatabaseMetaData {
    private final RustSqlConnection conn;

    RustSqlDatabaseMetaData(RustSqlConnection conn) {
        this.conn = conn;
    }

    private ResultSet emptyRs(String... colNames) {
        List<WireProtocol.ColumnDef> cols = new ArrayList<>(colNames.length);
        for (String n : colNames) cols.add(new WireProtocol.ColumnDef(n, "TEXT"));
        return new RustSqlResultSet(null, cols, List.of());
    }

    @Override
    public ResultSet getTables(String catalog, String schemaPattern, String tableNamePattern, String[] types) throws SQLException {
        List<WireProtocol.ColumnDef> cols = List.of(
                new WireProtocol.ColumnDef("TABLE_CAT", "TEXT"),
                new WireProtocol.ColumnDef("TABLE_SCHEM", "TEXT"),
                new WireProtocol.ColumnDef("TABLE_NAME", "TEXT"),
                new WireProtocol.ColumnDef("TABLE_TYPE", "TEXT"),
                new WireProtocol.ColumnDef("REMARKS", "TEXT"),
                new WireProtocol.ColumnDef("TYPE_CAT", "TEXT"),
                new WireProtocol.ColumnDef("TYPE_SCHEM", "TEXT"),
                new WireProtocol.ColumnDef("TYPE_NAME", "TEXT"),
                new WireProtocol.ColumnDef("SELF_REFERENCING_COL_NAME", "TEXT"),
                new WireProtocol.ColumnDef("REF_GENERATION", "TEXT")
        );
        if (tableNamePattern != null && tableNamePattern.isEmpty()) {
            return new RustSqlResultSet(null, cols, List.of());
        }
        String pat = tableNamePattern == null ? "%" : tableNamePattern;
        WireProtocol.QueryResponse resp = conn.wire().query(
                "SELECT name, type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rustsql_%' AND name LIKE ? ESCAPE '\\' ORDER BY type, name",
                List.of(pat),
                (byte) 2
        );
        List<Object[]> out = new ArrayList<>();
        for (Object[] r : resp.rows) {
            String name = String.valueOf(r[0]);
            String t = String.valueOf(r[1]).toUpperCase(Locale.ROOT);
            if (types != null && types.length > 0) {
                boolean match = false;
                for (String req : types) {
                    if (t.equalsIgnoreCase(req)) { match = true; break; }
                }
                if (!match) continue;
            }
            out.add(new Object[]{conn.getCatalog(), null, name, t, "", null, null, null, null, null});
        }
        return new RustSqlResultSet(null, cols, out);
    }

    @Override
    public ResultSet getColumns(String catalog, String schemaPattern, String tableNamePattern, String columnNamePattern) throws SQLException {
        List<WireProtocol.ColumnDef> cols = List.of(
                new WireProtocol.ColumnDef("TABLE_CAT", "TEXT"),
                new WireProtocol.ColumnDef("TABLE_SCHEM", "TEXT"),
                new WireProtocol.ColumnDef("TABLE_NAME", "TEXT"),
                new WireProtocol.ColumnDef("COLUMN_NAME", "TEXT"),
                new WireProtocol.ColumnDef("DATA_TYPE", "INTEGER"),
                new WireProtocol.ColumnDef("TYPE_NAME", "TEXT"),
                new WireProtocol.ColumnDef("COLUMN_SIZE", "INTEGER"),
                new WireProtocol.ColumnDef("BUFFER_LENGTH", "INTEGER"),
                new WireProtocol.ColumnDef("DECIMAL_DIGITS", "INTEGER"),
                new WireProtocol.ColumnDef("NUM_PREC_RADIX", "INTEGER"),
                new WireProtocol.ColumnDef("NULLABLE", "INTEGER"),
                new WireProtocol.ColumnDef("REMARKS", "TEXT"),
                new WireProtocol.ColumnDef("COLUMN_DEF", "TEXT"),
                new WireProtocol.ColumnDef("SQL_DATA_TYPE", "INTEGER"),
                new WireProtocol.ColumnDef("SQL_DATETIME_SUB", "INTEGER"),
                new WireProtocol.ColumnDef("CHAR_OCTET_LENGTH", "INTEGER"),
                new WireProtocol.ColumnDef("ORDINAL_POSITION", "INTEGER"),
                new WireProtocol.ColumnDef("IS_NULLABLE", "TEXT"),
                new WireProtocol.ColumnDef("SCOPE_CATALOG", "TEXT"),
                new WireProtocol.ColumnDef("SCOPE_SCHEMA", "TEXT"),
                new WireProtocol.ColumnDef("SCOPE_TABLE", "TEXT"),
                new WireProtocol.ColumnDef("SOURCE_DATA_TYPE", "INTEGER"),
                new WireProtocol.ColumnDef("IS_AUTOINCREMENT", "TEXT"),
                new WireProtocol.ColumnDef("IS_GENERATEDCOLUMN", "TEXT")
        );
        if ((tableNamePattern != null && tableNamePattern.isEmpty())
                || (columnNamePattern != null && columnNamePattern.isEmpty())) {
            return new RustSqlResultSet(null, cols, List.of());
        }
        String tblPat = tableNamePattern == null ? "%" : tableNamePattern;
        String colPat = columnNamePattern == null ? "%" : columnNamePattern;
        WireProtocol.QueryResponse tbls = conn.wire().query(
                "SELECT name FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rustsql_%' AND name LIKE ? ESCAPE '\\' ORDER BY name",
                List.of(tblPat),
                (byte) 2
        );
        List<Object[]> out = new ArrayList<>();
        for (Object[] tr : tbls.rows) {
            String tblName = String.valueOf(tr[0]);
            String escaped = tblName.replace("\"", "\"\"");
            WireProtocol.QueryResponse info = conn.wire().query("PRAGMA table_info(\"" + escaped + "\")", null, (byte) 2);
            for (Object[] cr : info.rows) {
                long cid = ((Number) cr[0]).longValue();
                String cname = String.valueOf(cr[1]);
                if (!sqlLikeMatch(cname, colPat)) continue;
                String dtype = cr[2] == null ? "TEXT" : String.valueOf(cr[2]).toUpperCase(Locale.ROOT);
                boolean notNull = cr[3] != null && ((Number) cr[3]).longValue() != 0;
                Object dflt = cr[4];
                int jdbcType = mapJdbcType(dtype);
                out.add(new Object[]{
                        conn.getCatalog(), null, tblName, cname, (long) jdbcType, dtype,
                        255L, null, 0L, 10L, (long) (notNull ? columnNoNulls : columnNullable),
                        "", dflt, null, null, 255L, cid + 1, notNull ? "NO" : "YES",
                        null, null, null, null, "", "NO"
                });
            }
        }
        return new RustSqlResultSet(null, cols, out);
    }

    @Override
    public ResultSet getPrimaryKeys(String catalog, String schema, String table) throws SQLException {
        List<WireProtocol.ColumnDef> cols = List.of(
                new WireProtocol.ColumnDef("TABLE_CAT", "TEXT"),
                new WireProtocol.ColumnDef("TABLE_SCHEM", "TEXT"),
                new WireProtocol.ColumnDef("TABLE_NAME", "TEXT"),
                new WireProtocol.ColumnDef("COLUMN_NAME", "TEXT"),
                new WireProtocol.ColumnDef("KEY_SEQ", "INTEGER"),
                new WireProtocol.ColumnDef("PK_NAME", "TEXT")
        );
        if (table == null || table.isEmpty()) return new RustSqlResultSet(null, cols, List.of());
        String escaped = table.replace("\"", "\"\"");
        WireProtocol.QueryResponse info = conn.wire().query("PRAGMA table_info(\"" + escaped + "\")", null, (byte) 2);
        List<Object[]> out = new ArrayList<>();
        for (Object[] cr : info.rows) {
            long pk = cr[5] == null ? 0 : ((Number) cr[5]).longValue();
            if (pk > 0) {
                out.add(new Object[]{conn.getCatalog(), null, table, String.valueOf(cr[1]), pk, "PRIMARY"});
            }
        }
        out.sort(Comparator.comparing(r -> String.valueOf(r[3])));
        return new RustSqlResultSet(null, cols, out);
    }

    @Override
    public ResultSet getTableTypes() {
        List<WireProtocol.ColumnDef> cols = List.of(new WireProtocol.ColumnDef("TABLE_TYPE", "TEXT"));
        return new RustSqlResultSet(null, cols, List.of(new Object[]{"TABLE"}, new Object[]{"VIEW"}));
    }

    @Override
    public ResultSet getCatalogs() throws SQLException {
        List<WireProtocol.ColumnDef> cols = List.of(new WireProtocol.ColumnDef("TABLE_CAT", "TEXT"));
        return new RustSqlResultSet(null, cols, List.<Object[]>of(new Object[]{conn.getCatalog()}));
    }

    @Override
    public ResultSet getSchemas() {
        return emptyRs("TABLE_SCHEM", "TABLE_CATALOG");
    }

    @Override
    public ResultSet getSchemas(String catalog, String schemaPattern) {
        return getSchemas();
    }

    @Override
    public ResultSet getTypeInfo() {
        List<WireProtocol.ColumnDef> cols = List.of(
                new WireProtocol.ColumnDef("TYPE_NAME", "TEXT"),
                new WireProtocol.ColumnDef("DATA_TYPE", "INTEGER"),
                new WireProtocol.ColumnDef("PRECISION", "INTEGER"),
                new WireProtocol.ColumnDef("LITERAL_PREFIX", "TEXT"),
                new WireProtocol.ColumnDef("LITERAL_SUFFIX", "TEXT"),
                new WireProtocol.ColumnDef("CREATE_PARAMS", "TEXT"),
                new WireProtocol.ColumnDef("NULLABLE", "INTEGER"),
                new WireProtocol.ColumnDef("CASE_SENSITIVE", "INTEGER"),
                new WireProtocol.ColumnDef("SEARCHABLE", "INTEGER"),
                new WireProtocol.ColumnDef("UNSIGNED_ATTRIBUTE", "INTEGER"),
                new WireProtocol.ColumnDef("FIXED_PREC_SCALE", "INTEGER"),
                new WireProtocol.ColumnDef("AUTO_INCREMENT", "INTEGER"),
                new WireProtocol.ColumnDef("LOCAL_TYPE_NAME", "TEXT"),
                new WireProtocol.ColumnDef("MINIMUM_SCALE", "INTEGER"),
                new WireProtocol.ColumnDef("MAXIMUM_SCALE", "INTEGER"),
                new WireProtocol.ColumnDef("SQL_DATA_TYPE", "INTEGER"),
                new WireProtocol.ColumnDef("SQL_DATETIME_SUB", "INTEGER"),
                new WireProtocol.ColumnDef("NUM_PREC_RADIX", "INTEGER")
        );
        List<Object[]> rows = List.of(
                new Object[]{"INTEGER", (long) Types.BIGINT, 19L, null, null, null, 1L, 0L, 3L, 0L, 0L, 1L, "INTEGER", 0L, 0L, 0L, 0L, 10L},
                new Object[]{"REAL", (long) Types.DOUBLE, 15L, null, null, null, 1L, 0L, 3L, 0L, 0L, 0L, "REAL", 0L, 0L, 0L, 0L, 10L},
                new Object[]{"TEXT", (long) Types.VARCHAR, 65535L, "'", "'", null, 1L, 1L, 3L, 0L, 0L, 0L, "TEXT", 0L, 0L, 0L, 0L, 10L},
                new Object[]{"BLOB", (long) Types.BLOB, 65535L, "X'", "'", null, 1L, 0L, 3L, 0L, 0L, 0L, "BLOB", 0L, 0L, 0L, 0L, 10L}
        );
        return new RustSqlResultSet(null, cols, rows);
    }

    private static int mapJdbcType(String dt) {
        if (dt.contains("INT") || dt.contains("BOOL")) return Types.BIGINT;
        if (dt.contains("REAL") || dt.contains("FLOA") || dt.contains("DOUB")) return Types.DOUBLE;
        if (dt.contains("DEC") || dt.contains("NUM")) return Types.NUMERIC;
        if (dt.contains("BLOB") || dt.contains("BIN")) return Types.BLOB;
        return Types.VARCHAR;
    }

    static boolean sqlLikeMatch(String text, String pattern) {
        if (pattern == null || "%".equals(pattern)) return true;
        if (text == null) return false;
        StringBuilder regex = new StringBuilder("^");
        for (int i = 0; i < pattern.length(); i++) {
            char ch = pattern.charAt(i);
            if (ch == '\\' && i + 1 < pattern.length()) {
                regex.append(Pattern.quote(String.valueOf(pattern.charAt(++i))));
            } else if (ch == '%') {
                regex.append(".*");
            } else if (ch == '_') {
                regex.append('.');
            } else {
                regex.append(Pattern.quote(String.valueOf(ch)));
            }
        }
        regex.append('$');
        return Pattern.compile(regex.toString(), Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE | Pattern.DOTALL)
                .matcher(text)
                .matches();
    }

    @Override public Connection getConnection() { return conn; }
    @Override public String getURL() { return WireProtocol.redactUrl(conn.url()); }
    @Override public String getUserName() { return conn.wire().username; }
    @Override public String getDatabaseProductName() { return "RustSQL (SQLite + DataFusion)"; }
    @Override public String getDatabaseProductVersion() { return "0.1.0"; }
    @Override public String getDriverName() { return "RustSQL Native JDBC Driver"; }
    @Override public String getDriverVersion() { return "0.1.0"; }
    @Override public int getDriverMajorVersion() { return RustSqlDriver.MAJOR_VERSION; }
    @Override public int getDriverMinorVersion() { return RustSqlDriver.MINOR_VERSION; }
    @Override public int getDatabaseMajorVersion() { return 0; }
    @Override public int getDatabaseMinorVersion() { return 1; }
    @Override public int getJDBCMajorVersion() { return 4; }
    @Override public int getJDBCMinorVersion() { return 3; }
    @Override public int getSQLStateType() { return sqlStateSQL; }
    @Override public String getIdentifierQuoteString() { return "\""; }
    @Override public String getSQLKeywords() { return "PRAGMA,VACUUM,REINDEX,ATTACH,DETACH,EXPLAIN"; }
    @Override public String getNumericFunctions() { return "ABS,ROUND,CEIL,FLOOR,RANDOM"; }
    @Override public String getStringFunctions() { return "LENGTH,LOWER,UPPER,SUBSTR,TRIM,LTRIM,RTRIM,REPLACE,INSTR,PRINTF"; }
    @Override public String getSystemFunctions() { return "COALESCE,IFNULL,IIF,NULLIF,TYPEOF,TOTAL"; }
    @Override public String getTimeDateFunctions() { return "DATE,TIME,DATETIME,JULIANDAY,UNIXEPOCH,STRFTIME"; }
    @Override public String getSearchStringEscape() { return "\\"; }
    @Override public String getExtraNameCharacters() { return ""; }
    @Override public String getSchemaTerm() { return "schema"; }
    @Override public String getProcedureTerm() { return "procedure"; }
    @Override public String getCatalogTerm() { return "database"; }
    @Override public String getCatalogSeparator() { return "."; }

    @Override public boolean allProceduresAreCallable() { return false; }
    @Override public boolean allTablesAreSelectable() { return true; }
    @Override public boolean isReadOnly() throws SQLException { return conn.isReadOnly(); }
    @Override public boolean nullsAreSortedHigh() { return false; }
    @Override public boolean nullsAreSortedLow() { return true; }
    @Override public boolean nullsAreSortedAtStart() { return false; }
    @Override public boolean nullsAreSortedAtEnd() { return false; }
    @Override public boolean usesLocalFiles() { return false; }
    @Override public boolean usesLocalFilePerTable() { return false; }
    @Override public boolean supportsMixedCaseIdentifiers() { return true; }
    @Override public boolean storesUpperCaseIdentifiers() { return false; }
    @Override public boolean storesLowerCaseIdentifiers() { return false; }
    @Override public boolean storesMixedCaseIdentifiers() { return true; }
    @Override public boolean supportsMixedCaseQuotedIdentifiers() { return true; }
    @Override public boolean storesUpperCaseQuotedIdentifiers() { return false; }
    @Override public boolean storesLowerCaseQuotedIdentifiers() { return false; }
    @Override public boolean storesMixedCaseQuotedIdentifiers() { return true; }
    @Override public boolean supportsAlterTableWithAddColumn() { return true; }
    @Override public boolean supportsAlterTableWithDropColumn() { return true; }
    @Override public boolean supportsColumnAliasing() { return true; }
    @Override public boolean nullPlusNonNullIsNull() { return true; }
    @Override public boolean supportsConvert() { return false; }
    @Override public boolean supportsConvert(int fromType, int toType) { return false; }
    @Override public boolean supportsTableCorrelationNames() { return true; }
    @Override public boolean supportsDifferentTableCorrelationNames() { return false; }
    @Override public boolean supportsExpressionsInOrderBy() { return true; }
    @Override public boolean supportsOrderByUnrelated() { return true; }
    @Override public boolean supportsGroupBy() { return true; }
    @Override public boolean supportsGroupByUnrelated() { return true; }
    @Override public boolean supportsGroupByBeyondSelect() { return true; }
    @Override public boolean supportsLikeEscapeClause() { return true; }
    @Override public boolean supportsMultipleResultSets() { return false; }
    @Override public boolean supportsMultipleTransactions() { return true; }
    @Override public boolean supportsNonNullableColumns() { return true; }
    @Override public boolean supportsMinimumSQLGrammar() { return true; }
    @Override public boolean supportsCoreSQLGrammar() { return true; }
    @Override public boolean supportsExtendedSQLGrammar() { return false; }
    @Override public boolean supportsANSI92EntryLevelSQL() { return true; }
    @Override public boolean supportsANSI92IntermediateSQL() { return false; }
    @Override public boolean supportsANSI92FullSQL() { return false; }
    @Override public boolean supportsIntegrityEnhancementFacility() { return true; }
    @Override public boolean supportsOuterJoins() { return true; }
    @Override public boolean supportsFullOuterJoins() { return true; }
    @Override public boolean supportsLimitedOuterJoins() { return true; }
    @Override public boolean isCatalogAtStart() { return true; }
    @Override public boolean supportsSchemasInDataManipulation() { return false; }
    @Override public boolean supportsSchemasInProcedureCalls() { return false; }
    @Override public boolean supportsSchemasInTableDefinitions() { return false; }
    @Override public boolean supportsSchemasInIndexDefinitions() { return false; }
    @Override public boolean supportsSchemasInPrivilegeDefinitions() { return false; }
    @Override public boolean supportsCatalogsInDataManipulation() { return false; }
    @Override public boolean supportsCatalogsInProcedureCalls() { return false; }
    @Override public boolean supportsCatalogsInTableDefinitions() { return false; }
    @Override public boolean supportsCatalogsInIndexDefinitions() { return false; }
    @Override public boolean supportsCatalogsInPrivilegeDefinitions() { return false; }
    @Override public boolean supportsPositionedDelete() { return false; }
    @Override public boolean supportsPositionedUpdate() { return false; }
    @Override public boolean supportsSelectForUpdate() { return false; }
    @Override public boolean supportsStoredProcedures() { return false; }
    @Override public boolean supportsSubqueriesInComparisons() { return true; }
    @Override public boolean supportsSubqueriesInExists() { return true; }
    @Override public boolean supportsSubqueriesInIns() { return true; }
    @Override public boolean supportsSubqueriesInQuantifieds() { return false; }
    @Override public boolean supportsCorrelatedSubqueries() { return true; }
    @Override public boolean supportsUnion() { return true; }
    @Override public boolean supportsUnionAll() { return true; }
    @Override public boolean supportsOpenCursorsAcrossCommit() { return false; }
    @Override public boolean supportsOpenCursorsAcrossRollback() { return false; }
    @Override public boolean supportsOpenStatementsAcrossCommit() { return true; }
    @Override public boolean supportsOpenStatementsAcrossRollback() { return true; }
    @Override public int getMaxBinaryLiteralLength() { return 0; }
    @Override public int getMaxCharLiteralLength() { return 0; }
    @Override public int getMaxColumnNameLength() { return 0; }
    @Override public int getMaxColumnsInGroupBy() { return 0; }
    @Override public int getMaxColumnsInIndex() { return 0; }
    @Override public int getMaxColumnsInOrderBy() { return 0; }
    @Override public int getMaxColumnsInSelect() { return 0; }
    @Override public int getMaxColumnsInTable() { return 2000; }
    @Override public int getMaxConnections() { return 0; }
    @Override public int getMaxCursorNameLength() { return 0; }
    @Override public int getMaxIndexLength() { return 0; }
    @Override public int getMaxSchemaNameLength() { return 0; }
    @Override public int getMaxProcedureNameLength() { return 0; }
    @Override public int getMaxCatalogNameLength() { return 0; }
    @Override public int getMaxRowSize() { return 0; }
    @Override public boolean doesMaxRowSizeIncludeBlobs() { return false; }
    @Override public int getMaxStatementLength() { return 0; }
    @Override public int getMaxStatements() { return 0; }
    @Override public int getMaxTableNameLength() { return 0; }
    @Override public int getMaxTablesInSelect() { return 64; }
    @Override public int getMaxUserNameLength() { return 0; }
    @Override public int getDefaultTransactionIsolation() { return Connection.TRANSACTION_SERIALIZABLE; }
    @Override public boolean supportsTransactions() { return true; }
    @Override public boolean supportsTransactionIsolationLevel(int level) { return level == Connection.TRANSACTION_SERIALIZABLE || level == Connection.TRANSACTION_READ_UNCOMMITTED; }
    @Override public boolean supportsDataDefinitionAndDataManipulationTransactions() { return true; }
    @Override public boolean supportsDataManipulationTransactionsOnly() { return false; }
    @Override public boolean dataDefinitionCausesTransactionCommit() { return false; }
    @Override public boolean dataDefinitionIgnoredInTransactions() { return false; }
    @Override public boolean supportsResultSetType(int type) { return type == ResultSet.TYPE_FORWARD_ONLY || type == ResultSet.TYPE_SCROLL_INSENSITIVE; }
    @Override public boolean supportsResultSetConcurrency(int type, int concurrency) { return concurrency == ResultSet.CONCUR_READ_ONLY; }
    @Override public boolean ownUpdatesAreVisible(int type) { return false; }
    @Override public boolean ownDeletesAreVisible(int type) { return false; }
    @Override public boolean ownInsertsAreVisible(int type) { return false; }
    @Override public boolean othersUpdatesAreVisible(int type) { return false; }
    @Override public boolean othersDeletesAreVisible(int type) { return false; }
    @Override public boolean othersInsertsAreVisible(int type) { return false; }
    @Override public boolean updatesAreDetected(int type) { return false; }
    @Override public boolean deletesAreDetected(int type) { return false; }
    @Override public boolean insertsAreDetected(int type) { return false; }
    @Override public boolean supportsBatchUpdates() { return true; }
    @Override public boolean supportsSavepoints() { return true; }
    @Override public boolean supportsNamedParameters() { return false; }
    @Override public boolean supportsMultipleOpenResults() { return false; }
    @Override public boolean supportsGetGeneratedKeys() { return true; }
    @Override public boolean supportsResultSetHoldability(int holdability) { return holdability == ResultSet.CLOSE_CURSORS_AT_COMMIT; }
    @Override public int getResultSetHoldability() { return ResultSet.CLOSE_CURSORS_AT_COMMIT; }
    @Override public boolean locatorsUpdateCopy() { return false; }
    @Override public boolean supportsStatementPooling() { return false; }
    @Override public RowIdLifetime getRowIdLifetime() { return RowIdLifetime.ROWID_UNSUPPORTED; }
    @Override public boolean supportsStoredFunctionsUsingCallSyntax() { return false; }
    @Override public boolean autoCommitFailureClosesAllResultSets() { return false; }
    @Override public boolean generatedKeyAlwaysReturned() { return true; }

    @Override public ResultSet getProcedures(String c, String s, String p) { return emptyRs("PROCEDURE_CAT", "PROCEDURE_SCHEM", "PROCEDURE_NAME", "RESERVED1", "RESERVED2", "RESERVED3", "REMARKS", "PROCEDURE_TYPE", "SPECIFIC_NAME"); }
    @Override public ResultSet getProcedureColumns(String c, String s, String p, String col) { return emptyRs("PROCEDURE_CAT", "PROCEDURE_SCHEM", "PROCEDURE_NAME", "COLUMN_NAME", "COLUMN_TYPE", "DATA_TYPE", "TYPE_NAME", "PRECISION", "LENGTH", "SCALE", "RADIX", "NULLABLE", "REMARKS", "COLUMN_DEF", "SQL_DATA_TYPE", "SQL_DATETIME_SUB", "CHAR_OCTET_LENGTH", "ORDINAL_POSITION", "IS_NULLABLE", "SPECIFIC_NAME"); }
    @Override public ResultSet getColumnPrivileges(String c, String s, String t, String col) { return emptyRs("TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "COLUMN_NAME", "GRANTOR", "GRANTEE", "PRIVILEGE", "IS_GRANTABLE"); }
    @Override public ResultSet getTablePrivileges(String c, String s, String t) { return emptyRs("TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "GRANTOR", "GRANTEE", "PRIVILEGE", "IS_GRANTABLE"); }
    @Override public ResultSet getBestRowIdentifier(String c, String s, String t, int sc, boolean n) { return emptyRs("SCOPE", "COLUMN_NAME", "DATA_TYPE", "TYPE_NAME", "COLUMN_SIZE", "BUFFER_LENGTH", "DECIMAL_DIGITS", "PSEUDO_COLUMN"); }
    @Override public ResultSet getVersionColumns(String c, String s, String t) { return emptyRs("SCOPE", "COLUMN_NAME", "DATA_TYPE", "TYPE_NAME", "COLUMN_SIZE", "BUFFER_LENGTH", "DECIMAL_DIGITS", "PSEUDO_COLUMN"); }
    private static long mapForeignKeyAction(Object raw) {
        if (raw == null) return importedKeyNoAction;
        String action = String.valueOf(raw).trim().toUpperCase(Locale.ROOT);
        switch (action) {
            case "CASCADE": return importedKeyCascade;
            case "SET NULL": return importedKeySetNull;
            case "SET DEFAULT": return importedKeySetDefault;
            case "RESTRICT": return importedKeyRestrict;
            default: return importedKeyNoAction;
        }
    }

    @Override
    public ResultSet getImportedKeys(String catalog, String schema, String table) throws SQLException {
        List<WireProtocol.ColumnDef> cols = List.of(
                new WireProtocol.ColumnDef("PKTABLE_CAT", "TEXT"),
                new WireProtocol.ColumnDef("PKTABLE_SCHEM", "TEXT"),
                new WireProtocol.ColumnDef("PKTABLE_NAME", "TEXT"),
                new WireProtocol.ColumnDef("PKCOLUMN_NAME", "TEXT"),
                new WireProtocol.ColumnDef("FKTABLE_CAT", "TEXT"),
                new WireProtocol.ColumnDef("FKTABLE_SCHEM", "TEXT"),
                new WireProtocol.ColumnDef("FKTABLE_NAME", "TEXT"),
                new WireProtocol.ColumnDef("FKCOLUMN_NAME", "TEXT"),
                new WireProtocol.ColumnDef("KEY_SEQ", "INTEGER"),
                new WireProtocol.ColumnDef("UPDATE_RULE", "INTEGER"),
                new WireProtocol.ColumnDef("DELETE_RULE", "INTEGER"),
                new WireProtocol.ColumnDef("FK_NAME", "TEXT"),
                new WireProtocol.ColumnDef("PK_NAME", "TEXT"),
                new WireProtocol.ColumnDef("DEFERRABILITY", "INTEGER")
        );
        if (table == null || table.isEmpty()) {
            return new RustSqlResultSet(null, cols, List.of());
        }
        String escaped = table.replace("\"", "\"\"");
        WireProtocol.QueryResponse fks = conn.wire().query("PRAGMA foreign_key_list(\"" + escaped + "\")", null, (byte) 2);
        String cat = conn.getCatalog();
        List<Object[]> out = new ArrayList<>();
        for (Object[] r : fks.rows) {
            // PRAGMA foreign_key_list: id, seq, table, from, to, on_update, on_delete, match
            long fkId = r[0] == null ? 0L : ((Number) r[0]).longValue();
            long seq = r[1] == null ? 0L : ((Number) r[1]).longValue();
            String pkTable = r[2] == null ? "" : String.valueOf(r[2]);
            String fkCol = r[3] == null ? "" : String.valueOf(r[3]);
            String pkCol = r[4] == null ? null : String.valueOf(r[4]);
            long onUpdate = mapForeignKeyAction(r[5]);
            long onDelete = mapForeignKeyAction(r[6]);
            out.add(new Object[]{
                    cat, null, pkTable, pkCol,
                    cat, null, table, fkCol,
                    seq + 1L, onUpdate, onDelete,
                    "fk_" + table + "_" + fkId, null, (long) importedKeyNotDeferrable
            });
        }
        return new RustSqlResultSet(null, cols, out);
    }

    @Override public ResultSet getExportedKeys(String c, String s, String t) { return emptyRs("PKTABLE_CAT", "PKTABLE_SCHEM", "PKTABLE_NAME", "PKCOLUMN_NAME", "FKTABLE_CAT", "FKTABLE_SCHEM", "FKTABLE_NAME", "FKCOLUMN_NAME", "KEY_SEQ", "UPDATE_RULE", "DELETE_RULE", "FK_NAME", "PK_NAME", "DEFERRABILITY"); }
    @Override public ResultSet getCrossReference(String pc, String ps, String pt, String fc, String fs, String ft) { return emptyRs("PKTABLE_CAT", "PKTABLE_SCHEM", "PKTABLE_NAME", "PKCOLUMN_NAME", "FKTABLE_CAT", "FKTABLE_SCHEM", "FKTABLE_NAME", "FKCOLUMN_NAME", "KEY_SEQ", "UPDATE_RULE", "DELETE_RULE", "FK_NAME", "PK_NAME", "DEFERRABILITY"); }

    @Override
    public ResultSet getIndexInfo(String catalog, String schema, String table, boolean unique, boolean approximate) throws SQLException {
        List<WireProtocol.ColumnDef> cols = List.of(
                new WireProtocol.ColumnDef("TABLE_CAT", "TEXT"),
                new WireProtocol.ColumnDef("TABLE_SCHEM", "TEXT"),
                new WireProtocol.ColumnDef("TABLE_NAME", "TEXT"),
                new WireProtocol.ColumnDef("NON_UNIQUE", "INTEGER"),
                new WireProtocol.ColumnDef("INDEX_QUALIFIER", "TEXT"),
                new WireProtocol.ColumnDef("INDEX_NAME", "TEXT"),
                new WireProtocol.ColumnDef("TYPE", "INTEGER"),
                new WireProtocol.ColumnDef("ORDINAL_POSITION", "INTEGER"),
                new WireProtocol.ColumnDef("COLUMN_NAME", "TEXT"),
                new WireProtocol.ColumnDef("ASC_OR_DESC", "TEXT"),
                new WireProtocol.ColumnDef("CARDINALITY", "INTEGER"),
                new WireProtocol.ColumnDef("PAGES", "INTEGER"),
                new WireProtocol.ColumnDef("FILTER_CONDITION", "TEXT")
        );
        if (table == null || table.isEmpty()) {
            return new RustSqlResultSet(null, cols, List.of());
        }
        String escapedTable = table.replace("\"", "\"\"");
        WireProtocol.QueryResponse idxList = conn.wire().query("PRAGMA index_list(\"" + escapedTable + "\")", null, (byte) 2);
        String cat = conn.getCatalog();
        List<Object[]> out = new ArrayList<>();
        for (Object[] idxRow : idxList.rows) {
            // PRAGMA index_list: seq, name, unique, origin, partial
            String idxName = idxRow[1] == null ? "" : String.valueOf(idxRow[1]);
            boolean isUnique = idxRow[2] != null && ((Number) idxRow[2]).longValue() != 0L;
            if (unique && !isUnique) continue;
            String escapedIdx = idxName.replace("\"", "\"\"");
            WireProtocol.QueryResponse idxCols = conn.wire().query("PRAGMA index_info(\"" + escapedIdx + "\")", null, (byte) 2);
            for (Object[] colRow : idxCols.rows) {
                // PRAGMA index_info: seqno, cid, name
                long seqno = colRow[0] == null ? 0L : ((Number) colRow[0]).longValue();
                String colName = colRow[2] == null ? null : String.valueOf(colRow[2]);
                out.add(new Object[]{
                        cat, null, table, isUnique ? 0L : 1L,
                        cat, idxName, (long) tableIndexOther, seqno + 1L,
                        colName, "A", 0L, 0L, null
                });
            }
        }
        return new RustSqlResultSet(null, cols, out);
    }
    @Override public ResultSet getUDTs(String c, String s, String t, int[] types) { return emptyRs("TYPE_CAT", "TYPE_SCHEM", "TYPE_NAME"); }
    @Override public ResultSet getSuperTypes(String c, String s, String t) { return emptyRs("TYPE_CAT", "TYPE_SCHEM", "TYPE_NAME"); }
    @Override public ResultSet getSuperTables(String c, String s, String t) { return emptyRs("TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME"); }
    @Override public ResultSet getAttributes(String c, String s, String t, String a) { return emptyRs("TYPE_CAT", "TYPE_SCHEM", "TYPE_NAME", "ATTR_NAME"); }
    @Override public ResultSet getClientInfoProperties() { return emptyRs("NAME", "MAX_LEN", "DEFAULT_VALUE", "DESCRIPTION"); }
    @Override public ResultSet getFunctions(String c, String s, String f) { return emptyRs("FUNCTION_CAT", "FUNCTION_SCHEM", "FUNCTION_NAME"); }
    @Override public ResultSet getFunctionColumns(String c, String s, String f, String col) { return emptyRs("FUNCTION_CAT", "FUNCTION_SCHEM", "FUNCTION_NAME", "COLUMN_NAME"); }
    @Override public ResultSet getPseudoColumns(String c, String s, String t, String col) { return emptyRs("TABLE_CAT", "TABLE_SCHEM", "TABLE_NAME", "COLUMN_NAME"); }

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
