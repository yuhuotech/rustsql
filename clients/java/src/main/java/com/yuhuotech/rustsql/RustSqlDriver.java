package com.yuhuotech.rustsql;

import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.Properties;
import java.util.logging.Logger;

/**
 * JDBC 4.3 Driver for RustSQL supporting {@code jdbc:rustsql://user:pass@host:6330/db}
 * and {@code rustsql://user:pass@host:6330/db}.
 */
public final class RustSqlDriver implements Driver {
    public static final int MAJOR_VERSION = 0;
    public static final int MINOR_VERSION = 1;

    static {
        try {
            DriverManager.registerDriver(new RustSqlDriver());
        } catch (SQLException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    @Override
    public boolean acceptsURL(String url) {
        if (url == null) return false;
        String trimmed = url.trim();
        return trimmed.startsWith("jdbc:rustsql://")
                || trimmed.startsWith("jdbc:rustsql:")
                || trimmed.startsWith("rustsql://");
    }

    @Override
    public Connection connect(String url, Properties info) throws SQLException {
        if (!acceptsURL(url)) {
            return null; // Per JDBC spec, return null when URL scheme is not ours
        }
        WireProtocol.DsnConfig cfg = WireProtocol.parseDsn(url, info);
        WireProtocol wire = WireProtocol.connect(cfg, null);
        return new RustSqlConnection(url, wire);
    }

    @Override
    public DriverPropertyInfo[] getPropertyInfo(String url, Properties info) {
        return new DriverPropertyInfo[]{
                new DriverPropertyInfo("user", info != null ? info.getProperty("user", "root") : "root"),
                new DriverPropertyInfo("password", info != null ? info.getProperty("password", "") : ""),
                new DriverPropertyInfo("tls", info != null ? info.getProperty("tls", "off") : "off"),
                new DriverPropertyInfo("ca_pem", info != null ? info.getProperty("ca_pem", "") : ""),
                new DriverPropertyInfo("timeout_ms", info != null ? info.getProperty("timeout_ms", "10000") : "10000")
        };
    }

    @Override
    public int getMajorVersion() {
        return MAJOR_VERSION;
    }

    @Override
    public int getMinorVersion() {
        return MINOR_VERSION;
    }

    @Override
    public boolean jdbcCompliant() {
        return false; // SQLite dialect follows SQLite typing semantics rather than strict SQL-92
    }

    @Override
    public Logger getParentLogger() throws SQLFeatureNotSupportedException {
        throw new SQLFeatureNotSupportedException("java.util.logging not used");
    }
}
