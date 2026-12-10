package com.yuhuotech.rustsql;

import javax.net.ssl.SSLContext;
import javax.sql.DataSource;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.Properties;
import java.util.logging.Logger;

/**
 * Standard {@link javax.sql.DataSource} implementation for Spring Boot, HikariCP, MyBatis, and Jakarta EE.
 */
public class RustSqlDataSource implements DataSource {
    private String url;
    private String user;
    private String password;
    private int loginTimeoutSec = 10;
    private boolean loginTimeoutExplicit = false;
    private SSLContext sslContext;
    private Path caPemPath;
    private PrintWriter logWriter;

    public RustSqlDataSource() {}

    public RustSqlDataSource(String url) {
        this.url = url;
    }

    public String getUrl() { return url; }
    public void setUrl(String url) { this.url = url; }

    public String getUser() { return user; }
    public void setUser(String user) { this.user = user; }

    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }

    public SSLContext getSslContext() { return sslContext; }
    public void setSslContext(SSLContext sslContext) { this.sslContext = sslContext; }

    public Path getCaPemPath() { return caPemPath; }
    public void setCaPemPath(Path caPemPath) { this.caPemPath = caPemPath; }

    @Override
    public Connection getConnection() throws SQLException {
        return getConnection(this.user, this.password);
    }

    @Override
    public Connection getConnection(String username, String password) throws SQLException {
        if (url == null || url.isEmpty()) {
            throw new SQLException("RustSqlDataSource url is not configured", "08001");
        }
        Properties props = new Properties();
        if (username != null) props.setProperty("user", username);
        if (password != null) props.setProperty("password", password);
        if (loginTimeoutExplicit && loginTimeoutSec > 0) {
            long ms = Math.min((long) loginTimeoutSec * 1000L, Integer.MAX_VALUE);
            props.setProperty("timeout_ms", String.valueOf(ms));
        }
        if (caPemPath != null) {
            props.setProperty("ca_pem", caPemPath.toString());
            props.setProperty("tls", "require");
        }
        WireProtocol.DsnConfig cfg = WireProtocol.parseDsn(url, props);
        WireProtocol wire = WireProtocol.connect(cfg, sslContext);
        return new RustSqlConnection(url, wire);
    }

    @Override
    public PrintWriter getLogWriter() {
        return logWriter;
    }

    @Override
    public void setLogWriter(PrintWriter out) {
        this.logWriter = out;
    }

    @Override
    public void setLoginTimeout(int seconds) {
        this.loginTimeoutSec = seconds;
        this.loginTimeoutExplicit = true;
    }

    @Override
    public int getLoginTimeout() {
        return loginTimeoutSec;
    }

    @Override
    public Logger getParentLogger() throws SQLFeatureNotSupportedException {
        throw new SQLFeatureNotSupportedException();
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
