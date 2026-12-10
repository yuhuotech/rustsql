package com.yuhuotech.rustsql;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.SQLNonTransientConnectionException;
import java.sql.SQLSyntaxErrorException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

/**
 * Native RustSQL v1 binary wire protocol client (pure JDK, zero third-party dependencies).
 */
final class WireProtocol implements AutoCloseable {
    static final int PROTO_VERSION = 1;
    static final int MAX_PAYLOAD_LEN = 64 * 1024 * 1024;
    static final byte FLAG_COMPRESSED = 0x01;
    static final byte FLAG_ARROW_IPC = 0x02;
    static final byte FLAG_MORE = 0x04;

    static final byte MSG_AUTH_HELLO = 0x01;
    static final byte MSG_AUTH_CHALLENGE = 0x02;
    static final byte MSG_AUTH_RESPONSE = 0x03;
    static final byte MSG_AUTH_OK = 0x04;
    static final byte MSG_QUERY = 0x10;
    static final byte MSG_PREPARE = 0x11;
    static final byte MSG_PREPARE_OK = 0x12;
    static final byte MSG_EXECUTE = 0x13;
    static final byte MSG_CLOSE_STMT = 0x14;
    static final byte MSG_RESULT_HEADER = 0x20;
    static final byte MSG_ROW_CHUNK = 0x21;
    static final byte MSG_RESULT_END = 0x22;
    static final byte MSG_ERROR = 0x30;
    static final byte MSG_PING = 0x40;
    static final byte MSG_PONG = 0x41;
    static final byte MSG_USE_DB = 0x42;
    static final byte MSG_DUMP_DB = 0x43;
    static final byte MSG_DUMP_CHUNK = 0x44;

    static final class DsnConfig {
        final String host;
        final int port;
        final String username;
        final String password;
        final String database;
        final int timeoutMs;
        final byte engineHint;
        final String tlsMode;
        final String caPemPath;

        DsnConfig(String host, int port, String username, String password, String database,
                  int timeoutMs, byte engineHint, String tlsMode, String caPemPath) {
            this.host = host;
            this.port = port;
            this.username = username;
            this.password = password;
            this.database = database;
            this.timeoutMs = timeoutMs;
            this.engineHint = engineHint;
            this.tlsMode = tlsMode;
            this.caPemPath = caPemPath;
        }
    }

    static final class ColumnDef {
        final String name;
        final String declType;

        ColumnDef(String name, String declType) {
            this.name = name;
            this.declType = declType;
        }
    }

    static final class QueryResponse {
        final List<ColumnDef> columns;
        final List<Object[]> rows;
        final boolean hasResultSet;
        final long rowsAffected;
        final long lastInsertRowid;
        final String engine;
        final long elapsedUs;

        QueryResponse(List<ColumnDef> columns, List<Object[]> rows, boolean hasResultSet,
                      long rowsAffected, long lastInsertRowid, String engine, long elapsedUs) {
            this.columns = columns;
            this.rows = rows;
            this.hasResultSet = hasResultSet;
            this.rowsAffected = rowsAffected;
            this.lastInsertRowid = lastInsertRowid;
            this.engine = engine;
            this.elapsedUs = elapsedUs;
        }
    }

    static final class PreparedInfo {
        final int stmtId;
        final int paramCount;

        PreparedInfo(int stmtId, int paramCount) {
            this.stmtId = stmtId;
            this.paramCount = paramCount;
        }
    }

    static final class Frame {
        final byte msgType;
        final byte flags;
        final byte[] payload;

        Frame(byte msgType, byte flags, byte[] payload) {
            this.msgType = msgType;
            this.flags = flags;
            this.payload = payload;
        }
    }

    private final Socket socket;
    private final DataInputStream in;
    private final DataOutputStream out;
    final long sessionId;
    final String username;
    volatile String database;
    final byte defaultEngineHint;
    volatile String lastEngine = "SQLITE";
    volatile long lastElapsedUs = 0;
    private volatile int networkTimeoutMs;
    private volatile boolean closed = false;

    static DsnConfig parseDsn(String rawUrl, Properties info) throws SQLException {
        if (rawUrl == null) {
            throw new SQLException("RustSQL URL cannot be null", "08001");
        }
        String normalized = rawUrl.trim();
        if (normalized.startsWith("jdbc:rustsql://")) {
            normalized = normalized.substring("jdbc:".length());
        } else if (normalized.startsWith("jdbc:rustsql:")) {
            normalized = "rustsql://" + normalized.substring("jdbc:rustsql:".length());
        }
        if (!normalized.startsWith("rustsql://")) {
            throw new SQLException("Unsupported RustSQL URL scheme: " + redactUrl(rawUrl), "08001");
        }

        URI uri;
        try {
            uri = URI.create(normalized);
        } catch (IllegalArgumentException e) {
            throw new SQLException("Invalid RustSQL URL syntax: " + redactUrl(rawUrl), "08001");
        }

        String host = uri.getHost();
        if (host == null || host.isEmpty()) {
            throw new SQLException("Missing host in RustSQL URL: " + redactUrl(rawUrl), "08001");
        }
        if (host.startsWith("[") && host.endsWith("]") && host.length() >= 2) {
            host = host.substring(1, host.length() - 1);
        }
        int rawPort = uri.getPort();
        if (rawPort == 0 || rawPort > 65535) {
            throw new SQLException("Invalid port in RustSQL URL: " + rawPort, "08001");
        }
        int port = rawPort > 0 ? rawPort : 6330;

        String user = "root";
        String password = "";
        String rawUserInfo = uri.getRawUserInfo();
        if (rawUserInfo != null && !rawUserInfo.isEmpty()) {
            int colon = rawUserInfo.indexOf(':');
            if (colon >= 0) {
                String u = percentDecode(rawUserInfo.substring(0, colon));
                if (!u.isEmpty()) user = u;
                password = percentDecode(rawUserInfo.substring(colon + 1));
            } else {
                String u = percentDecode(rawUserInfo);
                if (!u.isEmpty()) user = u;
            }
        }

        String rawPath = uri.getRawPath();
        String db = "default";
        if (rawPath != null && !rawPath.isEmpty()) {
            String trimmed = rawPath.startsWith("/") ? rawPath.substring(1) : rawPath;
            int slash = trimmed.indexOf('/');
            if (slash >= 0) trimmed = trimmed.substring(0, slash);
            trimmed = percentDecode(trimmed);
            if (!trimmed.isEmpty()) db = trimmed;
        }

        Map<String, String> query = parseQuery(uri.getRawQuery());
        int timeoutMs = 10_000;
        if (query.containsKey("timeout_ms")) {
            timeoutMs = parsePositiveTimeoutMs(query.get("timeout_ms"));
        }
        String eng = query.getOrDefault("engine", "auto").toLowerCase(Locale.ROOT);
        String tlsMode = query.getOrDefault("tls", "off").toLowerCase(Locale.ROOT);
        String caPem = null;
        if (query.containsKey("ca_pem")) {
            caPem = query.get("ca_pem");
            if (caPem == null || caPem.isEmpty()) {
                throw new SQLException("ca_pem cannot be empty", "08001");
            }
        }

        if (info != null) {
            if (info.getProperty("user") != null && !info.getProperty("user").isEmpty()) {
                user = info.getProperty("user");
            }
            if (info.getProperty("password") != null) {
                password = info.getProperty("password");
            }
            if (info.getProperty("tls") != null) {
                tlsMode = info.getProperty("tls").toLowerCase(Locale.ROOT);
            }
            if (info.getProperty("ca_pem") != null) {
                caPem = info.getProperty("ca_pem");
                if (caPem.isEmpty()) {
                    throw new SQLException("ca_pem cannot be empty", "08001");
                }
            }
            if (info.getProperty("engine") != null) {
                eng = info.getProperty("engine").toLowerCase(Locale.ROOT);
            }
            if (info.getProperty("timeout_ms") != null) {
                timeoutMs = parsePositiveTimeoutMs(info.getProperty("timeout_ms"));
            }
        }

        byte hint = parseEngineHint(eng);
        tlsMode = normalizeTlsMode(tlsMode);

        return new DsnConfig(host, port, user, password, db, timeoutMs, hint, tlsMode, caPem);
    }

    private static int parsePositiveTimeoutMs(String raw) throws SQLException {
        try {
            int v = Integer.parseInt(raw.trim());
            if (v <= 0) {
                throw new SQLException("timeout_ms must be > 0, got: " + raw, "08001");
            }
            return v;
        } catch (NumberFormatException e) {
            throw new SQLException("Invalid timeout_ms value: " + raw, "08001", e);
        }
    }

    private static byte parseEngineHint(String eng) throws SQLException {
        switch (eng) {
            case "":
            case "auto":
                return 0;
            case "olap":
                return 1;
            case "sqlite":
                return 2;
            default:
                throw new SQLException("Unsupported RustSQL engine hint: " + eng, "08001");
        }
    }

    private static String normalizeTlsMode(String raw) throws SQLException {
        switch (raw) {
            case "":
            case "off":
            case "false":
            case "0":
                return "off";
            case "require":
            case "on":
            case "true":
            case "1":
                return "require";
            case "prefer":
                return "prefer";
            case "insecure":
                return "insecure";
            default:
                throw new SQLException("Unsupported RustSQL tls mode: " + raw, "08001");
        }
    }

    static String redactUrl(String rawUrl) {
        if (rawUrl == null) return "";
        int authStart;
        int schemeIdx = rawUrl.indexOf("://");
        if (schemeIdx >= 0) {
            authStart = schemeIdx + 3;
        } else if (rawUrl.startsWith("jdbc:rustsql:")) {
            authStart = "jdbc:rustsql:".length();
        } else {
            return rawUrl;
        }
        int slashIdx = rawUrl.indexOf('/', authStart);
        int qIdx = rawUrl.indexOf('?', authStart);
        int authorityEnd = rawUrl.length();
        if (slashIdx >= 0 && slashIdx < authorityEnd) authorityEnd = slashIdx;
        if (qIdx >= 0 && qIdx < authorityEnd) authorityEnd = qIdx;
        int atIdx = rawUrl.lastIndexOf('@', authorityEnd - 1);
        if (atIdx < authStart) return rawUrl;
        int colonIdx = rawUrl.indexOf(':', authStart);
        if (colonIdx < 0 || colonIdx > atIdx) return rawUrl;
        return rawUrl.substring(0, colonIdx + 1) + "***" + rawUrl.substring(atIdx);
    }

    static WireProtocol connect(DsnConfig cfg, SSLContext customSslContext) throws SQLException {
        Socket sock = null;
        try {
            boolean useTls = customSslContext != null || !"off".equals(cfg.tlsMode);
            boolean preferFallback = customSslContext == null && "prefer".equals(cfg.tlsMode);

            Socket rawSock = new Socket();
            rawSock.connect(new InetSocketAddress(cfg.host, cfg.port), cfg.timeoutMs);
            rawSock.setTcpNoDelay(true);
            rawSock.setSoTimeout(cfg.timeoutMs);
            sock = rawSock;

            if (useTls) {
                try {
                    SSLContext sslCtx = customSslContext;
                    if (sslCtx == null) {
                        if ("insecure".equals(cfg.tlsMode)) {
                            sslCtx = buildInsecureSslContext();
                        } else if (cfg.caPemPath != null && !cfg.caPemPath.isEmpty()) {
                            sslCtx = buildSslContextFromCaPem(Path.of(cfg.caPemPath));
                        } else {
                            sslCtx = SSLContext.getDefault();
                        }
                    }
                    SSLSocketFactory factory = sslCtx.getSocketFactory();
                    SSLSocket tlsSock = (SSLSocket) factory.createSocket(rawSock, cfg.host, cfg.port, true);
                    tlsSock.setSoTimeout(cfg.timeoutMs);
                    configureTlsSocket(tlsSock, !"insecure".equals(cfg.tlsMode));
                    tlsSock.startHandshake();
                    sock = tlsSock;
                } catch (Exception tlsErr) {
                    if (!preferFallback) {
                        throw tlsErr;
                    }
                    closeQuietly(sock);
                    Socket plainSock = new Socket();
                    plainSock.connect(new InetSocketAddress(cfg.host, cfg.port), cfg.timeoutMs);
                    plainSock.setTcpNoDelay(true);
                    plainSock.setSoTimeout(cfg.timeoutMs);
                    sock = plainSock;
                }
            }

            return new WireProtocol(sock, cfg);
        } catch (SQLException e) {
            closeQuietly(sock);
            throw e;
        } catch (Exception e) {
            closeQuietly(sock);
            throw new SQLNonTransientConnectionException("RustSQL connect failed: " + e.getMessage(), "08001", e);
        }
    }

    private static void configureTlsSocket(SSLSocket tlsSock, boolean verifyHostname) {
        List<String> enabled = new ArrayList<>();
        for (String proto : tlsSock.getSupportedProtocols()) {
            if ("TLSv1.3".equals(proto) || "TLSv1.2".equals(proto)) {
                enabled.add(proto);
            }
        }
        if (!enabled.isEmpty()) {
            tlsSock.setEnabledProtocols(enabled.toArray(new String[0]));
        }
        SSLParameters params = tlsSock.getSSLParameters();
        if (verifyHostname) {
            params.setEndpointIdentificationAlgorithm("HTTPS");
        }
        tlsSock.setSSLParameters(params);
    }

    static SSLContext buildSslContextFromCaPem(Path caPemPath) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
        ks.load(null, null);
        try (InputStream is = new FileInputStream(caPemPath.toFile())) {
            Collection<? extends Certificate> certs = cf.generateCertificates(is);
            if (certs == null || certs.isEmpty()) {
                throw new SQLException("No valid X.509 certificates found in CA PEM file", "08001");
            }
            int idx = 0;
            for (Certificate cert : certs) {
                ks.setCertificateEntry("ca-" + (idx++), cert);
            }
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tmf.getTrustManagers(), new SecureRandom());
        return ctx;
    }

    private static SSLContext buildInsecureSslContext() throws Exception {
        TrustManager[] trustAll = new TrustManager[]{
                new X509TrustManager() {
                    @Override public void checkClientTrusted(X509Certificate[] c, String a) {}
                    @Override public void checkServerTrusted(X509Certificate[] c, String a) {}
                    @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                }
        };
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, trustAll, new SecureRandom());
        return ctx;
    }

    private WireProtocol(Socket sock, DsnConfig cfg) throws SQLException, IOException {
        this.socket = sock;
        this.in = new DataInputStream(new BufferedInputStream(sock.getInputStream(), 65536));
        this.out = new DataOutputStream(new BufferedOutputStream(sock.getOutputStream(), 65536));
        this.username = cfg.username;
        this.defaultEngineHint = cfg.engineHint;
        this.networkTimeoutMs = cfg.timeoutMs;

        // 1. AuthHello (client_caps = 0 -> pure uncompressed stdlib framing)
        ByteArrayOutputStream hello = new ByteArrayOutputStream();
        writeU16(hello, PROTO_VERSION);
        writeStr(hello, cfg.username);
        writeStr(hello, cfg.database);
        writeU32(hello, 0);
        writeFrame(MSG_AUTH_HELLO, (byte) 0, hello.toByteArray());

        // 2. AuthChallenge
        Frame chall = readFrame();
        if (chall.msgType == MSG_ERROR) throw decodeError(chall.payload);
        if (chall.msgType != MSG_AUTH_CHALLENGE || chall.payload.length < 32) {
            throw new SQLException("Unexpected handshake response: 0x" + Integer.toHexString(chall.msgType & 0xFF));
        }
        byte[] nonce = new byte[32];
        System.arraycopy(chall.payload, 0, nonce, 0, 32);

        // 3. AuthResponse = HMAC-SHA256(SHA256(password), nonce)
        byte[] mac;
        try {
            byte[] key = MessageDigest.getInstance("SHA-256")
                    .digest(cfg.password.getBytes(StandardCharsets.UTF_8));
            Mac hmac = Mac.getInstance("HmacSHA256");
            hmac.init(new SecretKeySpec(key, "HmacSHA256"));
            mac = hmac.doFinal(nonce);
        } catch (Exception e) {
            throw new SQLException("Auth crypto failure: " + e.getMessage(), e);
        }
        writeFrame(MSG_AUTH_RESPONSE, (byte) 0, mac);

        // 4. AuthOk
        Frame ok = readFrame();
        if (ok.msgType == MSG_ERROR) throw decodeError(ok.payload);
        if (ok.msgType != MSG_AUTH_OK || ok.payload.length < 12) {
            throw new SQLException("Authentication failed (msg=0x" + Integer.toHexString(ok.msgType & 0xFF) + ")", "28000");
        }
        ByteBuffer bb = ByteBuffer.wrap(ok.payload);
        this.sessionId = bb.getLong();
        this.database = readStr(bb);
    }

    synchronized void setNetworkTimeout(int milliseconds) throws SQLException {
        ensureOpen();
        if (milliseconds < 0) {
            throw new SQLException("Network timeout must be >= 0");
        }
        this.networkTimeoutMs = milliseconds;
        try {
            socket.setSoTimeout(milliseconds);
        } catch (IOException e) {
            close();
            throw new SQLNonTransientConnectionException("Failed to set network timeout: " + e.getMessage(), "08006", e);
        }
    }

    int getNetworkTimeout() {
        return networkTimeoutMs;
    }

    private void applyTimeout(int overrideMs) throws IOException {
        int target = overrideMs > 0 ? overrideMs : networkTimeoutMs;
        socket.setSoTimeout(target);
    }

    private void restoreTimeout() {
        if (!closed) {
            try {
                socket.setSoTimeout(networkTimeoutMs);
            } catch (IOException ignored) {
            }
        }
    }

    synchronized void ping(int timeoutSec) throws SQLException {
        ensureOpen();
        try {
            if (timeoutSec > 0) {
                socket.setSoTimeout((int) Math.min((long) timeoutSec * 1000L, Integer.MAX_VALUE));
            } else {
                socket.setSoTimeout(networkTimeoutMs);
            }
            writeFrame(MSG_PING, (byte) 0, new byte[0]);
            Frame f = readFrame();
            if (f.msgType == MSG_ERROR) throw decodeError(f.payload);
            if (f.msgType != MSG_PONG) {
                close();
                throw new SQLException("Unexpected ping reply: 0x" + Integer.toHexString(f.msgType & 0xFF));
            }
        } catch (IOException e) {
            close();
            throw new SQLNonTransientConnectionException("Ping failed: " + e.getMessage(), "08006", e);
        } finally {
            restoreTimeout();
        }
    }

    synchronized void useDatabase(String db) throws SQLException {
        ensureOpen();
        try {
            applyTimeout(0);
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            writeStr(buf, db);
            writeFrame(MSG_USE_DB, (byte) 0, buf.toByteArray());
            Frame f = readFrame();
            if (f.msgType == MSG_ERROR) throw decodeError(f.payload);
            if (f.msgType != MSG_AUTH_OK || f.payload.length < 12) {
                close();
                throw new SQLException("Unexpected UseDb reply");
            }
            ByteBuffer bb = ByteBuffer.wrap(f.payload);
            bb.getLong(); // sessionId
            this.database = readStr(bb);
        } catch (IOException e) {
            close();
            throw new SQLNonTransientConnectionException("UseDb failed: " + e.getMessage(), "08006", e);
        }
    }

    synchronized QueryResponse query(String sql, List<Object> positionalParams, byte hint) throws SQLException {
        return query(sql, positionalParams, hint, 0);
    }

    synchronized QueryResponse query(String sql, List<Object> positionalParams, byte hint, int queryTimeoutSec) throws SQLException {
        ensureOpen();
        int overrideMs = queryTimeoutSec > 0 ? (int) Math.min((long) queryTimeoutSec * 1000L, Integer.MAX_VALUE) : 0;
        try {
            applyTimeout(overrideMs);
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            buf.write(hint);
            writeStr(buf, sql);
            writePositionalParams(buf, positionalParams);
            writeFrame(MSG_QUERY, (byte) 0, buf.toByteArray());
            return readQueryResponse();
        } catch (IOException e) {
            close();
            throw new SQLNonTransientConnectionException("Query I/O error: " + e.getMessage(), "08006", e);
        } finally {
            if (overrideMs > 0) restoreTimeout();
        }
    }

    synchronized PreparedInfo prepare(String sql) throws SQLException {
        ensureOpen();
        try {
            applyTimeout(0);
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            writeStr(buf, sql);
            writeFrame(MSG_PREPARE, (byte) 0, buf.toByteArray());
            Frame f = readFrame();
            if (f.msgType == MSG_ERROR) throw decodeError(f.payload);
            if (f.msgType != MSG_PREPARE_OK || f.payload.length < 8) {
                close();
                throw new SQLException("Unexpected Prepare reply");
            }
            ByteBuffer bb = ByteBuffer.wrap(f.payload);
            int stmtId = bb.getInt();
            int paramCount = bb.getInt();
            if (paramCount < 0) {
                close();
                throw new SQLException("Invalid prepared parameter count: " + paramCount);
            }
            return new PreparedInfo(stmtId, paramCount);
        } catch (IOException e) {
            close();
            throw new SQLNonTransientConnectionException("Prepare I/O error: " + e.getMessage(), "08006", e);
        }
    }

    synchronized QueryResponse executePrepared(int stmtId, List<Object> positionalParams, byte hint) throws SQLException {
        return executePrepared(stmtId, positionalParams, hint, 0);
    }

    synchronized QueryResponse executePrepared(int stmtId, List<Object> positionalParams, byte hint, int queryTimeoutSec) throws SQLException {
        ensureOpen();
        int overrideMs = queryTimeoutSec > 0 ? (int) Math.min((long) queryTimeoutSec * 1000L, Integer.MAX_VALUE) : 0;
        try {
            applyTimeout(overrideMs);
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            writeU32(buf, stmtId);
            buf.write(hint);
            writePositionalParams(buf, positionalParams);
            writeFrame(MSG_EXECUTE, (byte) 0, buf.toByteArray());
            return readQueryResponse();
        } catch (IOException e) {
            close();
            throw new SQLNonTransientConnectionException("Execute I/O error: " + e.getMessage(), "08006", e);
        } finally {
            if (overrideMs > 0) restoreTimeout();
        }
    }

    synchronized void closePrepared(int stmtId) {
        if (closed) return;
        try {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            writeU32(buf, stmtId);
            writeFrame(MSG_CLOSE_STMT, (byte) 0, buf.toByteArray());
        } catch (IOException | SQLException ignored) {
            close();
        }
    }

    synchronized byte[] dumpDatabase() throws SQLException {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        dumpDatabaseTo(all);
        return all.toByteArray();
    }

    synchronized long dumpDatabaseTo(OutputStream dest) throws SQLException {
        ensureOpen();
        long total = 0L;
        try {
            applyTimeout(0);
            writeFrame(MSG_DUMP_DB, (byte) 0, new byte[0]);
            while (true) {
                Frame f = readFrame();
                if (f.msgType == MSG_ERROR) throw decodeError(f.payload);
                if (f.msgType != MSG_DUMP_CHUNK) {
                    close();
                    throw new SQLException("Unexpected dump message: 0x" + Integer.toHexString(f.msgType & 0xFF));
                }
                if (f.payload.length > 0) {
                    dest.write(f.payload);
                    total += f.payload.length;
                }
                if ((f.flags & FLAG_MORE) == 0) {
                    return total;
                }
            }
        } catch (IOException e) {
            close();
            throw new SQLNonTransientConnectionException("DumpDb I/O error: " + e.getMessage(), "08006", e);
        }
    }

    private QueryResponse readQueryResponse() throws IOException, SQLException {
        List<ColumnDef> columns = null;
        List<Object[]> rows = new ArrayList<>();
        try {
            while (true) {
                Frame f = readFrame();
                ByteBuffer bb = ByteBuffer.wrap(f.payload);
                if (f.msgType == MSG_RESULT_HEADER) {
                    if (bb.remaining() < 5) {
                        close();
                        throw new SQLException("Truncated ResultHeader frame");
                    }
                    byte engByte = bb.get();
                    this.lastEngine = engByte == 1 ? "OLAP" : "SQLITE";
                    int colCount = bb.getInt();
                    if (colCount < 0 || (long) colCount * 8L > bb.remaining()) {
                        close();
                        throw new SQLException("Invalid ResultHeader column count: " + colCount);
                    }
                    columns = new ArrayList<>(colCount);
                    for (int i = 0; i < colCount; i++) {
                        String name = readStr(bb);
                        String decl = readStr(bb);
                        columns.add(new ColumnDef(name, decl));
                    }
                } else if (f.msgType == MSG_ROW_CHUNK) {
                    if (columns == null) {
                        close();
                        throw new SQLException("Received RowChunk before ResultHeader");
                    }
                    if (bb.remaining() < 8) {
                        close();
                        throw new SQLException("Truncated RowChunk frame");
                    }
                    int rowCount = bb.getInt();
                    int colCount = bb.getInt();
                    if (rowCount < 0 || colCount < 0 || (rowCount > 0 && colCount == 0)) {
                        close();
                        throw new SQLException("Invalid RowChunk dimensions: " + rowCount + "x" + colCount);
                    }
                    if (rowCount > 0 && colCount != columns.size()) {
                        close();
                        throw new SQLException("RowChunk column count mismatch: " + colCount + " != " + columns.size());
                    }
                    if ((long) rowCount * (long) colCount > bb.remaining()) {
                        close();
                        throw new SQLException("RowChunk exceeds payload size: " + rowCount + "x" + colCount);
                    }
                    for (int r = 0; r < rowCount; r++) {
                        Object[] row = new Object[colCount];
                        for (int c = 0; c < colCount; c++) {
                            row[c] = readValue(bb);
                        }
                        rows.add(row);
                    }
                } else if (f.msgType == MSG_RESULT_END) {
                    if (bb.remaining() < 33) {
                        close();
                        throw new SQLException("Truncated ResultEnd frame");
                    }
                    byte engByte = bb.get();
                    long affected = bb.getLong();
                    long lastId = bb.getLong();
                    bb.getLong(); // totalRows
                    long elapsedUs = bb.getLong();
                    this.lastEngine = engByte == 1 ? "OLAP" : "SQLITE";
                    this.lastElapsedUs = elapsedUs;
                    boolean hasRs = columns != null;
                    return new QueryResponse(
                            hasRs ? columns : List.of(),
                            rows,
                            hasRs,
                            affected,
                            lastId,
                            this.lastEngine,
                            elapsedUs
                    );
                } else if (f.msgType == MSG_ERROR) {
                    throw decodeError(f.payload);
                } else {
                    close();
                    throw new SQLException("Unexpected result message: 0x" + Integer.toHexString(f.msgType & 0xFF));
                }
            }
        } catch (BufferUnderflowException e) {
            close();
            throw new SQLException("Truncated wire frame payload", "08006", e);
        }
    }

    private void writeFrame(byte msgType, byte flags, byte[] payload) throws IOException, SQLException {
        if (payload.length > MAX_PAYLOAD_LEN) {
            throw new SQLException("Outbound frame payload too large: " + payload.length + " > " + MAX_PAYLOAD_LEN);
        }
        out.write(0x52);
        out.write(0x53);
        out.write(msgType);
        out.write(flags);
        out.writeInt(payload.length);
        if (payload.length > 0) {
            out.write(payload);
        }
        out.flush();
    }

    private Frame readFrame() throws IOException, SQLException {
        byte m0 = in.readByte();
        byte m1 = in.readByte();
        if (m0 != 0x52 || m1 != 0x53) {
            close();
            throw new SQLException("Bad RustSQL frame magic");
        }
        byte msgType = in.readByte();
        byte flags = in.readByte();
        if ((flags & (FLAG_COMPRESSED | FLAG_ARROW_IPC)) != 0) {
            close();
            throw new SQLException("Unsupported server frame flags: 0x" + Integer.toHexString(flags & 0xFF));
        }
        int len = in.readInt();
        if (len < 0 || len > MAX_PAYLOAD_LEN) {
            close();
            throw new SQLException("Frame payload too large: " + len);
        }
        byte[] payload = new byte[len];
        if (len > 0) {
            in.readFully(payload);
        }
        return new Frame(msgType, flags, payload);
    }

    boolean isClosed() {
        return closed || socket.isClosed();
    }

    private void ensureOpen() throws SQLException {
        if (isClosed()) {
            throw new SQLException("RustSQL connection is closed", "08003");
        }
    }

    @Override
    public synchronized void close() {
        if (closed) return;
        closed = true;
        closeQuietly(socket);
    }

    private static void closeQuietly(Socket s) {
        if (s != null) {
            try { s.close(); } catch (IOException ignored) {}
        }
    }

    // --- Binary encoding helpers ---

    private static void writeU16(ByteArrayOutputStream out, int v) {
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    private static void writeU32(ByteArrayOutputStream out, int v) {
        out.write((v >>> 24) & 0xFF);
        out.write((v >>> 16) & 0xFF);
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    private static void writeI64(ByteArrayOutputStream out, long v) {
        for (int shift = 56; shift >= 0; shift -= 8) {
            out.write((int) ((v >>> shift) & 0xFF));
        }
    }

    private static void writeStr(ByteArrayOutputStream out, String s) {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        writeU32(out, b.length);
        out.writeBytes(b);
    }

    private static void writePositionalParams(ByteArrayOutputStream out, List<Object> params) throws SQLException {
        if (params == null || params.isEmpty()) {
            out.write(0);
            return;
        }
        out.write(1);
        writeU32(out, params.size());
        for (Object v : params) {
            writeValue(out, v);
        }
    }

    private static void writeValue(ByteArrayOutputStream out, Object v) throws SQLException {
        if (v == null) {
            out.write(0);
        } else if (v instanceof Boolean) {
            out.write(1);
            writeI64(out, ((Boolean) v) ? 1L : 0L);
        } else if (v instanceof Byte || v instanceof Short || v instanceof Integer || v instanceof Long) {
            out.write(1);
            writeI64(out, ((Number) v).longValue());
        } else if (v instanceof Float || v instanceof Double) {
            out.write(2);
            writeI64(out, Double.doubleToRawLongBits(((Number) v).doubleValue()));
        } else if (v instanceof BigDecimal) {
            Object lossless = convertBigDecimalLossless((BigDecimal) v);
            writeValue(out, lossless);
        } else if (v instanceof Number) {
            out.write(2);
            writeI64(out, Double.doubleToRawLongBits(((Number) v).doubleValue()));
        } else if (v instanceof String) {
            out.write(3);
            writeStr(out, (String) v);
        } else if (v instanceof byte[]) {
            byte[] b = (byte[]) v;
            out.write(4);
            writeU32(out, b.length);
            out.writeBytes(b);
        } else {
            out.write(3);
            writeStr(out, v.toString());
        }
    }

    private static String readStr(ByteBuffer bb) throws SQLException {
        if (bb.remaining() < 4) {
            throw new SQLException("Truncated string length in wire frame");
        }
        int len = bb.getInt();
        if (len < 0 || len > bb.remaining()) {
            throw new SQLException("Invalid string length in wire frame: " + len);
        }
        byte[] b = new byte[len];
        bb.get(b);
        return new String(b, StandardCharsets.UTF_8);
    }

    private static Object readValue(ByteBuffer bb) throws SQLException {
        if (bb.remaining() < 1) {
            throw new SQLException("Truncated value tag in wire frame");
        }
        byte tag = bb.get();
        switch (tag) {
            case 0: return null;
            case 1:
                if (bb.remaining() < 8) throw new SQLException("Truncated int64 value in wire frame");
                return bb.getLong();
            case 2:
                if (bb.remaining() < 8) throw new SQLException("Truncated float64 value in wire frame");
                return Double.longBitsToDouble(bb.getLong());
            case 3: return readStr(bb);
            case 4: {
                if (bb.remaining() < 4) throw new SQLException("Truncated blob length in wire frame");
                int len = bb.getInt();
                if (len < 0 || len > bb.remaining()) {
                    throw new SQLException("Invalid blob length in wire frame: " + len);
                }
                byte[] b = new byte[len];
                bb.get(b);
                return b;
            }
            default:
                throw new SQLException("Unknown RustSQL value tag: " + tag);
        }
    }

    private static SQLException decodeError(byte[] payload) {
        if (payload.length < 8) {
            return new SQLException("RustSQL server error");
        }
        ByteBuffer bb = ByteBuffer.wrap(payload);
        int code = bb.getInt();
        int sqliteCode = bb.getInt();
        String msg = "RustSQL error";
        if (bb.remaining() >= 4) {
            try {
                msg = readStr(bb);
            } catch (SQLException ignored) {
                msg = "RustSQL error (malformed error message)";
            }
        }
        int base = sqliteCode & 0xFF;
        if (base == 19) {
            return new SQLIntegrityConstraintViolationException(msg, "23000", sqliteCode);
        }
        if (base == 1 && msg.toLowerCase(Locale.ROOT).contains("syntax error")) {
            return new SQLSyntaxErrorException(msg, "42000", sqliteCode);
        }
        if (code == 1004) {
            return new SQLException(msg, "28000", code);
        }
        return new SQLException(msg, "HY000", sqliteCode != 0 ? sqliteCode : code);
    }

    private static final BigDecimal BD_LONG_MIN = BigDecimal.valueOf(Long.MIN_VALUE);
    private static final BigDecimal BD_LONG_MAX = BigDecimal.valueOf(Long.MAX_VALUE);

    /**
     * Losslessly map BigDecimal to Long (exact integer in int64 range), Double (exact IEEE-754 finite),
     * or plain decimal String when binary floating point would truncate or overflow.
     */
    static Object convertBigDecimalLossless(BigDecimal x) {
        if (x == null) return null;
        BigDecimal stripped = x.stripTrailingZeros();
        if (stripped.scale() <= 0 && stripped.compareTo(BD_LONG_MIN) >= 0 && stripped.compareTo(BD_LONG_MAX) <= 0) {
            return stripped.longValueExact();
        }
        double d = x.doubleValue();
        if (Double.isFinite(d) && new BigDecimal(d).compareTo(x) == 0) {
            return d;
        }
        return x.toPlainString();
    }

    static String percentDecode(String s) throws SQLException {
        if (s == null || s.indexOf('%') < 0) {
            return s == null ? "" : s;
        }
        byte[] raw = s.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream out = new ByteArrayOutputStream(raw.length);
        for (int i = 0; i < raw.length; i++) {
            if (raw[i] == '%') {
                if (i + 2 >= raw.length) {
                    throw new SQLException("Invalid percent-encoding in URL component", "08001");
                }
                int hi = Character.digit((char) (raw[i + 1] & 0xFF), 16);
                int lo = Character.digit((char) (raw[i + 2] & 0xFF), 16);
                if (hi < 0 || lo < 0) {
                    throw new SQLException("Invalid percent-encoding in URL component", "08001");
                }
                out.write((hi << 4) | lo);
                i += 2;
            } else {
                out.write(raw[i]);
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static Map<String, String> parseQuery(String rawQuery) throws SQLException {
        Map<String, String> map = new LinkedHashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) return map;
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            if (eq >= 0) {
                map.put(percentDecode(pair.substring(0, eq)), percentDecode(pair.substring(eq + 1)));
            } else if (!pair.isEmpty()) {
                map.put(percentDecode(pair), "");
            }
        }
        return map;
    }
}
