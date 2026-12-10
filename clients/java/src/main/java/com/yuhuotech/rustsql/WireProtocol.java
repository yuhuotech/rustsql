package com.yuhuotech.rustsql;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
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
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.URLDecoder;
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
    String database;
    final byte defaultEngineHint;
    String lastEngine = "SQLITE";
    long lastElapsedUs = 0;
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
            throw new SQLException("Unsupported RustSQL URL scheme: " + rawUrl, "08001");
        }

        URI uri;
        try {
            uri = URI.create(normalized);
        } catch (IllegalArgumentException e) {
            throw new SQLException("Invalid RustSQL URL: " + e.getMessage(), "08001", e);
        }

        String host = uri.getHost();
        if (host == null || host.isEmpty()) {
            throw new SQLException("Missing host in RustSQL URL: " + rawUrl, "08001");
        }
        int port = uri.getPort() > 0 ? uri.getPort() : 6330;

        String user = "root";
        String password = "";
        String rawUserInfo = uri.getRawUserInfo();
        if (rawUserInfo != null && !rawUserInfo.isEmpty()) {
            int colon = rawUserInfo.indexOf(':');
            if (colon >= 0) {
                String u = urlDecode(rawUserInfo.substring(0, colon));
                if (!u.isEmpty()) user = u;
                password = urlDecode(rawUserInfo.substring(colon + 1));
            } else {
                user = urlDecode(rawUserInfo);
            }
        }

        String path = uri.getPath();
        String db = "default";
        if (path != null && !path.isEmpty()) {
            String trimmed = path.startsWith("/") ? path.substring(1) : path;
            int slash = trimmed.indexOf('/');
            if (slash >= 0) trimmed = trimmed.substring(0, slash);
            if (!trimmed.isEmpty()) db = trimmed;
        }

        Map<String, String> query = parseQuery(uri.getRawQuery());
        int timeoutMs = 10_000;
        if (query.containsKey("timeout_ms")) {
            try {
                timeoutMs = Math.max(500, Integer.parseInt(query.get("timeout_ms")));
            } catch (NumberFormatException ignored) {
            }
        }
        byte hint = 0;
        String eng = query.getOrDefault("engine", "auto").toLowerCase(Locale.ROOT);
        if ("olap".equals(eng)) hint = 1;
        else if ("sqlite".equals(eng)) hint = 2;

        String tlsMode = query.getOrDefault("tls", "off").toLowerCase(Locale.ROOT);
        String caPem = query.get("ca_pem");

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
            }
            if (info.getProperty("timeout_ms") != null) {
                try {
                    timeoutMs = Math.max(500, Integer.parseInt(info.getProperty("timeout_ms")));
                } catch (NumberFormatException ignored) {
                }
            }
        }

        return new DsnConfig(host, port, user, password, db, timeoutMs, hint, tlsMode, caPem);
    }

    static WireProtocol connect(DsnConfig cfg, SSLContext customSslContext) throws SQLException {
        Socket sock = null;
        try {
            boolean useTls = customSslContext != null
                    || "require".equals(cfg.tlsMode)
                    || "on".equals(cfg.tlsMode)
                    || "true".equals(cfg.tlsMode)
                    || "insecure".equals(cfg.tlsMode);

            Socket rawSock = new Socket();
            rawSock.connect(new InetSocketAddress(cfg.host, cfg.port), cfg.timeoutMs);
            rawSock.setTcpNoDelay(true);
            sock = rawSock;

            if (useTls) {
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
                tlsSock.startHandshake();
                sock = tlsSock;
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

    static SSLContext buildSslContextFromCaPem(Path caPemPath) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
        ks.load(null, null);
        try (InputStream is = new FileInputStream(caPemPath.toFile())) {
            Collection<? extends Certificate> certs = cf.generateCertificates(is);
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
        this.defaultEngineHint = cfg.engineHint;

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
        if (ok.msgType != MSG_AUTH_OK || ok.payload.length < 8) {
            throw new SQLException("Authentication failed (msg=0x" + Integer.toHexString(ok.msgType & 0xFF) + ")", "28000");
        }
        ByteBuffer bb = ByteBuffer.wrap(ok.payload);
        this.sessionId = bb.getLong();
        this.database = readStr(bb);
    }

    synchronized void ping(int timeoutSec) throws SQLException {
        ensureOpen();
        int prevTimeout = 0;
        try {
            if (timeoutSec > 0) {
                prevTimeout = socket.getSoTimeout();
                socket.setSoTimeout(timeoutSec * 1000);
            }
            writeFrame(MSG_PING, (byte) 0, new byte[0]);
            Frame f = readFrame();
            if (f.msgType == MSG_ERROR) throw decodeError(f.payload);
            if (f.msgType != MSG_PONG) {
                throw new SQLException("Unexpected ping reply: 0x" + Integer.toHexString(f.msgType & 0xFF));
            }
        } catch (IOException e) {
            throw new SQLNonTransientConnectionException("Ping failed: " + e.getMessage(), "08006", e);
        } finally {
            if (timeoutSec > 0) {
                try { socket.setSoTimeout(prevTimeout); } catch (IOException ignored) {}
            }
        }
    }

    synchronized void useDatabase(String db) throws SQLException {
        ensureOpen();
        try {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            writeStr(buf, db);
            writeFrame(MSG_USE_DB, (byte) 0, buf.toByteArray());
            Frame f = readFrame();
            if (f.msgType == MSG_ERROR) throw decodeError(f.payload);
            if (f.msgType != MSG_AUTH_OK || f.payload.length < 8) {
                throw new SQLException("Unexpected UseDb reply");
            }
            ByteBuffer bb = ByteBuffer.wrap(f.payload);
            bb.getLong(); // sessionId
            this.database = readStr(bb);
        } catch (IOException e) {
            throw new SQLNonTransientConnectionException("UseDb failed: " + e.getMessage(), "08006", e);
        }
    }

    synchronized QueryResponse query(String sql, List<Object> positionalParams, byte hint) throws SQLException {
        ensureOpen();
        try {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            buf.write(hint);
            writeStr(buf, sql);
            writePositionalParams(buf, positionalParams);
            writeFrame(MSG_QUERY, (byte) 0, buf.toByteArray());
            return readQueryResponse();
        } catch (IOException e) {
            throw new SQLNonTransientConnectionException("Query I/O error: " + e.getMessage(), "08006", e);
        }
    }

    synchronized PreparedInfo prepare(String sql) throws SQLException {
        ensureOpen();
        try {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            writeStr(buf, sql);
            writeFrame(MSG_PREPARE, (byte) 0, buf.toByteArray());
            Frame f = readFrame();
            if (f.msgType == MSG_ERROR) throw decodeError(f.payload);
            if (f.msgType != MSG_PREPARE_OK || f.payload.length < 8) {
                throw new SQLException("Unexpected Prepare reply");
            }
            ByteBuffer bb = ByteBuffer.wrap(f.payload);
            return new PreparedInfo(bb.getInt(), bb.getInt());
        } catch (IOException e) {
            throw new SQLNonTransientConnectionException("Prepare I/O error: " + e.getMessage(), "08006", e);
        }
    }

    synchronized QueryResponse executePrepared(int stmtId, List<Object> positionalParams, byte hint) throws SQLException {
        ensureOpen();
        try {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            writeU32(buf, stmtId);
            buf.write(hint);
            writePositionalParams(buf, positionalParams);
            writeFrame(MSG_EXECUTE, (byte) 0, buf.toByteArray());
            return readQueryResponse();
        } catch (IOException e) {
            throw new SQLNonTransientConnectionException("Execute I/O error: " + e.getMessage(), "08006", e);
        }
    }

    synchronized void closePrepared(int stmtId) {
        if (closed) return;
        try {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            writeU32(buf, stmtId);
            writeFrame(MSG_CLOSE_STMT, (byte) 0, buf.toByteArray());
        } catch (IOException ignored) {
        }
    }

    synchronized byte[] dumpDatabase() throws SQLException {
        ensureOpen();
        try {
            writeFrame(MSG_DUMP_DB, (byte) 0, new byte[0]);
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            while (true) {
                Frame f = readFrame();
                if (f.msgType == MSG_ERROR) throw decodeError(f.payload);
                if (f.msgType != MSG_DUMP_CHUNK) {
                    throw new SQLException("Unexpected dump message: 0x" + Integer.toHexString(f.msgType & 0xFF));
                }
                all.write(f.payload);
                if ((f.flags & FLAG_MORE) == 0) {
                    return all.toByteArray();
                }
            }
        } catch (IOException e) {
            throw new SQLNonTransientConnectionException("DumpDb I/O error: " + e.getMessage(), "08006", e);
        }
    }

    private QueryResponse readQueryResponse() throws IOException, SQLException {
        List<ColumnDef> columns = null;
        List<Object[]> rows = new ArrayList<>();
        while (true) {
            Frame f = readFrame();
            ByteBuffer bb = ByteBuffer.wrap(f.payload);
            if (f.msgType == MSG_RESULT_HEADER) {
                byte engByte = bb.get();
                this.lastEngine = engByte == 1 ? "OLAP" : "SQLITE";
                int colCount = bb.getInt();
                columns = new ArrayList<>(colCount);
                for (int i = 0; i < colCount; i++) {
                    String name = readStr(bb);
                    String decl = readStr(bb);
                    columns.add(new ColumnDef(name, decl));
                }
            } else if (f.msgType == MSG_ROW_CHUNK) {
                int rowCount = bb.getInt();
                int colCount = bb.getInt();
                for (int r = 0; r < rowCount; r++) {
                    Object[] row = new Object[colCount];
                    for (int c = 0; c < colCount; c++) {
                        row[c] = readValue(bb);
                    }
                    rows.add(row);
                }
            } else if (f.msgType == MSG_RESULT_END) {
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
                throw new SQLException("Unexpected result message: 0x" + Integer.toHexString(f.msgType & 0xFF));
            }
        }
    }

    private void writeFrame(byte msgType, byte flags, byte[] payload) throws IOException {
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
            throw new SQLException("Bad RustSQL frame magic");
        }
        byte msgType = in.readByte();
        byte flags = in.readByte();
        int len = in.readInt();
        if (len < 0 || len > MAX_PAYLOAD_LEN) {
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

    private static String readStr(ByteBuffer bb) {
        int len = bb.getInt();
        byte[] b = new byte[len];
        bb.get(b);
        return new String(b, StandardCharsets.UTF_8);
    }

    private static Object readValue(ByteBuffer bb) throws SQLException {
        byte tag = bb.get();
        switch (tag) {
            case 0: return null;
            case 1: return bb.getLong();
            case 2: return Double.longBitsToDouble(bb.getLong());
            case 3: return readStr(bb);
            case 4: {
                int len = bb.getInt();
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
        String msg = bb.remaining() >= 4 ? readStr(bb) : "RustSQL error";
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

    private static String urlDecode(String s) {
        return URLDecoder.decode(s, StandardCharsets.UTF_8);
    }

    private static Map<String, String> parseQuery(String rawQuery) {
        Map<String, String> map = new LinkedHashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) return map;
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            if (eq >= 0) {
                map.put(urlDecode(pair.substring(0, eq)), urlDecode(pair.substring(eq + 1)));
            } else if (!pair.isEmpty()) {
                map.put(urlDecode(pair), "");
            }
        }
        return map;
    }
}
