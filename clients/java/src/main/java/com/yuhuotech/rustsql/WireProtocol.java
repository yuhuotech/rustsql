package com.yuhuotech.rustsql;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.SQLException;
import java.sql.SQLNonTransientConnectionException;
import java.util.ArrayList;
import java.util.List;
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

    static final class DsnEndpoint {
        final String host;
        final int port;

        DsnEndpoint(String host, int port) {
            this.host = host;
            this.port = port;
        }
    }

    static final class DsnConfig {
        final String host;
        final int port;
        final List<DsnEndpoint> endpoints;
        final String username;
        final String password;
        final String database;
        final int timeoutMs;
        final byte engineHint;
        final String tlsMode;
        final String caPemPath;

        DsnConfig(String host, int port, String username, String password, String database,
                  int timeoutMs, byte engineHint, String tlsMode, String caPemPath) {
            this(host, port, java.util.Collections.singletonList(new DsnEndpoint(host, port)),
                    username, password, database, timeoutMs, engineHint, tlsMode, caPemPath);
        }

        DsnConfig(String host, int port, List<DsnEndpoint> endpoints, String username, String password,
                  String database, int timeoutMs, byte engineHint, String tlsMode, String caPemPath) {
            this.host = host;
            this.port = port;
            this.endpoints = endpoints;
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
        return DsnParser.parseDsn(rawUrl, info);
    }

    static String redactUrl(String rawUrl) {
        return DsnParser.redactUrl(rawUrl);
    }

    static String percentDecode(String s) throws SQLException {
        return DsnParser.percentDecode(s);
    }

    static Object convertBigDecimalLossless(BigDecimal x) {
        return WireCodec.convertBigDecimalLossless(x);
    }

    static SSLContext buildSslContextFromCaPem(Path caPemPath) throws Exception {
        return WireCodec.buildSslContextFromCaPem(caPemPath);
    }

    private static boolean isSocketTimeout(Throwable err) {
        for (Throwable cur = err; cur != null; cur = cur.getCause()) {
            if (cur instanceof java.net.SocketTimeoutException) {
                return true;
            }
        }
        return false;
    }

    /**
     * Strict allowlist for tls=prefer plaintext fallback: ONLY allow fallback when the peer
     * rejected ClientHello as a plaintext listener (EOF/reset or non-TLS record), failing closed
     * on TLS fatal alerts, certificate verification errors, and timeouts.
     */
    private static boolean isPlaintextTlsRejection(Throwable err) {
        if (err == null || isSocketTimeout(err) || isTlsCertVerifyFailure(err)) {
            return false;
        }
        boolean matchedPlaintext = false;
        for (Throwable cur = err; cur != null; cur = cur.getCause()) {
            String m = cur.getMessage();
            String lower = m != null ? m.toLowerCase(java.util.Locale.ROOT) : "";
            if (lower.contains("fatal alert")
                    || lower.contains("received alert")
                    || lower.contains("handshake_failure")
                    || lower.contains("protocol_version")
                    || lower.contains("certificate_required")
                    || lower.contains("unrecognized_name")
                    || lower.contains("insufficient_security")
                    || lower.contains("internal_error")) {
                return false;
            }
            if (cur instanceof java.io.EOFException
                    || cur instanceof java.net.SocketException
                    || lower.contains("unrecognized ssl message")
                    || lower.contains("plaintext connection")
                    || lower.contains("remote host terminated the handshake")
                    || lower.contains("remote host closed connection during handshake")
                    || lower.contains("connection reset")) {
                matchedPlaintext = true;
            }
        }
        return matchedPlaintext;
    }

    private static boolean isTlsCertVerifyFailure(Throwable err) {
        for (Throwable cur = err; cur != null; cur = cur.getCause()) {
            if (cur instanceof java.security.cert.CertificateException
                    || cur instanceof java.security.cert.CertPathValidatorException
                    || cur instanceof java.security.cert.CertPathBuilderException
                    || cur instanceof javax.net.ssl.SSLPeerUnverifiedException) {
                return true;
            }
            if (cur instanceof javax.net.ssl.SSLHandshakeException) {
                String m = cur.getMessage();
                if (m != null) {
                    String lower = m.toLowerCase(java.util.Locale.ROOT);
                    if (lower.contains("pkix path")
                            || lower.contains("certificate")
                            || lower.contains("hostname")
                            || lower.contains("no subject alternative")) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    static WireProtocol connect(DsnConfig cfg, SSLContext customSslContext) throws SQLException {
        boolean useTls = customSslContext != null || !"off".equals(cfg.tlsMode);
        boolean preferFallback = customSslContext == null && "prefer".equals(cfg.tlsMode);

        // Build/validate SSLContext & CA PEM up front so invalid CA configuration always fails fast.
        SSLContext sslCtx = null;
        if (useTls) {
            try {
                sslCtx = customSslContext;
                if (sslCtx == null) {
                    if ("insecure".equals(cfg.tlsMode)) {
                        sslCtx = WireCodec.buildInsecureSslContext();
                    } else if (cfg.caPemPath != null && !cfg.caPemPath.isEmpty()) {
                        sslCtx = WireCodec.buildSslContextFromCaPem(Path.of(cfg.caPemPath));
                    } else {
                        sslCtx = SSLContext.getDefault();
                    }
                }
            } catch (SQLException e) {
                throw e;
            } catch (Exception e) {
                throw new SQLNonTransientConnectionException("RustSQL TLS setup failed: " + e.getMessage(), "08001", e);
            }
        }

        List<DsnEndpoint> targets = (cfg.endpoints != null && !cfg.endpoints.isEmpty())
                ? cfg.endpoints
                : java.util.Collections.singletonList(new DsnEndpoint(cfg.host, cfg.port));

        SQLException lastSqlErr = null;
        for (DsnEndpoint ep : targets) {
            Socket sock = null;
            try {
                Socket rawSock = new Socket();
                sock = rawSock;
                rawSock.connect(new InetSocketAddress(ep.host, ep.port), cfg.timeoutMs);
                rawSock.setTcpNoDelay(true);
                rawSock.setSoTimeout(cfg.timeoutMs);

                if (useTls) {
                    try {
                        SSLSocketFactory factory = sslCtx.getSocketFactory();
                        SSLSocket tlsSock = (SSLSocket) factory.createSocket(rawSock, ep.host, ep.port, true);
                        sock = tlsSock;
                        tlsSock.setSoTimeout(cfg.timeoutMs);
                        boolean verifyHost = customSslContext != null || !"insecure".equals(cfg.tlsMode);
                        WireCodec.configureTlsSocket(tlsSock, verifyHost);
                        tlsSock.startHandshake();
                    } catch (Exception tlsErr) {
                        if (!preferFallback || !isPlaintextTlsRejection(tlsErr)) {
                            throw tlsErr;
                        }
                        closeQuietly(sock);
                        sock = null;
                        Socket plainSock = new Socket();
                        sock = plainSock;
                        plainSock.connect(new InetSocketAddress(ep.host, ep.port), cfg.timeoutMs);
                        plainSock.setTcpNoDelay(true);
                        plainSock.setSoTimeout(cfg.timeoutMs);
                    }
                }

                return new WireProtocol(sock, cfg);
            } catch (SQLException e) {
                closeQuietly(sock);
                int ec = e.getErrorCode();
                if (ec == 1004 || ec == 1005 || ec == 1006 || ec == 1007) {
                    throw e;
                }
                lastSqlErr = e;
            } catch (Exception e) {
                closeQuietly(sock);
                if (isTlsCertVerifyFailure(e)) {
                    throw new SQLNonTransientConnectionException("RustSQL TLS verification failed: " + e.getMessage(), "08001", e);
                }
                lastSqlErr = new SQLNonTransientConnectionException("RustSQL connect failed: " + e.getMessage(), "08001", e);
            }
        }
        if (lastSqlErr != null) {
            throw lastSqlErr;
        }
        throw new SQLNonTransientConnectionException("No endpoints configured in RustSQL URL", "08001");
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
        WireCodec.writeU16(hello, PROTO_VERSION);
        WireCodec.writeStr(hello, cfg.username);
        WireCodec.writeStr(hello, cfg.database);
        WireCodec.writeU32(hello, 0);
        writeFrame(MSG_AUTH_HELLO, (byte) 0, hello.toByteArray());

        // 2. AuthChallenge
        Frame chall = readFrame();
        if (chall.msgType == MSG_ERROR) throw WireCodec.decodeError(chall.payload);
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
        if (ok.msgType == MSG_ERROR) throw WireCodec.decodeError(ok.payload);
        if (ok.msgType != MSG_AUTH_OK || ok.payload.length < 12) {
            throw new SQLException("Authentication failed (msg=0x" + Integer.toHexString(ok.msgType & 0xFF) + ")", "28000");
        }
        ByteBuffer bb = ByteBuffer.wrap(ok.payload);
        this.sessionId = bb.getLong();
        this.database = WireCodec.readStr(bb);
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
            if (f.msgType == MSG_ERROR) throw WireCodec.decodeError(f.payload);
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
            WireCodec.writeStr(buf, db);
            writeFrame(MSG_USE_DB, (byte) 0, buf.toByteArray());
            Frame f = readFrame();
            if (f.msgType == MSG_ERROR) throw WireCodec.decodeError(f.payload);
            if (f.msgType != MSG_AUTH_OK || f.payload.length < 12) {
                close();
                throw new SQLException("Unexpected UseDb reply");
            }
            ByteBuffer bb = ByteBuffer.wrap(f.payload);
            try {
                bb.getLong(); // sessionId
                this.database = WireCodec.readStr(bb);
            } catch (SQLException | RuntimeException e) {
                close();
                throw e;
            }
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
            WireCodec.writeStr(buf, sql);
            WireCodec.writePositionalParams(buf, positionalParams);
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
            WireCodec.writeStr(buf, sql);
            writeFrame(MSG_PREPARE, (byte) 0, buf.toByteArray());
            Frame f = readFrame();
            if (f.msgType == MSG_ERROR) throw WireCodec.decodeError(f.payload);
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
            WireCodec.writeU32(buf, stmtId);
            buf.write(hint);
            WireCodec.writePositionalParams(buf, positionalParams);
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
            WireCodec.writeU32(buf, stmtId);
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
                if (f.msgType == MSG_ERROR) throw WireCodec.decodeError(f.payload);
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
        while (true) {
            Frame f = readFrame();
            if (f.msgType == MSG_ERROR) {
                // Server cleanly ended this response with an application/SQL error; framing stays intact.
                throw WireCodec.decodeError(f.payload);
            }
            try {
                ByteBuffer bb = ByteBuffer.wrap(f.payload);
                if (f.msgType == MSG_RESULT_HEADER) {
                    if (bb.remaining() < 5) {
                        throw new SQLException("Truncated ResultHeader frame");
                    }
                    byte engByte = bb.get();
                    this.lastEngine = engByte == 1 ? "OLAP" : "SQLITE";
                    int colCount = bb.getInt();
                    if (colCount < 0 || (long) colCount * 8L > bb.remaining()) {
                        throw new SQLException("Invalid ResultHeader column count: " + colCount);
                    }
                    columns = new ArrayList<>(colCount);
                    for (int i = 0; i < colCount; i++) {
                        String name = WireCodec.readStr(bb);
                        String decl = WireCodec.readStr(bb);
                        columns.add(new ColumnDef(name, decl));
                    }
                } else if (f.msgType == MSG_ROW_CHUNK) {
                    if (columns == null) {
                        throw new SQLException("Received RowChunk before ResultHeader");
                    }
                    if (bb.remaining() < 8) {
                        throw new SQLException("Truncated RowChunk frame");
                    }
                    int rowCount = bb.getInt();
                    int colCount = bb.getInt();
                    if (rowCount < 0 || colCount < 0 || (rowCount > 0 && colCount == 0)) {
                        throw new SQLException("Invalid RowChunk dimensions: " + rowCount + "x" + colCount);
                    }
                    if (rowCount > 0 && colCount != columns.size()) {
                        throw new SQLException("RowChunk column count mismatch: " + colCount + " != " + columns.size());
                    }
                    if ((long) rowCount * (long) colCount > bb.remaining()) {
                        throw new SQLException("RowChunk exceeds payload size: " + rowCount + "x" + colCount);
                    }
                    for (int r = 0; r < rowCount; r++) {
                        Object[] row = new Object[colCount];
                        for (int c = 0; c < colCount; c++) {
                            row[c] = WireCodec.readValue(bb);
                        }
                        rows.add(row);
                    }
                } else if (f.msgType == MSG_RESULT_END) {
                    if (bb.remaining() < 33) {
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
                } else {
                    throw new SQLException("Unexpected result message: 0x" + Integer.toHexString(f.msgType & 0xFF));
                }
            } catch (BufferUnderflowException e) {
                close();
                throw new SQLException("Truncated wire frame payload", "08006", e);
            } catch (SQLException | RuntimeException e) {
                close();
                throw e;
            }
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
}
