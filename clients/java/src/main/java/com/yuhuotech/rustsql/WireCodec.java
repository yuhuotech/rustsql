package com.yuhuotech.rustsql;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.SQLSyntaxErrorException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

/**
 * Package-private binary wire serialization and TLS SSLContext helpers for RustSQL JDBC.
 */
final class WireCodec {
    private static final BigDecimal BD_LONG_MIN = BigDecimal.valueOf(Long.MIN_VALUE);
    private static final BigDecimal BD_LONG_MAX = BigDecimal.valueOf(Long.MAX_VALUE);
    private static final BigInteger BI_LONG_MIN = BigInteger.valueOf(Long.MIN_VALUE);
    private static final BigInteger BI_LONG_MAX = BigInteger.valueOf(Long.MAX_VALUE);

    private WireCodec() {}

    static void configureTlsSocket(SSLSocket tlsSock, boolean verifyHostname) {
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

    static SSLContext buildInsecureSslContext() throws Exception {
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

    static void writeU16(ByteArrayOutputStream out, int v) {
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    static void writeU32(ByteArrayOutputStream out, int v) {
        out.write((v >>> 24) & 0xFF);
        out.write((v >>> 16) & 0xFF);
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    static void writeI64(ByteArrayOutputStream out, long v) {
        for (int shift = 56; shift >= 0; shift -= 8) {
            out.write((int) ((v >>> shift) & 0xFF));
        }
    }

    static void writeStr(ByteArrayOutputStream out, String s) {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        writeU32(out, b.length);
        out.writeBytes(b);
    }

    static void writePositionalParams(ByteArrayOutputStream out, List<Object> params) throws SQLException {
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

    static void writeValue(ByteArrayOutputStream out, Object v) throws SQLException {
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
        } else if (v instanceof BigInteger) {
            Object lossless = convertBigIntegerLossless((BigInteger) v);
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

    static String readStr(ByteBuffer bb) throws SQLException {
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

    static Object readValue(ByteBuffer bb) throws SQLException {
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

    static SQLException decodeError(byte[] payload) {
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

    static Object convertBigIntegerLossless(BigInteger x) {
        if (x == null) return null;
        if (x.compareTo(BI_LONG_MIN) >= 0 && x.compareTo(BI_LONG_MAX) <= 0) {
            return x.longValueExact();
        }
        return x.toString();
    }
}
