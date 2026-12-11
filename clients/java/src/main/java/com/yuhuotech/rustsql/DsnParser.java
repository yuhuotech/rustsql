package com.yuhuotech.rustsql;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

/**
 * Package-private DSN/URL parser and credential redactor for RustSQL JDBC URLs.
 */
final class DsnParser {
    private DsnParser() {}

    static WireProtocol.DsnConfig parseDsn(String rawUrl, Properties info) throws SQLException {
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

        List<WireProtocol.DsnEndpoint> multiEndpoints = null;
        String rest = normalized.substring("rustsql://".length());
        int authEnd = rest.length();
        for (char sep : new char[]{'/', '?', '#'}) {
            int idx = rest.indexOf(sep);
            if (idx >= 0 && idx < authEnd) authEnd = idx;
        }
        String authority = rest.substring(0, authEnd);
        String suffix = rest.substring(authEnd);
        int atPos = authority.lastIndexOf('@');
        String userinfoPrefix = atPos >= 0 ? authority.substring(0, atPos + 1) : "";
        String hostsPart = atPos >= 0 ? authority.substring(atPos + 1) : authority;
        if (hostsPart.indexOf(',') >= 0) {
            String[] rawParts = hostsPart.split(",", -1);
            multiEndpoints = new ArrayList<>(rawParts.length);
            String firstRaw = null;
            for (String rawEp : rawParts) {
                String ep = rawEp.trim();
                if (ep.isEmpty()) {
                    throw new SQLException("Empty host entry in multi-host RustSQL URL: " + redactUrl(rawUrl), "08001");
                }
                multiEndpoints.add(parseSingleEndpoint(ep, rawUrl));
                if (firstRaw == null) firstRaw = ep;
            }
            normalized = "rustsql://" + userinfoPrefix + firstRaw + suffix;
        }

        URI uri;
        try {
            uri = URI.create(normalized);
        } catch (IllegalArgumentException e) {
            throw new SQLException("Invalid RustSQL URL syntax: " + redactUrl(rawUrl), "08001");
        }

        String host = uri.getHost();
        int rawPort = uri.getPort();
        String rawUserInfo = uri.getRawUserInfo();
        // Java's URI.getHost() returns null for registry-based authorities (e.g. Docker hostnames
        // containing underscores like `rustsql_primary`). Fall back to parsing rawAuthority directly.
        if (host == null || host.isEmpty()) {
            String rawAuthority = uri.getRawAuthority();
            if (rawAuthority == null || rawAuthority.isEmpty()) {
                throw new SQLException("Missing host in RustSQL URL: " + redactUrl(rawUrl), "08001");
            }
            int at = rawAuthority.lastIndexOf('@');
            String hostPort;
            if (at >= 0) {
                rawUserInfo = rawAuthority.substring(0, at);
                hostPort = rawAuthority.substring(at + 1);
            } else {
                hostPort = rawAuthority;
            }
            if (hostPort.startsWith("[")) {
                int close = hostPort.indexOf(']');
                if (close < 0) {
                    throw new SQLException("Invalid IPv6 host in RustSQL URL: " + redactUrl(rawUrl), "08001");
                }
                host = hostPort.substring(1, close);
                String rem = hostPort.substring(close + 1);
                if (rem.startsWith(":")) {
                    rawPort = parseExplicitPort(rem.substring(1));
                } else if (!rem.isEmpty()) {
                    throw new SQLException("Invalid authority in RustSQL URL: " + redactUrl(rawUrl), "08001");
                }
            } else {
                int colon = hostPort.lastIndexOf(':');
                if (colon >= 0) {
                    host = hostPort.substring(0, colon);
                    rawPort = parseExplicitPort(hostPort.substring(colon + 1));
                } else {
                    host = hostPort;
                }
            }
            if (host.isEmpty()) {
                throw new SQLException("Missing host in RustSQL URL: " + redactUrl(rawUrl), "08001");
            }
        }
        if (host.startsWith("[") && host.endsWith("]") && host.length() >= 2) {
            host = host.substring(1, host.length() - 1);
        }
        if (rawPort == 0 || rawPort > 65535) {
            throw new SQLException("Invalid port in RustSQL URL: " + rawPort, "08001");
        }
        int port = rawPort > 0 ? rawPort : 6330;

        String user = "root";
        String password = "";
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
        boolean tlsExplicit = query.containsKey("tls");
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
                tlsExplicit = true;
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
        if (caPem != null && !tlsExplicit) {
            tlsMode = "require";
        }

        List<WireProtocol.DsnEndpoint> endpoints = (multiEndpoints != null && !multiEndpoints.isEmpty())
                ? Collections.unmodifiableList(multiEndpoints)
                : Collections.singletonList(new WireProtocol.DsnEndpoint(host, port));
        return new WireProtocol.DsnConfig(host, port, endpoints, user, password, db, timeoutMs, hint, tlsMode, caPem);
    }

    private static WireProtocol.DsnEndpoint parseSingleEndpoint(String ep, String rawUrl) throws SQLException {
        String h;
        int p = 6330;
        if (ep.startsWith("[")) {
            int close = ep.indexOf(']');
            if (close < 0) {
                throw new SQLException("Invalid IPv6 host in RustSQL URL: " + redactUrl(rawUrl), "08001");
            }
            h = ep.substring(1, close);
            if (h.isEmpty()) {
                throw new SQLException("Missing IPv6 host in RustSQL URL: " + redactUrl(rawUrl), "08001");
            }
            String rem = ep.substring(close + 1);
            if (rem.startsWith(":")) {
                p = parseExplicitPort(rem.substring(1));
            } else if (!rem.isEmpty()) {
                throw new SQLException("Invalid IPv6 endpoint in RustSQL URL: " + redactUrl(rawUrl), "08001");
            }
        } else {
            int colon = ep.lastIndexOf(':');
            if (colon >= 0) {
                h = ep.substring(0, colon);
                if (h.isEmpty() || h.indexOf(':') >= 0) {
                    throw new SQLException("Invalid host endpoint in RustSQL URL: " + redactUrl(rawUrl), "08001");
                }
                p = parseExplicitPort(ep.substring(colon + 1));
            } else {
                h = ep;
            }
        }
        return new WireProtocol.DsnEndpoint(h, p);
    }

    private static int parseExplicitPort(String portStr) throws SQLException {
        try {
            int p = Integer.parseInt(portStr);
            if (p < 1 || p > 65535) {
                throw new SQLException("Invalid port in RustSQL URL: " + portStr, "08001");
            }
            return p;
        } catch (NumberFormatException e) {
            throw new SQLException("Invalid port in RustSQL URL: " + portStr, "08001", e);
        }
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
        String s = rawUrl.trim();
        int authStart;
        if (s.startsWith("jdbc:rustsql://")) {
            authStart = "jdbc:rustsql://".length();
        } else if (s.startsWith("rustsql://")) {
            authStart = "rustsql://".length();
        } else if (s.startsWith("jdbc:rustsql:")) {
            authStart = "jdbc:rustsql:".length();
        } else {
            int schemeIdx = s.indexOf("://");
            int qOrSlash = s.indexOf('?');
            if (schemeIdx >= 0 && (qOrSlash < 0 || schemeIdx < qOrSlash)) {
                authStart = schemeIdx + 3;
            } else {
                return s;
            }
        }
        int slashIdx = s.indexOf('/', authStart);
        int qIdx = s.indexOf('?', authStart);
        int authorityEnd = s.length();
        if (slashIdx >= 0 && slashIdx < authorityEnd) authorityEnd = slashIdx;
        if (qIdx >= 0 && qIdx < authorityEnd) authorityEnd = qIdx;
        int atIdx = s.lastIndexOf('@', authorityEnd - 1);
        if (atIdx < authStart) return s;
        int colonIdx = s.indexOf(':', authStart);
        if (colonIdx < 0 || colonIdx > atIdx) return s;
        return s.substring(0, colonIdx + 1) + "***" + s.substring(atIdx);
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
