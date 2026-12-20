import fs from "node:fs";
import net from "node:net";
import tls from "node:tls";
import crypto from "node:crypto";

export const PROTO_VERSION = 1;
export const MAX_PAYLOAD_LEN = 64 * 1024 * 1024;
export const FLAG_COMPRESSED = 0x01;
export const FLAG_ARROW_IPC = 0x02;
export const FLAG_MORE = 0x04;

export const MSG_AUTH_HELLO = 0x01;
export const MSG_AUTH_CHALLENGE = 0x02;
export const MSG_AUTH_RESPONSE = 0x03;
export const MSG_AUTH_OK = 0x04;
export const MSG_QUERY = 0x10;
export const MSG_PREPARE = 0x11;
export const MSG_PREPARE_OK = 0x12;
export const MSG_EXECUTE = 0x13;
export const MSG_CLOSE_STMT = 0x14;
export const MSG_RESULT_HEADER = 0x20;
export const MSG_ROW_CHUNK = 0x21;
export const MSG_RESULT_END = 0x22;
export const MSG_ERROR = 0x30;
export const MSG_PING = 0x40;
export const MSG_PONG = 0x41;
export const MSG_USE_DB = 0x42;
export const MSG_DUMP_DB = 0x43;
export const MSG_DUMP_CHUNK = 0x44;

const MAX_IDLE_BUFFER_BYTES = 1024 * 1024;

export class RustSqlError extends Error {
  constructor(message, code = 0, sqliteCode = 0) {
    super(message);
    this.name = "RustSqlError";
    this.code = code;
    this.sqliteCode = sqliteCode;
  }
}

export function sqliteCodeToName(code) {
  const base = Number(code) & 0xff;
  switch (base) {
    case 1: return "SQLITE_ERROR";
    case 2: return "SQLITE_INTERNAL";
    case 3: return "SQLITE_PERM";
    case 4: return "SQLITE_ABORT";
    case 5: return "SQLITE_BUSY";
    case 6: return "SQLITE_LOCKED";
    case 8: return "SQLITE_READONLY";
    case 14: return "SQLITE_CANTOPEN";
    case 19: return "SQLITE_CONSTRAINT";
    case 20: return "SQLITE_MISMATCH";
    case 21: return "SQLITE_MISUSE";
    case 25: return "SQLITE_RANGE";
    case 26: return "SQLITE_NOTADB";
    default: return "SQLITE_ERROR";
  }
}

/**
 * Error class matching `better-sqlite3`'s `SqliteError` (with `.code` string + numeric `.sqliteCode`).
 */
export class SqliteError extends Error {
  constructor(message, code = "SQLITE_ERROR", sqliteCode = 1) {
    super(message);
    this.name = "SqliteError";
    this.code = typeof code === "string" ? code : sqliteCodeToName(code);
    this.sqliteCode = sqliteCode;
  }
}

export function packStr(s) {
  const b = Buffer.from(s, "utf8");
  const len = Buffer.allocUnsafe(4);
  len.writeUInt32BE(b.length, 0);
  return Buffer.concat([len, b]);
}

export function packBytes(b) {
  const len = Buffer.allocUnsafe(4);
  len.writeUInt32BE(b.length, 0);
  return Buffer.concat([len, b]);
}

export function isPlainObject(v) {
  if (v === null || typeof v !== "object") return false;
  if (Buffer.isBuffer(v) || ArrayBuffer.isView(v) || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

export function safeDecodeURIComponent(s, label) {
  try {
    return decodeURIComponent(s);
  } catch (err) {
    throw new RustSqlError(`Invalid percent-encoding in DSN ${label}: ${err.message}`);
  }
}

export function stripIpv6Brackets(host) {
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

export function bigIntToSafeNumber(big) {
  return big >= BigInt(Number.MIN_SAFE_INTEGER) && big <= BigInt(Number.MAX_SAFE_INTEGER)
    ? Number(big)
    : big;
}

export function hintByte(hint, fallback) {
  if (hint === undefined || hint === null) return fallback;
  const norm = String(hint).toLowerCase();
  if (norm === "olap") return 1;
  if (norm === "sqlite") return 2;
  if (norm === "auto") return 0;
  throw new RustSqlError(`Invalid engine hint: ${hint}`);
}

export function packValue(v) {
  if (v === null || v === undefined) return Buffer.from([0]);
  if (typeof v === "boolean") {
    const b = Buffer.allocUnsafe(9);
    b[0] = 1;
    b.writeBigInt64BE(v ? 1n : 0n, 1);
    return b;
  }
  if (typeof v === "bigint") {
    if (v < -(1n << 63n) || v > (1n << 63n) - 1n) {
      throw new RangeError(`BigInt value out of signed 64-bit range: ${v}`);
    }
    const b = Buffer.allocUnsafe(9);
    b[0] = 1;
    b.writeBigInt64BE(v, 1);
    return b;
  }
  if (typeof v === "number") {
    if (Number.isInteger(v) && Number.isSafeInteger(v)) {
      const b = Buffer.allocUnsafe(9);
      b[0] = 1;
      b.writeBigInt64BE(BigInt(v), 1);
      return b;
    }
    const b = Buffer.allocUnsafe(9);
    b[0] = 2;
    b.writeDoubleBE(v, 1);
    return b;
  }
  if (typeof v === "string") return Buffer.concat([Buffer.from([3]), packStr(v)]);
  if (Buffer.isBuffer(v)) return Buffer.concat([Buffer.from([4]), packBytes(v)]);
  if (ArrayBuffer.isView(v)) {
    return Buffer.concat([Buffer.from([4]), packBytes(Buffer.from(v.buffer, v.byteOffset, v.byteLength))]);
  }
  throw new RustSqlError(`Unsupported parameter type: ${typeof v}`);
}

export function packParams(params) {
  if (params === null || params === undefined) return Buffer.from([0]);
  if (Array.isArray(params)) {
    if (params.length === 0) return Buffer.from([0]);
    const hdr = Buffer.allocUnsafe(5);
    hdr[0] = 1;
    hdr.writeUInt32BE(params.length, 1);
    return Buffer.concat([hdr, ...params.map(packValue)]);
  }
  if (!isPlainObject(params)) {
    throw new RustSqlError(
      `Parameters must be an Array or plain Object, got ${Object.prototype.toString.call(params)}`
    );
  }
  const entries = Object.entries(params);
  if (entries.length === 0) return Buffer.from([0]);
  const hdr = Buffer.allocUnsafe(5);
  hdr[0] = 2;
  hdr.writeUInt32BE(entries.length, 1);
  const parts = [hdr];
  for (const [k, v] of entries) {
    parts.push(packStr(k), packValue(v));
  }
  return Buffer.concat(parts);
}

export function readStr(buf, pos) {
  if (pos < 0 || buf.length - pos < 4) {
    throw new RustSqlError("Truncated string length in wire frame");
  }
  const n = buf.readUInt32BE(pos);
  pos += 4;
  if (n > buf.length - pos) {
    throw new RustSqlError(`Truncated string bytes in wire frame (need ${n})`);
  }
  return [buf.subarray(pos, pos + n).toString("utf8"), pos + n];
}

export function readValue(buf, pos, safeIntegers = false) {
  if (pos < 0 || pos >= buf.length) {
    throw new RustSqlError("Truncated value tag in wire frame");
  }
  const tag = buf[pos++];
  if (tag === 0) return [null, pos];
  if (tag === 1) {
    if (buf.length - pos < 8) throw new RustSqlError("Truncated int64 in wire frame");
    const big = buf.readBigInt64BE(pos);
    return [safeIntegers ? big : bigIntToSafeNumber(big), pos + 8];
  }
  if (tag === 2) {
    if (buf.length - pos < 8) throw new RustSqlError("Truncated float64 in wire frame");
    return [buf.readDoubleBE(pos), pos + 8];
  }
  if (tag === 3) return readStr(buf, pos);
  if (tag === 4) {
    if (buf.length - pos < 4) throw new RustSqlError("Truncated blob length in wire frame");
    const n = buf.readUInt32BE(pos);
    pos += 4;
    if (n > buf.length - pos) {
      throw new RustSqlError(`Truncated blob bytes in wire frame (need ${n})`);
    }
    return [Buffer.from(buf.subarray(pos, pos + n)), pos + n];
  }
  throw new RustSqlError(`Unknown SqlValue tag: ${tag}`);
}

export function decodeError(payload, reader = null) {
  if (payload.length < 8) {
    const err = new RustSqlError("Truncated server error payload");
    if (reader) reader._failAll(err);
    return err;
  }
  const code = payload.readUInt32BE(0);
  const sqliteCode = payload.readInt32BE(4);
  try {
    const [msg] = readStr(payload, 8);
    return new RustSqlError(msg, code, sqliteCode);
  } catch (err) {
    if (reader) reader._failAll(err);
    return err;
  }
}

export function redactDsn(dsn) {
  if (typeof dsn !== "string") return "";
  const s = dsn.trim();
  const idx = s.indexOf("://");
  if (idx < 0) return s;
  const authStart = idx + 3;
  const slashIdx = s.indexOf("/", authStart);
  const qIdx = s.indexOf("?", authStart);
  let authEnd = s.length;
  if (slashIdx >= 0 && slashIdx < authEnd) authEnd = slashIdx;
  if (qIdx >= 0 && qIdx < authEnd) authEnd = qIdx;
  const atIdx = s.lastIndexOf("@", authEnd - 1);
  if (atIdx < authStart) return s;
  const colonIdx = s.indexOf(":", authStart);
  if (colonIdx < 0 || colonIdx > atIdx) return s;
  return `${s.slice(0, colonIdx + 1)}***${s.slice(atIdx)}`;
}

function parseSingleEndpoint(ep) {
  if (ep.startsWith("[")) {
    const rbr = ep.indexOf("]");
    if (rbr < 0) throw new RustSqlError(`Unclosed IPv6 bracket in RustSQL DSN: ${ep}`);
    const h = ep.slice(1, rbr);
    if (!h) throw new RustSqlError("Missing IPv6 host in RustSQL DSN");
    const rem = ep.slice(rbr + 1);
    if (!rem) return { host: h, port: 6330 };
    if (!rem.startsWith(":")) throw new RustSqlError(`Invalid IPv6 endpoint in RustSQL DSN: ${ep}`);
    const pStr = rem.slice(1);
    const p = Number(pStr);
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      throw new RustSqlError(`Invalid port in RustSQL DSN: ${pStr}`);
    }
    return { host: h, port: p };
  }
  const colon = ep.lastIndexOf(":");
  if (colon >= 0) {
    const h = ep.slice(0, colon);
    const pStr = ep.slice(colon + 1);
    if (!h || h.includes(":")) throw new RustSqlError(`Invalid host endpoint in RustSQL DSN: ${ep}`);
    const p = Number(pStr);
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      throw new RustSqlError(`Invalid port in RustSQL DSN: ${pStr}`);
    }
    return { host: h, port: p };
  }
  return { host: ep, port: 6330 };
}

export function splitMultiHostDsn(dsn) {
  if (typeof dsn !== "string" || !dsn.toLowerCase().startsWith("rustsql://")) {
    return { normalized: dsn, endpoints: null };
  }
  const rest = dsn.slice(10);
  let authEnd = rest.length;
  for (const sep of ["/", "?", "#"]) {
    const idx = rest.indexOf(sep);
    if (idx >= 0 && idx < authEnd) authEnd = idx;
  }
  const authority = rest.slice(0, authEnd);
  const suffix = rest.slice(authEnd);
  const at = authority.lastIndexOf("@");
  const userinfo = at >= 0 ? authority.slice(0, at + 1) : "";
  const hostsPart = at >= 0 ? authority.slice(at + 1) : authority;
  if (!hostsPart.includes(",")) {
    return { normalized: dsn, endpoints: null };
  }
  const endpoints = [];
  let firstRaw = "";
  for (const rawEp of hostsPart.split(",")) {
    const ep = rawEp.trim();
    if (!ep) throw new RustSqlError("Empty host entry in multi-host RustSQL DSN");
    endpoints.push(parseSingleEndpoint(ep));
    if (!firstRaw) firstRaw = ep;
  }
  return { normalized: `rustsql://${userinfo}${firstRaw}${suffix}`, endpoints };
}

export function parseDsn(dsn, defaultTimeoutMs = 10000) {
  const { normalized, endpoints: multiEndpoints } = splitMultiHostDsn(dsn);
  let u;
  try {
    u = new URL(normalized);
  } catch (err) {
    throw new RustSqlError(`Invalid RustSQL DSN: ${err.message}`);
  }
  if (u.protocol !== "rustsql:") {
    throw new RustSqlError(`Unsupported DSN scheme: ${u.protocol}`);
  }
  if (!u.hostname) {
    throw new RustSqlError("Missing host in RustSQL DSN");
  }
  const host = stripIpv6Brackets(u.hostname);
  const port = u.port === "" ? 6330 : Number(u.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new RustSqlError(`Invalid port in RustSQL DSN: ${u.port}`);
  }
  const username = u.username ? safeDecodeURIComponent(u.username, "username") : "root";
  const password = u.password ? safeDecodeURIComponent(u.password, "password") : "";
  const rawDb = u.pathname.replace(/^\/+/, "").split("/")[0];
  const database = rawDb ? safeDecodeURIComponent(rawDb, "database") : "default";

  const engParam = (u.searchParams.get("engine") || "auto").toLowerCase();
  if (!["", "auto", "olap", "sqlite"].includes(engParam)) {
    throw new RustSqlError(`Invalid engine hint: ${engParam}`);
  }
  const defaultHint = hintByte(engParam, 0);

  let timeoutMs = defaultTimeoutMs > 0 ? defaultTimeoutMs : 10000;
  if (u.searchParams.has("timeout_ms")) {
    const rawTimeout = u.searchParams.get("timeout_ms");
    const parsed = rawTimeout === "" ? NaN : Number(rawTimeout);
    if (!Number.isInteger(parsed) || parsed <= 0) {
      throw new RustSqlError(`Invalid timeout_ms: ${rawTimeout}`);
    }
    timeoutMs = parsed;
  }

  const tlsExplicit = u.searchParams.has("tls");
  const tlsMode = (u.searchParams.get("tls") || "off").toLowerCase();
  let useTls = false;
  let preferTls = false;
  let insecure = false;
  if (["", "off", "false", "0"].includes(tlsMode)) {
    useTls = false;
  } else if (["require", "on", "true", "1"].includes(tlsMode)) {
    useTls = true;
  } else if (tlsMode === "prefer") {
    useTls = true;
    preferTls = true;
  } else if (tlsMode === "insecure") {
    useTls = true;
    insecure = true;
  } else {
    throw new RustSqlError(`Invalid tls mode: ${tlsMode}`);
  }

  let ca;
  if (u.searchParams.has("ca_pem")) {
    const caPemPath = u.searchParams.get("ca_pem");
    if (!caPemPath) {
      throw new RustSqlError("ca_pem cannot be empty");
    }
    if (!tlsExplicit) {
      useTls = true;
    }
    if (useTls) {
      ca = fs.readFileSync(caPemPath);
      const pemText = ca.toString("utf8");
      const certBlocks = pemText.match(
        /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g
      );
      if (!certBlocks || certBlocks.length === 0) {
        throw new RustSqlError(
          `Invalid ca_pem '${caPemPath}': no PEM certificate found`,
          1007
        );
      }
      for (const block of certBlocks) {
        try {
          new crypto.X509Certificate(block);
        } catch (e) {
          throw new RustSqlError(
            `Invalid ca_pem '${caPemPath}': ${e.message}`,
            1007
          );
        }
      }
    }
  }

  const endpoints = multiEndpoints && multiEndpoints.length > 0 ? multiEndpoints : [{ host, port }];
  return { host, port, endpoints, username, password, database, defaultHint, timeoutMs, useTls, preferTls, insecure, ca };
}

const NON_TLS_NETWORK_CODES = new Set([
  "ENOTFOUND",
  "EAI_AGAIN",
  "EAI_NONAME",
  "ECONNREFUSED",
  "ECONNRESET",
  "EPIPE",
  "ECONNABORTED",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "EADDRNOTAVAIL",
  "ETIMEDOUT",
  "ERR_TIMEOUT",
]);

function isTlsCertVerifyError(err) {
  const code = err && typeof err.code === "string" ? err.code : "";
  if (NON_TLS_NETWORK_CODES.has(code)) {
    return false;
  }
  if (
    code === "UNABLE_TO_VERIFY_LEAF_SIGNATURE" ||
    code === "UNABLE_TO_GET_ISSUER_CERT" ||
    code === "UNABLE_TO_GET_ISSUER_CERT_LOCALLY" ||
    code === "SELF_SIGNED_CERT_IN_CHAIN" ||
    code === "DEPTH_ZERO_SELF_SIGNED_CERT" ||
    code === "ERR_TLS_CERT_ALTNAME_INVALID" ||
    code === "ERR_TLS_CERT_ALTNAME_FORMAT" ||
    code === "HOSTNAME_MISMATCH" ||
    code === "INVALID_PURPOSE" ||
    code === "CERT_HAS_EXPIRED" ||
    code === "CERT_NOT_YET_VALID" ||
    code.startsWith("CERT_") ||
    code.startsWith("ERR_OSSL_X509_") ||
    code.includes("SELF_SIGNED") ||
    code.includes("UNABLE_TO_VERIFY")
  ) {
    return true;
  }
  const msg = err && typeof err.message === "string" ? err.message.toLowerCase() : "";
  return (
    msg.includes("certificate") ||
    msg.includes("self-signed") ||
    msg.includes("self signed") ||
    msg.includes("unable to verify") ||
    msg.includes("altname") ||
    msg.includes("unknown ca") ||
    msg.includes("local issuer")
  );
}

function isConnectTimeoutError(err) {
  if (!err) return false;
  if (err.code === "ETIMEDOUT" || err.code === "ERR_TIMEOUT") return true;
  if (err instanceof RustSqlError && (err.code === 1008 || /timeout/i.test(err.message))) return true;
  return false;
}

// Strict allowlist for tls=prefer plaintext fallback: ONLY allow fallback when the peer
// rejected ClientHello as a plaintext listener (EOF/reset or non-TLS record), failing closed
// on TLS fatal alerts, certificate verification errors, and timeouts.
function isPlaintextTlsRejection(err) {
  if (!err || isTlsCertVerifyError(err) || isConnectTimeoutError(err)) {
    return false;
  }
  const code = typeof err.code === "string" ? err.code : "";
  const msg = typeof err.message === "string" ? err.message.toLowerCase() : "";
  if (code.includes("ALERT") || msg.includes("alert")) {
    return false;
  }
  if (
    code === "ECONNRESET" ||
    code === "EPIPE" ||
    code === "ECONNABORTED" ||
    code === "ERR_SOCKET_CLOSED" ||
    code === "ERR_SSL_WRONG_VERSION_NUMBER" ||
    code === "ERR_SSL_PACKET_LENGTH_TOO_LONG" ||
    code === "ERR_SSL_HTTP_REQUEST" ||
    code === "ERR_SSL_UNEXPECTED_EOF_WHILE_READING"
  ) {
    return true;
  }
  return (
    msg.includes("wrong version number") ||
    msg.includes("packet length too long") ||
    msg.includes("http request") ||
    msg.includes("unexpected eof while reading") ||
    msg.includes("socket disconnected before secure tls connection was established")
  );
}

export async function dialSocket(cfg) {
  const endpoints = Array.isArray(cfg.endpoints) && cfg.endpoints.length > 0
    ? cfg.endpoints
    : [{ host: cfg.host, port: cfg.port }];
  let lastErr = null;
  for (const ep of endpoints) {
    try {
      return await dialSingleEndpoint(cfg, ep.host, ep.port);
    } catch (err) {
      if (isTlsCertVerifyError(err)) throw err;
      lastErr = err;
    }
  }
  throw lastErr || new RustSqlError("No endpoints configured in RustSQL DSN");
}

function isFatalFailoverError(err) {
  if (isTlsCertVerifyError(err)) return true;
  if (err instanceof RustSqlError && (err.code === 1004 || err.code === 1005 || err.code === 1006 || err.code === 1007)) {
    return true;
  }
  return false;
}

export async function connectAndAuthenticate(cfg) {
  const endpoints = Array.isArray(cfg.endpoints) && cfg.endpoints.length > 0
    ? cfg.endpoints
    : [{ host: cfg.host, port: cfg.port }];
  let lastErr = null;
  for (const ep of endpoints) {
    let socket = null;
    try {
      socket = await dialSingleEndpoint(cfg, ep.host, ep.port);
      const reader = new FrameReader(socket);
      let timer;
      const auth = await Promise.race([
        performAuthHandshake(socket, reader, cfg),
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            const err = new RustSqlError(
              `Authentication handshake timeout after ${cfg.timeoutMs}ms`,
              1008,
              5
            );
            reader._failAll(err);
            reject(err);
          }, cfg.timeoutMs);
        }),
      ]).finally(() => clearTimeout(timer));
      return { socket, reader, sessionId: auth.sessionId, database: auth.database };
    } catch (err) {
      if (socket) socket.destroy();
      if (isFatalFailoverError(err)) throw err;
      lastErr = err;
    }
  }
  throw lastErr || new RustSqlError("No endpoints configured in RustSQL DSN");
}

async function dialSingleEndpoint(cfg, host, port) {
  const dial = (withTls) =>
    new Promise((resolve, reject) => {
      let settled = false;
      const onErr = (err) => {
        if (!settled) {
          settled = true;
          reject(err);
        }
      };
      const onTimeout = () => {
        const err = new RustSqlError(`Connect timeout after ${cfg.timeoutMs}ms`, 1008, 5);
        s.destroy(err);
        onErr(err);
      };
      const onReady = () => {
        if (!settled) {
          settled = true;
          s.removeListener("error", onErr);
          s.removeListener("timeout", onTimeout);
          s.setTimeout(0);
          resolve(s);
        }
      };
      const s = withTls
        ? tls.connect(
            {
              host,
              port,
              servername: net.isIP(host) ? undefined : host,
              rejectUnauthorized: !cfg.insecure,
              minVersion: "TLSv1.2",
              ca: cfg.ca,
            },
            onReady
          )
        : net.createConnection({ host, port }, onReady);
      s.setTimeout(cfg.timeoutMs, onTimeout);
      s.once("error", onErr);
    });

  let socket;
  try {
    socket = await dial(cfg.useTls);
  } catch (err) {
    if (cfg.preferTls && isPlaintextTlsRejection(err)) {
      socket = await dial(false);
    } else {
      throw err;
    }
  }
  socket.setNoDelay(true);
  return socket;
}

export class FrameReader {
  constructor(socket) {
    this.socket = socket;
    this.chunks = [];
    this.headOffset = 0;
    this.totalBytes = 0;
    this.waiters = [];
    this.closedErr = null;
    this.paused = false;

    socket.on("data", (chunk) => {
      if (this.closedErr) return;
      if (chunk.length > 0) {
        this.chunks.push(chunk);
        this.totalBytes += chunk.length;
        this._drain();
        if (this.waiters.length === 0 && this.totalBytes >= MAX_IDLE_BUFFER_BYTES && !this.paused) {
          this.paused = true;
          this.socket.pause();
        }
      }
    });
    socket.on("error", (err) => {
      if (!this.closedErr) this.closedErr = err;
      if (!this.socket.destroyed) this.socket.destroy();
      this._drain();
    });
    socket.on("close", () => {
      if (!this.closedErr) this.closedErr = new RustSqlError("Connection closed");
      this._drain();
    });
  }

  readFrame() {
    return new Promise((resolve, reject) => {
      if (this.closedErr && this.totalBytes === 0) {
        reject(this.closedErr);
        return;
      }
      this.waiters.push({ resolve, reject });
      this._drain();
      if (
        this.paused &&
        !this.socket.destroyed &&
        (this.waiters.length > 0 || this.totalBytes < MAX_IDLE_BUFFER_BYTES)
      ) {
        this.paused = false;
        this.socket.resume();
      }
    });
  }

  _peekBytes(n) {
    const out = Buffer.allocUnsafe(n);
    let copied = 0;
    let idx = 0;
    let off = this.headOffset;
    while (copied < n) {
      const ch = this.chunks[idx];
      const take = Math.min(n - copied, ch.length - off);
      ch.copy(out, copied, off, off + take);
      copied += take;
      idx++;
      off = 0;
    }
    return out;
  }

  _consumeBytes(n) {
    const out = Buffer.allocUnsafe(n);
    let copied = 0;
    while (copied < n) {
      const ch = this.chunks[0];
      const avail = ch.length - this.headOffset;
      const take = Math.min(n - copied, avail);
      ch.copy(out, copied, this.headOffset, this.headOffset + take);
      copied += take;
      this.headOffset += take;
      this.totalBytes -= take;
      if (this.headOffset === ch.length) {
        this.chunks.shift();
        this.headOffset = 0;
      }
    }
    return out;
  }

  _rejectOnEof() {
    this.chunks = [];
    this.headOffset = 0;
    this.totalBytes = 0;
    while (this.waiters.length > 0) {
      this.waiters.shift().reject(this.closedErr);
    }
  }

  _drain() {
    while (this.waiters.length > 0) {
      if (this.totalBytes < 8) {
        if (this.closedErr) this._rejectOnEof();
        return;
      }
      const hdr = this._peekBytes(8);
      if (hdr[0] !== 0x52 || hdr[1] !== 0x53) {
        this._failAll(new RustSqlError("Invalid frame magic"));
        return;
      }
      const msgType = hdr[2];
      const flags = hdr[3];
      if ((flags & (FLAG_COMPRESSED | FLAG_ARROW_IPC)) !== 0) {
        this._failAll(new RustSqlError(`Unsupported frame flags: 0x${flags.toString(16)}`));
        return;
      }
      const len = hdr.readUInt32BE(4);
      if (len > MAX_PAYLOAD_LEN) {
        this._failAll(new RustSqlError(`Frame payload too large: ${len}`));
        return;
      }
      if (this.totalBytes < 8 + len) {
        if (this.closedErr) this._rejectOnEof();
        return;
      }
      this._consumeBytes(8);
      const payload = len > 0 ? this._consumeBytes(len) : Buffer.alloc(0);
      this.waiters.shift().resolve({ msgType, flags, payload });
    }
  }

  _failAll(err) {
    if (!this.closedErr) this.closedErr = err;
    this.chunks = [];
    this.headOffset = 0;
    this.totalBytes = 0;
    if (!this.socket.destroyed) this.socket.destroy();
    while (this.waiters.length > 0) {
      this.waiters.shift().reject(this.closedErr);
    }
  }
}

export function writeFrame(socket, msgType, flags, payload) {
  return new Promise((resolve, reject) => {
    if (!socket || socket.destroyed) {
      reject(new RustSqlError("Connection is closed"));
      return;
    }
    if (payload.length > MAX_PAYLOAD_LEN) {
      reject(new RustSqlError(`Outbound payload exceeds 64 MiB (${payload.length})`));
      return;
    }
    const hdr = Buffer.allocUnsafe(8);
    hdr[0] = 0x52;
    hdr[1] = 0x53;
    hdr[2] = msgType;
    hdr[3] = flags;
    hdr.writeUInt32BE(payload.length, 4);
    socket.write(payload.length > 0 ? Buffer.concat([hdr, payload]) : hdr, (err) =>
      err ? reject(err) : resolve()
    );
  });
}

export async function performAuthHandshake(socket, reader, cfg) {
  const ver = Buffer.allocUnsafe(2);
  ver.writeUInt16BE(PROTO_VERSION, 0);
  const caps = Buffer.allocUnsafe(4);
  caps.writeUInt32BE(0, 0);
  await writeFrame(
    socket,
    MSG_AUTH_HELLO,
    0,
    Buffer.concat([ver, packStr(cfg.username), packStr(cfg.database), caps])
  );

  const chall = await reader.readFrame();
  if (chall.msgType === MSG_ERROR) throw decodeError(chall.payload, reader);
  if (chall.msgType !== MSG_AUTH_CHALLENGE || chall.payload.length < 32) {
    throw new RustSqlError(`Expected AuthChallenge, got 0x${chall.msgType.toString(16)}`);
  }
  const nonce = chall.payload.subarray(0, 32);

  const key = crypto.createHash("sha256").update(cfg.password, "utf8").digest();
  const mac = crypto.createHmac("sha256", key).update(nonce).digest();
  await writeFrame(socket, MSG_AUTH_RESPONSE, 0, mac);

  const ok = await reader.readFrame();
  if (ok.msgType === MSG_ERROR) throw decodeError(ok.payload, reader);
  if (ok.msgType !== MSG_AUTH_OK || ok.payload.length < 8) {
    throw new RustSqlError(`Expected AuthOk, got 0x${ok.msgType.toString(16)}`);
  }
  const sessionId = ok.payload.readBigUInt64BE(0);
  const [database] = readStr(ok.payload, 8);
  return { sessionId, database };
}

export async function readQueryResult(reader, { safeIntegers = false } = {}) {
  let columns = [];
  let seenHeader = false;
  const rows = [];
  while (true) {
    const { msgType, payload } = await reader.readFrame();
    if (msgType === MSG_RESULT_HEADER) {
      if (payload.length < 5) {
        const err = new RustSqlError("Malformed ResultHeader");
        reader._failAll(err);
        throw err;
      }
      const colCount = payload.readUInt32BE(1);
      if (colCount > Math.floor((payload.length - 5) / 8)) {
        const err = new RustSqlError(`Invalid ResultHeader colCount: ${colCount}`);
        reader._failAll(err);
        throw err;
      }
      let pos = 5;
      columns = [];
      try {
        for (let i = 0; i < colCount; i++) {
          let name, declType;
          [name, pos] = readStr(payload, pos);
          [declType, pos] = readStr(payload, pos);
          columns.push({ name, declType });
        }
        seenHeader = true;
      } catch (err) {
        reader._failAll(err);
        throw err;
      }
    } else if (msgType === MSG_ROW_CHUNK) {
      if (!seenHeader) {
        const err = new RustSqlError("Received RowChunk before ResultHeader");
        reader._failAll(err);
        throw err;
      }
      if (payload.length < 8) {
        const err = new RustSqlError("Malformed RowChunk");
        reader._failAll(err);
        throw err;
      }
      const rowCount = payload.readUInt32BE(0);
      const colCount = payload.readUInt32BE(4);
      const rem = payload.length - 8;
      if (rowCount > 0 && (colCount === 0 || colCount !== columns.length || rowCount * colCount > rem)) {
        const err = new RustSqlError(
          `Invalid RowChunk dims: ${rowCount}x${colCount} (expected cols=${columns.length})`
        );
        reader._failAll(err);
        throw err;
      }
      let pos = 8;
      try {
        for (let r = 0; r < rowCount; r++) {
          const row = new Array(colCount);
          for (let c = 0; c < colCount; c++) {
            [row[c], pos] = readValue(payload, pos, safeIntegers);
          }
          rows.push(row);
        }
      } catch (err) {
        reader._failAll(err);
        throw err;
      }
    } else if (msgType === MSG_RESULT_END) {
      if (payload.length < 33) {
        const err = new RustSqlError("Malformed ResultEnd");
        reader._failAll(err);
        throw err;
      }
      const engine = payload[0] === 1 ? "OLAP" : "SQLITE";
      const changesBig = payload.readBigUInt64BE(1);
      const lastIdBig = payload.readBigInt64BE(9);
      const elapsedUs = Number(payload.readBigUInt64BE(25));
      const changesVal = safeIntegers ? changesBig : bigIntToSafeNumber(changesBig);
      const lastIdVal = safeIntegers ? lastIdBig : bigIntToSafeNumber(lastIdBig);
      return {
        columns,
        rows,
        changes: changesVal,
        rowsAffected: changesVal,
        lastInsertRowid: lastIdVal,
        engine,
        elapsedUs,
      };
    } else if (msgType === MSG_ERROR) {
      throw decodeError(payload, reader);
    } else {
      const err = new RustSqlError(`Unexpected message type 0x${msgType.toString(16)}`);
      reader._failAll(err);
      throw err;
    }
  }
}
