import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import util from "node:util";
import { createRequire } from "node:module";
import { MessageChannel, Worker, receiveMessageOnPort } from "node:worker_threads";

const require = createRequire(import.meta.url);

function loadNodeSqlite() {
  return require("node:sqlite");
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

function sqliteCodeToName(code) {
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

// Self-contained inline worker source so bundlers (Next.js / webpack / esbuild / tsx)
// never fail to locate external worker script files.
const REMOTE_WORKER_CODE = `
import fs from "node:fs";
import net from "node:net";
import tls from "node:tls";
import crypto from "node:crypto";
import { workerData } from "node:worker_threads";

const PROTO_VERSION = 1;
const MAX_PAYLOAD_LEN = 64 * 1024 * 1024;
const FLAG_COMPRESSED = 0x01;
const FLAG_ARROW_IPC = 0x02;
const FLAG_MORE = 0x04;
const MSG_AUTH_HELLO = 0x01;
const MSG_AUTH_CHALLENGE = 0x02;
const MSG_AUTH_RESPONSE = 0x03;
const MSG_AUTH_OK = 0x04;
const MSG_QUERY = 0x10;
const MSG_PREPARE = 0x11;
const MSG_PREPARE_OK = 0x12;
const MSG_EXECUTE = 0x13;
const MSG_CLOSE_STMT = 0x14;
const MSG_RESULT_HEADER = 0x20;
const MSG_ROW_CHUNK = 0x21;
const MSG_RESULT_END = 0x22;
const MSG_ERROR = 0x30;
const MSG_PING = 0x40;
const MSG_PONG = 0x41;
const MSG_DUMP_DB = 0x43;
const MSG_DUMP_CHUNK = 0x44;

function bigIntToSafeNumber(big) {
  return big >= BigInt(Number.MIN_SAFE_INTEGER) && big <= BigInt(Number.MAX_SAFE_INTEGER)
    ? Number(big)
    : big;
}
function stripIpv6Brackets(host) {
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}
function packStr(s) {
  const b = Buffer.from(s, "utf8");
  const len = Buffer.allocUnsafe(4);
  len.writeUInt32BE(b.length, 0);
  return Buffer.concat([len, b]);
}
function packBytes(b) {
  const len = Buffer.allocUnsafe(4);
  len.writeUInt32BE(b.length, 0);
  return Buffer.concat([len, b]);
}
function isPlainObject(v) {
  if (v === null || typeof v !== "object") return false;
  if (Buffer.isBuffer(v) || ArrayBuffer.isView(v) || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}
function safeDecodeURIComponent(s, label) {
  try { return decodeURIComponent(s); }
  catch (err) { throw new Error("Invalid percent-encoding in DSN " + label + ": " + err.message); }
}
function packValue(v) {
  if (v === null || v === undefined) return Buffer.from([0]);
  if (typeof v === "boolean") {
    const b = Buffer.allocUnsafe(9);
    b[0] = 1;
    b.writeBigInt64BE(v ? 1n : 0n, 1);
    return b;
  }
  if (typeof v === "bigint") {
    if (v < -(1n << 63n) || v > (1n << 63n) - 1n) {
      throw new RangeError("BigInt value out of signed 64-bit range: " + v);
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
  throw new TypeError("Unsupported SQLite parameter type: " + typeof v);
}
function packParams(params) {
  if (params === null || params === undefined) return Buffer.from([0]);
  if (Array.isArray(params)) {
    if (params.length === 0) return Buffer.from([0]);
    const hdr = Buffer.allocUnsafe(5);
    hdr[0] = 1;
    hdr.writeUInt32BE(params.length, 1);
    return Buffer.concat([hdr, ...params.map(packValue)]);
  }
  if (!isPlainObject(params)) {
    throw new TypeError("Parameters must be an Array or plain Object");
  }
  const entries = Object.entries(params);
  if (entries.length === 0) return Buffer.from([0]);
  const hdr = Buffer.allocUnsafe(5);
  hdr[0] = 2;
  hdr.writeUInt32BE(entries.length, 1);
  const parts = [hdr];
  for (const [k, v] of entries) parts.push(packStr(k), packValue(v));
  return Buffer.concat(parts);
}
function readStr(buf, pos) {
  if (pos < 0 || buf.length - pos < 4) throw new Error("Truncated string length");
  const n = buf.readUInt32BE(pos);
  pos += 4;
  if (n > buf.length - pos) throw new Error("Truncated string bytes");
  return [buf.subarray(pos, pos + n).toString("utf8"), pos + n];
}
function readValue(buf, pos, safeIntegers) {
  if (pos < 0 || pos >= buf.length) throw new Error("Truncated value tag");
  const tag = buf[pos++];
  if (tag === 0) return [null, pos];
  if (tag === 1) {
    if (buf.length - pos < 8) throw new Error("Truncated int64");
    const big = buf.readBigInt64BE(pos);
    if (safeIntegers) return [big, pos + 8];
    return [bigIntToSafeNumber(big), pos + 8];
  }
  if (tag === 2) {
    if (buf.length - pos < 8) throw new Error("Truncated float64");
    return [buf.readDoubleBE(pos), pos + 8];
  }
  if (tag === 3) return readStr(buf, pos);
  if (tag === 4) {
    if (buf.length - pos < 4) throw new Error("Truncated blob length");
    const n = buf.readUInt32BE(pos);
    pos += 4;
    if (n > buf.length - pos) throw new Error("Truncated blob bytes");
    return [Buffer.from(buf.subarray(pos, pos + n)), pos + n];
  }
  throw new Error("Unknown SqlValue tag: " + tag);
}
function decodeError(payload, rdr) {
  if (payload.length < 8) {
    const e = new Error("Truncated server error");
    if (rdr) rdr._failAll(e);
    return e;
  }
  const code = payload.readUInt32BE(0);
  const sqliteCode = payload.readInt32BE(4);
  try {
    const [msg] = readStr(payload, 8);
    const err = new Error(msg);
    err.code = code;
    err.sqliteCode = sqliteCode;
    return err;
  } catch (e) {
    if (rdr) rdr._failAll(e);
    return e;
  }
}

const MAX_IDLE_BUFFER_BYTES = 1024 * 1024;

class FrameReader {
  constructor(sock) {
    this.socket = sock;
    this.chunks = [];
    this.headOffset = 0;
    this.totalBytes = 0;
    this.waiters = [];
    this.closedErr = null;
    this.paused = false;
    sock.on("data", (chunk) => {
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
    sock.on("error", (e) => { this._failAll(e); });
    sock.on("close", () => {
      const e = this.closedErr || new Error("RustSQL connection closed");
      this._failAll(e);
    });
  }
  readFrame() {
    return new Promise((resolve, reject) => {
      if (this.closedErr && this.totalBytes === 0) { reject(this.closedErr); return; }
      this.waiters.push({ resolve, reject });
      this._drain();
      if (this.paused && this.totalBytes < MAX_IDLE_BUFFER_BYTES && !this.socket.destroyed) {
        this.paused = false;
        this.socket.resume();
      }
    });
  }
  _peekBytes(n) {
    const out = Buffer.allocUnsafe(n);
    let copied = 0, idx = 0, off = this.headOffset;
    while (copied < n) {
      const ch = this.chunks[idx];
      const take = Math.min(n - copied, ch.length - off);
      ch.copy(out, copied, off, off + take);
      copied += take; idx++; off = 0;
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
  _drain() {
    while (this.waiters.length > 0) {
      if (this.totalBytes < 8) {
        if (this.closedErr) this.waiters.shift().reject(this.closedErr);
        return;
      }
      const hdr = this._peekBytes(8);
      if (hdr[0] !== 0x52 || hdr[1] !== 0x53) {
        this._failAll(new Error("Invalid RustSQL frame magic"));
        return;
      }
      const msgType = hdr[2];
      const flags = hdr[3];
      if ((flags & (FLAG_COMPRESSED | FLAG_ARROW_IPC)) !== 0) {
        this._failAll(new Error("Unsupported RustSQL frame flags: 0x" + flags.toString(16)));
        return;
      }
      const len = hdr.readUInt32BE(4);
      if (len > MAX_PAYLOAD_LEN) {
        this._failAll(new Error("RustSQL frame payload too large: " + len));
        return;
      }
      if (this.totalBytes < 8 + len) {
        if (this.closedErr) this.waiters.shift().reject(this.closedErr);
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
    while (this.waiters.length > 0) this.waiters.shift().reject(this.closedErr);
  }
}

const { port, signalBuf } = workerData;
const signal = new Int32Array(signalBuf);
let socket = null;
let reader = null;
let defaultHint = 0;
let opTimeoutMs = 10000;

function markWorkerDead(reason) {
  if (Atomics.compareExchange(signal, 1, 0, 1) === 0) {
    try {
      port.postMessage({ ok: false, dead: true, message: String(reason || "RustSQL worker exited") });
    } catch (_) {}
    Atomics.store(signal, 0, 2);
    Atomics.notify(signal, 0, 1);
  }
}

process.on("uncaughtException", (err) => {
  markWorkerDead(err && err.message ? err.message : String(err));
  process.exit(1);
});
process.on("unhandledRejection", (reason) => {
  markWorkerDead(reason && reason.message ? reason.message : String(reason));
  process.exit(1);
});
process.on("exit", (code) => {
  markWorkerDead("RustSQL worker exited (code=" + code + ")");
});

function withOpTimeout(promise) {
  if (!opTimeoutMs || opTimeoutMs <= 0) return promise;
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => {
        const err = new Error("RustSQL operation timed out after " + opTimeoutMs + "ms");
        err.code = 1008;
        err.sqliteCode = 5;
        if (reader) reader._failAll(err);
        reject(err);
      }, opTimeoutMs);
    }),
  ]).finally(() => clearTimeout(timer));
}

function writeFrame(msgType, flags, payload) {
  return new Promise((resolve, reject) => {
    if (!socket || socket.destroyed) { reject(new Error("RustSQL connection closed")); return; }
    if (payload.length > MAX_PAYLOAD_LEN) {
      reject(new Error("Outbound payload exceeds 64 MiB (" + payload.length + ")"));
      return;
    }
    const hdr = Buffer.allocUnsafe(8);
    hdr[0] = 0x52; hdr[1] = 0x53; hdr[2] = msgType; hdr[3] = flags;
    hdr.writeUInt32BE(payload.length, 4);
    socket.write(payload.length > 0 ? Buffer.concat([hdr, payload]) : hdr, (e) => e ? reject(e) : resolve());
  });
}

async function readResult(safeIntegers) {
  let columns = [];
  let seenHeader = false;
  const rows = [];
  while (true) {
    const { msgType, payload } = await reader.readFrame();
    if (msgType === MSG_RESULT_HEADER) {
      if (payload.length < 5) { const e = new Error("Malformed ResultHeader"); reader._failAll(e); throw e; }
      const colCount = payload.readUInt32BE(1);
      if (colCount > Math.floor((payload.length - 5) / 8)) {
        const e = new Error("Invalid ResultHeader colCount: " + colCount);
        reader._failAll(e);
        throw e;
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
      } catch (e) { reader._failAll(e); throw e; }
    } else if (msgType === MSG_ROW_CHUNK) {
      if (!seenHeader) {
        const e = new Error("Received RowChunk before ResultHeader");
        reader._failAll(e);
        throw e;
      }
      if (payload.length < 8) { const e = new Error("Malformed RowChunk"); reader._failAll(e); throw e; }
      const rowCount = payload.readUInt32BE(0);
      const colCount = payload.readUInt32BE(4);
      const rem = payload.length - 8;
      if (rowCount > 0 && (colCount === 0 || colCount !== columns.length || rowCount * colCount > rem)) {
        const e = new Error("Invalid RowChunk dims: " + rowCount + "x" + colCount + " (expected cols=" + columns.length + ")");
        reader._failAll(e);
        throw e;
      }
      let pos = 8;
      try {
        for (let r = 0; r < rowCount; r++) {
          const row = new Array(colCount);
          for (let c = 0; c < colCount; c++) [row[c], pos] = readValue(payload, pos, safeIntegers);
          rows.push(row);
        }
      } catch (e) { reader._failAll(e); throw e; }
    } else if (msgType === MSG_RESULT_END) {
      if (payload.length < 33) { const e = new Error("Malformed ResultEnd"); reader._failAll(e); throw e; }
      const engine = payload[0] === 1 ? "OLAP" : "SQLITE";
      const changesBig = payload.readBigUInt64BE(1);
      const lastIdBig = payload.readBigInt64BE(9);
      const elapsedUs = Number(payload.readBigUInt64BE(25));
      return {
        columns,
        rows,
        changes: safeIntegers ? changesBig : bigIntToSafeNumber(changesBig),
        lastInsertRowid: safeIntegers ? lastIdBig : bigIntToSafeNumber(lastIdBig),
        engine,
        elapsedUs,
      };
    } else if (msgType === MSG_ERROR) {
      throw decodeError(payload, reader);
    } else {
      const e = new Error("Unexpected message type 0x" + msgType.toString(16));
      reader._failAll(e);
      throw e;
    }
  }
}

async function handleRequest(req) {
  if (req.op === "connect") {
    let u;
    try { u = new URL(req.dsn); } catch (e) { throw new Error("Invalid RustSQL DSN: " + e.message); }
    if (u.protocol !== "rustsql:") throw new Error("Unsupported scheme: " + u.protocol);
    if (!u.hostname) throw new Error("Missing host in RustSQL DSN");
    const host = stripIpv6Brackets(u.hostname);
    const portNum = u.port === "" ? 6330 : Number(u.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new Error("Invalid port in RustSQL DSN: " + u.port);
    }
    const username = u.username ? safeDecodeURIComponent(u.username, "username") : "root";
    const password = u.password ? safeDecodeURIComponent(u.password, "password") : "";
    const rawDb = u.pathname.replace(/^\\/+/, "").split("/")[0];
    const database = rawDb ? safeDecodeURIComponent(rawDb, "database") : "default";
    const eng = (u.searchParams.get("engine") || "auto").toLowerCase();
    if (!["", "auto", "olap", "sqlite"].includes(eng)) {
      throw new Error("Invalid engine hint: " + eng);
    }
    defaultHint = eng === "olap" ? 1 : (eng === "sqlite" ? 2 : 0);

    let effectiveTimeout = req.timeout > 0 ? req.timeout : 10000;
    if (u.searchParams.has("timeout_ms")) {
      const rawMs = u.searchParams.get("timeout_ms");
      const parsed = rawMs === "" ? NaN : Number(rawMs);
      if (!Number.isInteger(parsed) || parsed <= 0) {
        throw new Error("Invalid timeout_ms: " + rawMs);
      }
      effectiveTimeout = parsed;
    }
    opTimeoutMs = effectiveTimeout;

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
      throw new Error("Invalid tls mode: " + tlsMode);
    }
    let ca;
    if (u.searchParams.has("ca_pem")) {
      const caPemPath = u.searchParams.get("ca_pem");
      if (!caPemPath) throw new Error("ca_pem cannot be empty");
      ca = fs.readFileSync(caPemPath);
    }

    const dial = (withTls) =>
      new Promise((resolve, reject) => {
        let settled = false;
        const onErr = (err) => { if (!settled) { settled = true; reject(err); } };
        const onTimeout = () => {
          const err = new Error("RustSQL connect timeout");
          err.code = 1008; err.sqliteCode = 5;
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
                port: portNum,
                servername: net.isIP(host) ? undefined : host,
                rejectUnauthorized: !insecure,
                minVersion: "TLSv1.2",
                ca,
              },
              onReady
            )
          : net.createConnection({ host, port: portNum }, onReady);
        s.setTimeout(effectiveTimeout, onTimeout);
        s.once("error", onErr);
      });

    try {
      socket = await dial(useTls);
    } catch (err) {
      if (preferTls) {
        socket = await dial(false);
      } else {
        throw err;
      }
    }
    socket.setNoDelay(true);
    reader = new FrameReader(socket);

    try {
      return await withOpTimeout((async () => {
        const ver = Buffer.allocUnsafe(2); ver.writeUInt16BE(PROTO_VERSION, 0);
        const caps = Buffer.allocUnsafe(4); caps.writeUInt32BE(0, 0);
        await writeFrame(MSG_AUTH_HELLO, 0, Buffer.concat([ver, packStr(username), packStr(database), caps]));

        const chall = await reader.readFrame();
        if (chall.msgType === MSG_ERROR) throw decodeError(chall.payload, reader);
        if (chall.msgType !== MSG_AUTH_CHALLENGE || chall.payload.length < 32) {
          throw new Error("Expected AuthChallenge, got 0x" + chall.msgType.toString(16));
        }
        const nonce = chall.payload.subarray(0, 32);

        const key = crypto.createHash("sha256").update(password, "utf8").digest();
        const mac = crypto.createHmac("sha256", key).update(nonce).digest();
        await writeFrame(MSG_AUTH_RESPONSE, 0, mac);

        const ok = await reader.readFrame();
        if (ok.msgType === MSG_ERROR) throw decodeError(ok.payload, reader);
        if (ok.msgType !== MSG_AUTH_OK || ok.payload.length < 8) {
          throw new Error("Expected AuthOk, got 0x" + ok.msgType.toString(16));
        }
        const sessionId = ok.payload.readBigUInt64BE(0);
        const [dbName] = readStr(ok.payload, 8);
        return { sessionId, database: dbName, timeoutMs: effectiveTimeout };
      })());
    } catch (err) {
      if (socket) { socket.destroy(); socket = null; }
      throw err;
    }
  }
  if (req.op === "query") {
    return withOpTimeout((async () => {
      const hint = req.hint !== undefined ? req.hint : defaultHint;
      const payload = Buffer.concat([Buffer.from([hint]), packStr(req.sql), packParams(req.params)]);
      await writeFrame(MSG_QUERY, 0, payload);
      return readResult(Boolean(req.safeIntegers));
    })());
  }
  if (req.op === "prepare_check") {
    return withOpTimeout((async () => {
      await writeFrame(MSG_PREPARE, 0, packStr(req.sql));
      const f = await reader.readFrame();
      if (f.msgType === MSG_ERROR) throw decodeError(f.payload, reader);
      if (f.msgType !== MSG_PREPARE_OK || f.payload.length < 8) {
        const e = new Error("Unexpected prepare reply"); reader._failAll(e); throw e;
      }
      const stmtId = f.payload.readUInt32BE(0);
      const paramCount = f.payload.readUInt32BE(4);
      const closeBuf = Buffer.allocUnsafe(4);
      closeBuf.writeUInt32BE(stmtId, 0);
      await writeFrame(MSG_CLOSE_STMT, 0, closeBuf);
      return { paramCount };
    })());
  }
  if (req.op === "prepare") {
    return withOpTimeout((async () => {
      await writeFrame(MSG_PREPARE, 0, packStr(req.sql));
      const f = await reader.readFrame();
      if (f.msgType === MSG_ERROR) throw decodeError(f.payload, reader);
      if (f.msgType !== MSG_PREPARE_OK || f.payload.length < 8) {
        const e = new Error("Unexpected prepare reply"); reader._failAll(e); throw e;
      }
      return { stmtId: f.payload.readUInt32BE(0), paramCount: f.payload.readUInt32BE(4) };
    })());
  }
  if (req.op === "execute") {
    return withOpTimeout((async () => {
      const hint = req.hint !== undefined ? req.hint : defaultHint;
      const hdr = Buffer.allocUnsafe(5);
      hdr.writeUInt32BE(req.stmtId, 0);
      hdr[4] = hint;
      await writeFrame(MSG_EXECUTE, 0, Buffer.concat([hdr, packParams(req.params)]));
      return readResult(Boolean(req.safeIntegers));
    })());
  }
  if (req.op === "close_stmt") {
    return withOpTimeout((async () => {
      const p = Buffer.allocUnsafe(4);
      p.writeUInt32BE(req.stmtId, 0);
      await writeFrame(MSG_CLOSE_STMT, 0, p);
      return { ok: true };
    })());
  }
  if (req.op === "dump") {
    return withOpTimeout((async () => {
      await writeFrame(MSG_DUMP_DB, 0, Buffer.alloc(0));
      const chunks = [];
      while (true) {
        const f = await reader.readFrame();
        if (f.msgType === MSG_ERROR) throw decodeError(f.payload, reader);
        if (f.msgType !== MSG_DUMP_CHUNK) {
          const e = new Error("Unexpected dump msg 0x" + f.msgType.toString(16));
          reader._failAll(e);
          throw e;
        }
        chunks.push(f.payload);
        if ((f.flags & FLAG_MORE) === 0) break;
      }
      return Buffer.concat(chunks);
    })());
  }
  if (req.op === "backup_file") {
    return withOpTimeout((async () => {
      await writeFrame(MSG_DUMP_DB, 0, Buffer.alloc(0));
      let fd = -1;
      let totalBytes = 0;
      let streamActive = true;
      try {
        while (true) {
          const f = await reader.readFrame();
          if (f.msgType === MSG_ERROR) {
            streamActive = false;
            throw decodeError(f.payload, reader);
          }
          if (f.msgType !== MSG_DUMP_CHUNK) {
            const e = new Error("Unexpected dump msg 0x" + f.msgType.toString(16));
            reader._failAll(e);
            throw e;
          }
          if ((f.flags & FLAG_MORE) === 0) {
            streamActive = false;
          }
          if (fd === -1) {
            fd = fs.openSync(req.tmpPath, "wx", 0o600);
          }
          if (f.payload.length > 0) {
            let written = 0;
            while (written < f.payload.length) {
              written += fs.writeSync(fd, f.payload, written, f.payload.length - written);
            }
            totalBytes += f.payload.length;
          }
          if (!streamActive) break;
        }
        if (fd === -1) {
          fd = fs.openSync(req.tmpPath, "wx", 0o600);
        }
        fs.fsyncSync(fd);
        fs.closeSync(fd);
        fd = -1;
        fs.renameSync(req.tmpPath, req.destPath);
        return { totalBytes };
      } catch (err) {
        if (fd !== -1) { try { fs.closeSync(fd); } catch (_) {} }
        try { fs.unlinkSync(req.tmpPath); } catch (_) {}
        if (streamActive && reader) {
          reader._failAll(err);
        }
        throw err;
      }
    })());
  }
  if (req.op === "ping") {
    return withOpTimeout((async () => {
      await writeFrame(MSG_PING, 0, Buffer.alloc(0));
      const f = await reader.readFrame();
      if (f.msgType === MSG_ERROR) throw decodeError(f.payload, reader);
      if (f.msgType !== MSG_PONG) {
        const e = new Error("Unexpected ping reply 0x" + f.msgType.toString(16));
        reader._failAll(e);
        throw e;
      }
      return { ok: true };
    })());
  }
  if (req.op === "close") {
    if (socket) { socket.end(); socket.destroy(); socket = null; }
    return { ok: true };
  }
  throw new Error("Unknown worker op: " + req.op);
}

port.on("message", async (req) => {
  try {
    const data = await handleRequest(req);
    port.postMessage({ ok: true, data });
  } catch (err) {
    port.postMessage({
      ok: false,
      message: err && err.message ? err.message : String(err),
      code: err && err.code ? err.code : 0,
      sqliteCode: err && err.sqliteCode ? err.sqliteCode : 0,
    });
  } finally {
    if (Atomics.load(signal, 1) === 0) {
      Atomics.store(signal, 0, 1);
      Atomics.notify(signal, 0, 1);
    }
  }
});
`;

// ---------------------------------------------------------------------------
// SQL / parameter inspection helpers
// ---------------------------------------------------------------------------
const INTROSPECTION_PRAGMAS = new Set([
  "table_info",
  "table_xinfo",
  "table_list",
  "index_list",
  "index_info",
  "index_xinfo",
  "foreign_key_list",
  "foreign_key_check",
  "database_list",
  "collation_list",
  "function_list",
  "module_list",
  "pragma_list",
  "compile_options",
  "integrity_check",
  "quick_check",
]);

function leadingSqlTokens(sql, maxTokens = 4) {
  const n = sql.length;
  const out = [];
  for (let i = 0; i < n && out.length < maxTokens; ) {
    const ch = sql[i];
    if (/\s/.test(ch)) {
      i++;
    } else if (ch === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      i = nl === -1 ? n : nl + 1;
    } else if (ch === "/" && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      i = end === -1 ? n : end + 2;
    } else if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(sql[j])) j++;
      out.push(sql.slice(i, j).toUpperCase());
      i = j;
    } else {
      break;
    }
  }
  return out;
}

function leadingKeyword(sql) {
  const toks = leadingSqlTokens(sql, 1);
  return toks.length > 0 ? toks[0] : "";
}

function sqlHasTopLevelWriteKeyword(sql) {
  let depth = 0;
  const n = sql.length;
  for (let i = 0; i < n; ) {
    const ch = sql[i];
    if (ch === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      i = nl === -1 ? n : nl + 1;
      continue;
    }
    if (ch === "/" && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      i = end === -1 ? n : end + 2;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      const q = ch;
      i++;
      while (i < n) {
        if (sql[i] === q) {
          if (sql[i + 1] === q) { i += 2; continue; }
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === "[") {
      const end = sql.indexOf("]", i + 1);
      i = end === -1 ? n : end + 1;
      continue;
    }
    if (ch === "(") { depth++; i++; continue; }
    if (ch === ")") { depth = Math.max(0, depth - 1); i++; continue; }
    if (depth === 0 && /[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(sql[j])) j++;
      const tok = sql.slice(i, j).toUpperCase();
      if (
        tok === "INSERT" ||
        tok === "UPDATE" ||
        tok === "DELETE" ||
        tok === "REPLACE" ||
        tok === "CREATE" ||
        tok === "DROP" ||
        tok === "ALTER" ||
        tok === "ATTACH" ||
        tok === "DETACH" ||
        tok === "VACUUM"
      ) {
        return true;
      }
      i = j;
      continue;
    }
    i++;
  }
  return false;
}

function sqlHasKeywordOutsideQuotes(sql, targetUpper) {
  const n = sql.length;
  for (let i = 0; i < n; ) {
    const ch = sql[i];
    if (ch === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      i = nl === -1 ? n : nl + 1;
      continue;
    }
    if (ch === "/" && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      i = end === -1 ? n : end + 2;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      const q = ch;
      i++;
      while (i < n) {
        if (sql[i] === q) {
          if (sql[i + 1] === q) { i += 2; continue; }
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === "[") {
      const end = sql.indexOf("]", i + 1);
      i = end === -1 ? n : end + 1;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(sql[j])) j++;
      if (sql.slice(i, j).toUpperCase() === targetUpper) return true;
      i = j;
      continue;
    }
    i++;
  }
  return false;
}

function isReadonlyPragmaStmt(stmt) {
  // Strip leading comments + PRAGMA keyword, reject `=`, and only allow `(` for known introspection pragmas
  let s = stmt.trimStart();
  while (true) {
    if (s.startsWith("--")) {
      const nl = s.indexOf("\n");
      s = nl === -1 ? "" : s.slice(nl + 1).trimStart();
    } else if (s.startsWith("/*")) {
      const end = s.indexOf("*/");
      s = end === -1 ? "" : s.slice(end + 2).trimStart();
    } else {
      break;
    }
  }
  const rest = s.replace(/^PRAGMA\b/i, "").trim().replace(/;+$/, "").trim();
  if (!rest || rest.includes("=")) return false;
  // Optional schema prefix e.g. main.table_info(...)
  const parenIdx = rest.indexOf("(");
  const namePart = (parenIdx === -1 ? rest : rest.slice(0, parenIdx)).trim();
  const dotIdx = namePart.lastIndexOf(".");
  const rawName = (dotIdx === -1 ? namePart : namePart.slice(dotIdx + 1)).trim().replace(/^["`\[\]]+|["`\[\]]+$/g, "");
  const lower = rawName.toLowerCase();
  if (!lower) return false;
  if (parenIdx !== -1) {
    return INTROSPECTION_PRAGMAS.has(lower);
  }
  return true;
}

function isSingleStmtReadonly(stmt) {
  const kw = leadingKeyword(stmt);
  if (kw === "SELECT" || kw === "VALUES" || kw === "EXPLAIN" || kw === "SHOW") {
    return true;
  }
  if (kw === "WITH") {
    return !sqlHasTopLevelWriteKeyword(stmt);
  }
  if (kw === "PRAGMA") {
    return isReadonlyPragmaStmt(stmt);
  }
  return false;
}

function isReaderSql(sql) {
  const stmts = splitSqlStatements(sql);
  if (stmts.length === 0) return false;
  const first = stmts[0];
  const kw = leadingKeyword(first);
  if (kw === "SELECT" || kw === "WITH" || kw === "VALUES" || kw === "EXPLAIN" || kw === "SHOW") {
    return true;
  }
  if (kw === "PRAGMA") {
    return isReadonlyPragmaStmt(first);
  }
  return sqlHasKeywordOutsideQuotes(first, "RETURNING");
}

function isReadonlySql(sql) {
  const stmts = splitSqlStatements(sql);
  if (stmts.length === 0) return true;
  return stmts.every(isSingleStmtReadonly);
}

function isPlainObject(v) {
  if (v === null || typeof v !== "object") return false;
  if (Buffer.isBuffer(v) || ArrayBuffer.isView(v) || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function defineProp(obj, key, value) {
  Object.defineProperty(obj, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

function splitSqlStatements(sql) {
  const out = [];
  let start = 0;
  let inSq = false, inDq = false, inBt = false, inBr = false, inLine = false, inBlock = false;
  let sawCreate = false, sawTrigger = false, triggerDepth = 0, caseDepth = 0;
  const n = sql.length;
  for (let i = 0; i < n; i++) {
    const ch = sql[i];
    if (inLine) { if (ch === "\n") inLine = false; continue; }
    if (inBlock) { if (ch === "*" && sql[i + 1] === "/") { inBlock = false; i++; } continue; }
    if (inSq) { if (ch === "'" && sql[i + 1] === "'") { i++; } else if (ch === "'") { inSq = false; } continue; }
    if (inDq) { if (ch === '"' && sql[i + 1] === '"') { i++; } else if (ch === '"') { inDq = false; } continue; }
    if (inBt) { if (ch === "`" && sql[i + 1] === "`") { i++; } else if (ch === "`") { inBt = false; } continue; }
    if (inBr) { if (ch === "]") inBr = false; continue; }
    if (ch === "-" && sql[i + 1] === "-") { inLine = true; i++; continue; }
    if (ch === "/" && sql[i + 1] === "*") { inBlock = true; i++; continue; }
    if (ch === "'") { inSq = true; continue; }
    if (ch === '"') { inDq = true; continue; }
    if (ch === "`") { inBt = true; continue; }
    if (ch === "[") { inBr = true; continue; }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(sql[j])) j++;
      const w = sql.slice(i, j).toUpperCase();
      if (triggerDepth === 0) {
        if (!sawCreate && w === "CREATE") sawCreate = true;
        else if (sawCreate && !sawTrigger && w === "TRIGGER") sawTrigger = true;
        else if (sawTrigger && w === "BEGIN") triggerDepth = 1;
      } else if (w === "CASE") {
        caseDepth++;
      } else if (w === "END") {
        if (caseDepth > 0) caseDepth--;
        else { triggerDepth = 0; sawCreate = false; sawTrigger = false; }
      }
      i = j - 1;
      continue;
    }
    if (ch === ";" && triggerDepth === 0) {
      const part = sql.slice(start, i).trim();
      if (part) out.push(part);
      start = i + 1;
      sawCreate = false;
      sawTrigger = false;
      caseDepth = 0;
    }
  }
  const tail = sql.slice(start).trim();
  if (tail) out.push(tail);
  return out;
}

function extractNamedPlaceholders(sql) {
  const full = new Set();
  const bare = new Set();
  let inSq = false, inDq = false, inBt = false, inBr = false, inLine = false, inBlock = false;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (inLine) { if (ch === "\n") inLine = false; continue; }
    if (inBlock) { if (ch === "*" && sql[i + 1] === "/") { inBlock = false; i++; } continue; }
    if (inSq) { if (ch === "'" && sql[i + 1] === "'") { i++; } else if (ch === "'") { inSq = false; } continue; }
    if (inDq) { if (ch === '"' && sql[i + 1] === '"') { i++; } else if (ch === '"') { inDq = false; } continue; }
    if (inBt) { if (ch === "`" && sql[i + 1] === "`") { i++; } else if (ch === "`") { inBt = false; } continue; }
    if (inBr) { if (ch === "]") inBr = false; continue; }
    if (ch === "-" && sql[i + 1] === "-") { inLine = true; i++; continue; }
    if (ch === "/" && sql[i + 1] === "*") { inBlock = true; i++; continue; }
    if (ch === "'") { inSq = true; continue; }
    if (ch === '"') { inDq = true; continue; }
    if (ch === "`") { inBt = true; continue; }
    if (ch === "[") { inBr = true; continue; }
    if ((ch === ":" || ch === "@" || ch === "$") && i + 1 < sql.length && /[A-Za-z_]/.test(sql[i + 1])) {
      let j = i + 1;
      while (j < sql.length && /[A-Za-z0-9_]/.test(sql[j])) j++;
      const f = sql.slice(i, j);
      full.add(f);
      bare.add(f.slice(1));
      i = j - 1;
    }
  }
  return { full, bare };
}

function normalizeBindArgs(args, sql, allowBareNamed, allowUnknownNamed) {
  if (args.length === 0) return null;
  if (args.length === 1) {
    const first = args[0];
    if (first === undefined) return [null];
    if (Array.isArray(first)) return first.map((v) => (v === undefined ? null : v));
    if (isPlainObject(first)) {
      const allowed = extractNamedPlaceholders(sql);
      const cleaned = {};
      for (const [k, v] of Object.entries(first)) {
        const hasPrefix = k.startsWith(":") || k.startsWith("@") || k.startsWith("$");
        if (!hasPrefix && !allowBareNamed) {
          throw new SqliteError(`Bare named parameter '${k}' is disabled`, "SQLITE_RANGE", 25);
        }
        const matched = hasPrefix ? allowed.full.has(k) : allowed.bare.has(k);
        if (!matched) {
          if (allowUnknownNamed) continue;
          throw new SqliteError(`Unknown named parameter '${k}'`, "SQLITE_RANGE", 25);
        }
        cleaned[k] = v === undefined ? null : v;
      }
      return cleaned;
    }
    return [first];
  }
  return args.map((v) => (v === undefined ? null : v));
}

function expandSqlForDebug(sql, params) {
  if (!params) return sql;
  const fmt = (v) => {
    if (v === null || v === undefined) return "NULL";
    if (typeof v === "boolean") return v ? "1" : "0";
    if (typeof v === "number" || typeof v === "bigint") return String(v);
    if (typeof v === "string") return `'${v.replace(/'/g, "''")}'`;
    if (Buffer.isBuffer(v)) return `X'${v.toString("hex").toUpperCase()}'`;
    if (ArrayBuffer.isView(v)) {
      return `X'${Buffer.from(v.buffer, v.byteOffset, v.byteLength).toString("hex").toUpperCase()}'`;
    }
    return String(v);
  };
  const isArr = Array.isArray(params);
  let posIdx = 0;
  let out = "";
  let inSq = false, inDq = false, inBt = false, inBr = false, inLine = false, inBlock = false;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (inLine) { out += ch; if (ch === "\n") inLine = false; continue; }
    if (inBlock) {
      out += ch;
      if (ch === "*" && sql[i + 1] === "/") { out += sql[++i]; inBlock = false; }
      continue;
    }
    if (inSq) {
      out += ch;
      if (ch === "'" && sql[i + 1] === "'") { out += sql[++i]; }
      else if (ch === "'") { inSq = false; }
      continue;
    }
    if (inDq) {
      out += ch;
      if (ch === '"' && sql[i + 1] === '"') { out += sql[++i]; }
      else if (ch === '"') { inDq = false; }
      continue;
    }
    if (inBt) {
      out += ch;
      if (ch === "`" && sql[i + 1] === "`") { out += sql[++i]; }
      else if (ch === "`") { inBt = false; }
      continue;
    }
    if (inBr) { out += ch; if (ch === "]") inBr = false; continue; }
    if (ch === "-" && sql[i + 1] === "-") { out += "--"; inLine = true; i++; continue; }
    if (ch === "/" && sql[i + 1] === "*") { out += "/*"; inBlock = true; i++; continue; }
    if (ch === "'") { inSq = true; out += ch; continue; }
    if (ch === '"') { inDq = true; out += ch; continue; }
    if (ch === "`") { inBt = true; out += ch; continue; }
    if (ch === "[") { inBr = true; out += ch; continue; }
    if (isArr && ch === "?") {
      let j = i + 1;
      while (j < sql.length && sql[j] >= "0" && sql[j] <= "9") j++;
      if (j > i + 1) {
        const idx = Number(sql.slice(i + 1, j)) - 1;
        out += idx >= 0 && idx < params.length ? fmt(params[idx]) : sql.slice(i, j);
        posIdx = Math.max(posIdx, idx + 1);
        i = j - 1;
      } else {
        out += posIdx < params.length ? fmt(params[posIdx++]) : "?";
      }
      continue;
    }
    if (!isArr && (ch === ":" || ch === "@" || ch === "$") && i + 1 < sql.length && /[A-Za-z_]/.test(sql[i + 1])) {
      let j = i + 1;
      while (j < sql.length && /[A-Za-z0-9_]/.test(sql[j])) j++;
      const full = sql.slice(i, j);
      const bare = full.slice(1);
      if (Object.prototype.hasOwnProperty.call(params, full)) {
        out += fmt(params[full]);
      } else if (Object.prototype.hasOwnProperty.call(params, bare)) {
        out += fmt(params[bare]);
      } else {
        out += full;
      }
      i = j - 1;
      continue;
    }
    out += ch;
  }
  return out;
}

function replacePlaceholdersWithNull(sql) {
  let out = "";
  let inSingle = false, inDouble = false, inBacktick = false, inBracket = false, inLine = false, inBlock = false;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (inLine) { out += ch; if (ch === "\n") inLine = false; continue; }
    if (inBlock) {
      out += ch;
      if (ch === "*" && sql[i + 1] === "/") { out += sql[++i]; inBlock = false; }
      continue;
    }
    if (inSingle) {
      out += ch;
      if (ch === "'" && sql[i + 1] === "'") { out += sql[++i]; }
      else if (ch === "'") { inSingle = false; }
      continue;
    }
    if (inDouble) {
      out += ch;
      if (ch === '"' && sql[i + 1] === '"') { out += sql[++i]; }
      else if (ch === '"') { inDouble = false; }
      continue;
    }
    if (inBacktick) {
      out += ch;
      if (ch === "`" && sql[i + 1] === "`") { out += sql[++i]; }
      else if (ch === "`") { inBacktick = false; }
      continue;
    }
    if (inBracket) { out += ch; if (ch === "]") inBracket = false; continue; }
    if (ch === "-" && sql[i + 1] === "-") { out += "--"; inLine = true; i++; continue; }
    if (ch === "/" && sql[i + 1] === "*") { out += "/*"; inBlock = true; i++; continue; }
    if (ch === "'") { inSingle = true; out += ch; continue; }
    if (ch === '"') { inDouble = true; out += ch; continue; }
    if (ch === "`") { inBacktick = true; out += ch; continue; }
    if (ch === "[") { inBracket = true; out += ch; continue; }
    if (ch === "?") {
      while (i + 1 < sql.length && sql[i + 1] >= "0" && sql[i + 1] <= "9") i++;
      out += "NULL";
      continue;
    }
    if ((ch === ":" || ch === "@" || ch === "$") && i + 1 < sql.length && /[A-Za-z_]/.test(sql[i + 1])) {
      i++;
      while (i + 1 < sql.length && /[A-Za-z0-9_]/.test(sql[i + 1])) i++;
      out += "NULL";
      continue;
    }
    out += ch;
  }
  return out;
}

function inferPrimaryTable(sql) {
  const m = /\bFROM\s+[`"\[]?([A-Za-z_][A-Za-z0-9_]*)[`"\]]?/i.exec(sql);
  return m ? m[1] : "$";
}

function normalizeCell(v) {
  if (v instanceof Uint8Array && !Buffer.isBuffer(v)) {
    return Buffer.from(v.buffer, v.byteOffset, v.byteLength);
  }
  return v;
}

function normalizeLocalBindVal(v) {
  if (v === undefined) return null;
  if (typeof v === "boolean") return v ? 1 : 0;
  if (ArrayBuffer.isView(v) && !(v instanceof Uint8Array)) {
    return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  }
  return v;
}

function formatRows(columns, rows, mode, fallbackTable) {
  if (mode === "raw") {
    return rows.map((r) => r.map(normalizeCell));
  }
  if (mode === "pluck") return rows.map((r) => normalizeCell(r[0]));
  const colNames = columns.map((c) => c.name);
  if (mode === "expand") {
    const out = new Array(rows.length);
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i];
      const nested = {};
      for (let c = 0; c < colNames.length; c++) {
        const tbl = (columns[c] && columns[c].table) || fallbackTable || "$";
        if (!Object.prototype.hasOwnProperty.call(nested, tbl)) defineProp(nested, tbl, {});
        defineProp(nested[tbl], colNames[c], normalizeCell(r[c]));
      }
      out[i] = nested;
    }
    return out;
  }
  const out = new Array(rows.length);
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const obj = {};
    for (let c = 0; c < colNames.length; c++) {
      defineProp(obj, colNames[c], normalizeCell(r[c]));
    }
    out[i] = obj;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Statement / StatementSync (covers 100% of better-sqlite3 & node:sqlite)
// ---------------------------------------------------------------------------
export class Statement {
  constructor(db, sql, localNativeStmt = null) {
    this.database = db;
    this.source = sql;
    this.sourceSQL = sql;
    this._localStmt = localNativeStmt;
    this._mode = db._defaultReturnArrays ? "raw" : "object"; // "object" | "raw" | "pluck" | "expand"
    this._safeIntegers = db._defaultSafeIntegers;
    this._allowBareNamed = db._allowBareNamed;
    this._allowUnknownNamed = db._allowUnknownNamed;
    this._boundArgs = null;
    this._columnsCache = null;
    this._localCols = null;
    this._lastParams = null;
    this.busy = false;
    this.reader = isReaderSql(sql);
    this.readonly = isReadonlySql(sql);
    this.lastEngine = "SQLITE";
    this.lastElapsedUs = 0;

    if (this._localStmt) {
      if (typeof this._localStmt.setReturnArrays === "function") {
        this._localStmt.setReturnArrays(true);
      }
      if (this._safeIntegers && typeof this._localStmt.setReadBigInts === "function") {
        this._localStmt.setReadBigInts(true);
      }
      if (typeof this._localStmt.setAllowBareNamedParameters === "function") {
        this._localStmt.setAllowBareNamedParameters(this._allowBareNamed);
      }
      if (typeof this._localStmt.setAllowUnknownNamedParameters === "function") {
        this._localStmt.setAllowUnknownNamedParameters(this._allowUnknownNamed);
      }
    }
  }

  get expandedSQL() {
    if (this._localStmt && "expandedSQL" in this._localStmt) {
      return this._localStmt.expandedSQL;
    }
    let effParams = this._lastParams;
    if (!effParams && this._boundArgs !== null) {
      try {
        effParams = normalizeBindArgs(
          this._boundArgs,
          this.source,
          this._allowBareNamed,
          this._allowUnknownNamed
        );
      } catch (_) {
        effParams = this._boundArgs;
      }
    }
    return expandSqlForDebug(this.source, effParams);
  }

  pluck(toggleState = true) {
    if (this.busy) throw new TypeError("Cannot modify statement while iterating");
    this._mode = toggleState ? "pluck" : "object";
    return this;
  }

  expand(toggleState = true) {
    if (this.busy) throw new TypeError("Cannot modify statement while iterating");
    this._mode = toggleState ? "expand" : "object";
    return this;
  }

  raw(toggleState = true) {
    if (this.busy) throw new TypeError("Cannot modify statement while iterating");
    this._mode = toggleState ? "raw" : "object";
    return this;
  }

  setReturnArrays(enabled = true) {
    return this.raw(Boolean(enabled));
  }

  safeIntegers(toggleState = true) {
    if (this.busy) throw new TypeError("Cannot modify statement while iterating");
    this._safeIntegers = Boolean(toggleState);
    if (this._localStmt && typeof this._localStmt.setReadBigInts === "function") {
      this._localStmt.setReadBigInts(this._safeIntegers);
    }
    return this;
  }

  setReadBigInts(enabled = true) {
    return this.safeIntegers(Boolean(enabled));
  }

  setAllowBareNamedParameters(enabled = true) {
    this._allowBareNamed = Boolean(enabled);
    if (this._localStmt && typeof this._localStmt.setAllowBareNamedParameters === "function") {
      this._localStmt.setAllowBareNamedParameters(this._allowBareNamed);
    }
    return this;
  }

  setAllowUnknownNamedParameters(enabled = true) {
    this._allowUnknownNamed = Boolean(enabled);
    if (this._localStmt && typeof this._localStmt.setAllowUnknownNamedParameters === "function") {
      this._localStmt.setAllowUnknownNamedParameters(this._allowUnknownNamed);
    }
    return this;
  }

  bind(...args) {
    if (this.busy) {
      throw new TypeError("Cannot bind parameters while iterating");
    }
    if (this._boundArgs !== null) {
      throw new TypeError("The bind() method can only be invoked once per statement object");
    }
    this._boundArgs = args;
    return this;
  }

  _resolveArgs(callArgs) {
    if (this._boundArgs !== null) {
      if (callArgs.length > 0) {
        throw new TypeError("This statement already has bound parameters");
      }
      return this._boundArgs;
    }
    return callArgs;
  }

  _execRemote(callArgs, rawPositional = false) {
    if (this.database.readonly && !this.readonly) {
      throw new SqliteError("attempt to write a readonly database", "SQLITE_READONLY", 8);
    }
    const rawArgs = rawPositional ? callArgs : this._resolveArgs(callArgs);
    const params = rawPositional
      ? (rawArgs.length === 0 ? null : rawArgs.map((v) => (v === undefined ? null : v)))
      : normalizeBindArgs(rawArgs, this.source, this._allowBareNamed, this._allowUnknownNamed);
    this._lastParams = params;
    if (this.database._verbose) {
      this.database._verbose(this.source);
    }
    const res = this.database._rpc({
      op: "query",
      sql: this.source,
      params,
      safeIntegers: this._safeIntegers,
    });
    this._columnsCache = res.columns;
    this.lastEngine = res.engine;
    this.lastElapsedUs = res.elapsedUs;
    this.database._updateTxDepthAfterExec(this.source);
    return res;
  }

  _prepareLocalArgs(callArgs, rawPositional = false) {
    const rawArgs = rawPositional ? callArgs : this._resolveArgs(callArgs);
    if (this.database._verbose) {
      this.database._verbose(this.source);
    }
    if (rawArgs.length === 0) return [];
    if (rawPositional) {
      return rawArgs.map(normalizeLocalBindVal);
    }
    if (rawArgs.length === 1 && Array.isArray(rawArgs[0])) {
      return rawArgs[0].map(normalizeLocalBindVal);
    }
    if (rawArgs.length === 1 && isPlainObject(rawArgs[0])) {
      const cleaned = {};
      for (const [k, v] of Object.entries(rawArgs[0])) {
        cleaned[k] = normalizeLocalBindVal(v);
      }
      return [cleaned];
    }
    return rawArgs.map(normalizeLocalBindVal);
  }

  _formatLocalRow(row) {
    if (row === undefined) return undefined;
    // Local statements always execute with returnArrays: true so duplicate JOIN column names are preserved
    if (this._mode === "raw") return row.map(normalizeCell);
    if (this._mode === "pluck") return normalizeCell(row[0]);
    const cols = this._localCols || (this._localCols = this.columns());
    if (this._mode === "expand") {
      const nested = {};
      const fallback = inferPrimaryTable(this.source);
      for (let i = 0; i < row.length; i++) {
        const col = cols[i];
        const tbl = (col && col.table) || fallback || "$";
        const name = (col && col.name) || String(i);
        if (!Object.prototype.hasOwnProperty.call(nested, tbl)) defineProp(nested, tbl, {});
        defineProp(nested[tbl], name, normalizeCell(row[i]));
      }
      return nested;
    }
    const obj = {};
    for (let i = 0; i < row.length; i++) {
      const name = (cols[i] && cols[i].name) || String(i);
      defineProp(obj, name, normalizeCell(row[i]));
    }
    return obj;
  }

  all(...args) {
    if (this.database.isRemote) {
      const res = this._execRemote(args);
      return formatRows(res.columns, res.rows, this._mode, inferPrimaryTable(this.source));
    }
    const rows = this._localStmt.all(...this._prepareLocalArgs(args));
    return rows.map((r) => this._formatLocalRow(r));
  }

  get(...args) {
    if (this.database.isRemote) {
      const res = this._execRemote(args);
      if (res.rows.length === 0) return undefined;
      return formatRows(res.columns, [res.rows[0]], this._mode, inferPrimaryTable(this.source))[0];
    }
    const row = this._localStmt.get(...this._prepareLocalArgs(args));
    return this._formatLocalRow(row);
  }

  run(...args) {
    if (this.database.isRemote) {
      const res = this._execRemote(args);
      return {
        changes: res.changes,
        lastInsertRowid: res.lastInsertRowid,
      };
    }
    const res = this._localStmt.run(...this._prepareLocalArgs(args));
    if (this._safeIntegers) {
      return {
        changes: BigInt(res.changes ?? 0),
        lastInsertRowid: BigInt(res.lastInsertRowid ?? 0),
      };
    }
    return {
      changes: Number(res.changes ?? 0),
      lastInsertRowid: Number(res.lastInsertRowid ?? 0),
    };
  }

  *iterate(...args) {
    if (this.busy) {
      throw new TypeError("This statement is busy executing a query");
    }
    this.busy = true;
    try {
      if (this.database.isRemote) {
        const rows = this.all(...args);
        for (const r of rows) {
          yield r;
        }
      } else {
        for (const r of this._localStmt.iterate(...this._prepareLocalArgs(args))) {
          yield this._formatLocalRow(r);
        }
      }
    } finally {
      this.busy = false;
    }
  }

  _allTagged(values) {
    if (this.database.isRemote) {
      const res = this._execRemote(values, true);
      return formatRows(res.columns, res.rows, this._mode, inferPrimaryTable(this.source));
    }
    const rows = this._localStmt.all(...this._prepareLocalArgs(values, true));
    return rows.map((r) => this._formatLocalRow(r));
  }

  _getTagged(values) {
    if (this.database.isRemote) {
      const res = this._execRemote(values, true);
      if (res.rows.length === 0) return undefined;
      return formatRows(res.columns, [res.rows[0]], this._mode, inferPrimaryTable(this.source))[0];
    }
    const row = this._localStmt.get(...this._prepareLocalArgs(values, true));
    return this._formatLocalRow(row);
  }

  _runTagged(values) {
    if (this.database.isRemote) {
      const res = this._execRemote(values, true);
      return { changes: res.changes, lastInsertRowid: res.lastInsertRowid };
    }
    const res = this._localStmt.run(...this._prepareLocalArgs(values, true));
    if (this._safeIntegers) {
      return { changes: BigInt(res.changes ?? 0), lastInsertRowid: BigInt(res.lastInsertRowid ?? 0) };
    }
    return { changes: Number(res.changes ?? 0), lastInsertRowid: Number(res.lastInsertRowid ?? 0) };
  }

  *_iterateTagged(values) {
    if (this.busy) {
      throw new TypeError("This statement is busy executing a query");
    }
    this.busy = true;
    try {
      if (this.database.isRemote) {
        for (const r of this._allTagged(values)) yield r;
      } else {
        for (const r of this._localStmt.iterate(...this._prepareLocalArgs(values, true))) {
          yield this._formatLocalRow(r);
        }
      }
    } finally {
      this.busy = false;
    }
  }

  columns() {
    if (!this.database.isRemote) {
      if (typeof this._localStmt.columns === "function") {
        return this._localStmt.columns().map((c) => ({
          name: c.name,
          column: c.column ?? null,
          table: c.table ?? null,
          database: c.database ?? "main",
          type: c.type ?? null,
        }));
      }
      return [];
    }

    if (!this._columnsCache && this.reader) {
      // Fetch column metadata cleanly before first execution via zero-row probe
      const clean = replacePlaceholdersWithNull(this.source.trim().replace(/;+$/, ""));
      try {
        const probe = this.database._rpc({
          op: "query",
          sql: `SELECT * FROM (${clean}) LIMIT 0`,
          params: null,
          safeIntegers: false,
        });
        this._columnsCache = probe.columns;
      } catch (_) {
        // Do not permanently cache empty columns on transient probe failure
        return [];
      }
    }
    const tbl = inferPrimaryTable(this.source);
    return (this._columnsCache || []).map((c) => ({
      name: c.name,
      column: c.name,
      table: tbl === "$" ? null : tbl,
      database: "main",
      type: c.declType || null,
    }));
  }
}

export const StatementSync = Statement;

// ---------------------------------------------------------------------------
// SQLTagStore (`db.createTagStore(maxSize)` from `node:sqlite`)
// ---------------------------------------------------------------------------
function buildTaggedQuery(strings, values) {
  let sql = strings[0];
  for (let i = 0; i < values.length; i++) {
    sql += "?" + strings[i + 1];
  }
  return sql;
}

class SQLTagStore {
  constructor(db, maxSize = 1000) {
    this._db = db;
    this._capacity = Math.max(1, Number(maxSize) || 1000);
    this._cache = new Map();
  }

  get db() {
    return this._db;
  }
  get size() {
    return this._cache.size;
  }
  get capacity() {
    return this._capacity;
  }

  clear() {
    this._cache.clear();
  }

  _getStmt(sql) {
    let stmt = this._cache.get(sql);
    if (stmt) {
      // Refresh LRU order
      this._cache.delete(sql);
      this._cache.set(sql, stmt);
      return stmt;
    }
    stmt = this._db.prepare(sql);
    if (this._cache.size >= this._capacity) {
      const oldestKey = this._cache.keys().next().value;
      this._cache.delete(oldestKey);
    }
    this._cache.set(sql, stmt);
    return stmt;
  }

  all = (strings, ...values) => this._getStmt(buildTaggedQuery(strings, values))._allTagged(values);
  get = (strings, ...values) => this._getStmt(buildTaggedQuery(strings, values))._getTagged(values);
  run = (strings, ...values) => this._getStmt(buildTaggedQuery(strings, values))._runTagged(values);
  iterate = (strings, ...values) => this._getStmt(buildTaggedQuery(strings, values))._iterateTagged(values);
}

// ---------------------------------------------------------------------------
// Shared BaseDatabase powering both `Database` (better-sqlite3) and `DatabaseSync` (node:sqlite)
// ---------------------------------------------------------------------------
const DEFAULT_SQLITE_LIMITS = Object.freeze({
  length: 1_000_000_000,
  sqlLength: 1_000_000,
  column: 2000,
  exprDepth: 1000,
  compoundSelect: 500,
  vdbeOp: 250_000_000,
  functionArg: 127,
  attach: 10,
  likePatternLength: 50_000,
  variableNumber: 32_766,
  triggerDepth: 1000,
});

class BaseDatabase {
  constructor(location = ":memory:", options = {}) {
    if (Buffer.isBuffer(location)) {
      throw new SqliteError(
        "Opening from raw Buffer directly requires writing to a temporary file or connecting via rustsql://",
        "SQLITE_MISUSE",
        21
      );
    }
    this.name = String(location || ":memory:");
    this.readonly = Boolean(options.readonly || options.readOnly);
    this.memory = this.name === ":memory:" || this.name === "";
    this.isRemote = this.name.toLowerCase().startsWith("rustsql://");
    this._options = Object.assign({}, options);
    this._verbose = typeof options.verbose === "function" ? options.verbose : null;
    this._timeout = options.timeout !== undefined ? Number(options.timeout) : 5000;
    this._defaultSafeIntegers = Boolean(options.readBigInts || options.safeIntegers);
    this._defaultReturnArrays = Boolean(options.returnArrays);
    this._allowBareNamed = options.allowBareNamedParameters !== false;
    this._allowUnknownNamed = Boolean(options.allowUnknownNamedParameters);
    this._defensive = options.defensive !== false;
    this._allowExtension = Boolean(options.allowExtension);
    this._txDepth = 0;
    this._explicitTx = false;
    this._savepointDepth = 0;
    this._isOpen = false;
    this._worker = null;
    this._port = null;
    this._signal = null;
    this._local = null;

    if (options.open !== false) {
      this._openInternal();
    }
  }

  _openInternal() {
    if (this._isOpen) {
      throw new SqliteError("Database is already open", "SQLITE_MISUSE", 21);
    }
    if (this.isRemote) {
      const { port1, port2 } = new MessageChannel();
      // signal[0]: per-RPC state (0=pending, 1=ready, 2=worker dead)
      // signal[1]: persistent worker-dead flag (0=alive, 1=dead)
      const signalBuf = new SharedArrayBuffer(8);
      const signal = new Int32Array(signalBuf);
      this._port = port1;
      this._signal = signal;
      const workerUrl = new URL(
        "data:text/javascript;base64," + Buffer.from(REMOTE_WORKER_CODE, "utf8").toString("base64")
      );
      this._worker = new Worker(workerUrl, {
        workerData: { port: port2, signalBuf },
        transferList: [port2],
      });
      this._workerError = null;
      this._worker.on("error", (err) => {
        if (this._signal !== signal) return;
        this._workerError = err;
        Atomics.store(signal, 1, 1);
        Atomics.store(signal, 0, 2);
        Atomics.notify(signal, 0, 1);
      });
      this._worker.on("exit", (code) => {
        if (this._signal !== signal) return;
        if (!this._workerError) {
          this._workerError = new Error(`RustSQL worker exited unexpectedly (code=${code})`);
        }
        Atomics.store(signal, 1, 1);
        Atomics.store(signal, 0, 2);
        Atomics.notify(signal, 0, 1);
      });
      this._worker.unref();
      this._port.unref();
      this._isOpen = true;
      try {
        const info = this._rpc({ op: "connect", dsn: this.name, timeout: this._timeout });
        this.sessionId = info.sessionId;
        this.database = info.database;
        if (info.timeoutMs && info.timeoutMs > 0) {
          this._timeout = info.timeoutMs;
        }
      } catch (err) {
        this._abortWorker();
        throw err;
      }
      if (this._options.enableForeignKeyConstraints === false && !this.readonly) {
        this.exec("PRAGMA foreign_keys = OFF");
      }
    } else {
      if (this._options.fileMustExist && !this.memory && !fs.existsSync(this.name)) {
        throw new SqliteError(`Unable to open database file '${this.name}'`, "SQLITE_CANTOPEN", 14);
      }
      const sqlite = loadNodeSqlite();
      const localOpts = {
        open: true,
        readOnly: this.readonly,
        enableForeignKeyConstraints: this._options.enableForeignKeyConstraints !== false,
        allowExtension: this._allowExtension,
        timeout: this._timeout,
        readBigInts: this._defaultSafeIntegers,
        // Always fetch positional arrays from node:sqlite so duplicate JOIN column names are preserved
        returnArrays: true,
        allowBareNamedParameters: this._allowBareNamed,
        allowUnknownNamedParameters: this._allowUnknownNamed,
        defensive: this._defensive,
      };
      this._local = new sqlite.DatabaseSync(this.name, localOpts);
      this._isOpen = true;
    }
  }

  get isOpen() {
    return this._isOpen;
  }

  get inTransaction() {
    if (!this._isOpen) return false;
    if (!this.isRemote && this._local && "isTransaction" in this._local) {
      return Boolean(this._local.isTransaction);
    }
    return this._txDepth > 0;
  }

  get isTransaction() {
    return this.inTransaction;
  }

  get limits() {
    if (!this.isRemote && this._local && this._local.limits) {
      return this._local.limits;
    }
    return Object.assign({}, DEFAULT_SQLITE_LIMITS);
  }

  location(dbName = "main") {
    this._ensureOpen();
    if (!this.isRemote && typeof this._local.location === "function") {
      return this._local.location(dbName);
    }
    if (this.memory) return null;
    try {
      const u = new URL(this.name);
      u.password = "";
      return u.toString();
    } catch (_) {
      return this.name;
    }
  }

  _ensureOpen() {
    if (!this._isOpen) {
      throw new SqliteError("The database connection is not open", "SQLITE_MISUSE", 21);
    }
  }

  _rpc(req) {
    this._ensureOpen();
    if (!this._signal || !this._port || Atomics.load(this._signal, 1) !== 0) {
      const msgText = this._workerError ? this._workerError.message : "RustSQL worker terminated";
      this._abortWorker();
      throw new SqliteError(msgText, "SQLITE_IOERR", 10);
    }
    // Atomically reset signal[0] from 1 -> 0 without ever clobbering death state (2)
    const prev = Atomics.compareExchange(this._signal, 0, 1, 0);
    if (prev === 2 || Atomics.load(this._signal, 1) !== 0) {
      const msgText = this._workerError ? this._workerError.message : "RustSQL worker terminated";
      this._abortWorker();
      throw new SqliteError(msgText, "SQLITE_IOERR", 10);
    }
    this._port.postMessage(req);
    let waitMs;
    if (req.op === "close") {
      waitMs = 2000;
    } else if (req.op === "connect") {
      waitMs = Math.max((req.timeout || this._timeout || 5000) + 2000, 3000);
    } else {
      waitMs = Math.max((this._timeout || 5000) + 1000, 1500);
    }
    const waitStatus = Atomics.wait(this._signal, 0, 0, waitMs);
    if (waitStatus === "timed-out") {
      this._abortWorker();
      throw new SqliteError("RustSQL worker timed out waiting for response", "SQLITE_BUSY", 5);
    }
    if (Atomics.load(this._signal, 0) === 2 || Atomics.load(this._signal, 1) !== 0) {
      const deadMsg = receiveMessageOnPort(this._port);
      const workerMsg = deadMsg && deadMsg.message && deadMsg.message.message;
      const msgText = workerMsg || (this._workerError ? this._workerError.message : "RustSQL worker terminated");
      this._abortWorker();
      throw new SqliteError(msgText, "SQLITE_IOERR", 10);
    }
    const msg = receiveMessageOnPort(this._port);
    if (!msg || !msg.message) {
      this._abortWorker();
      throw new SqliteError("RustSQL worker channel closed unexpectedly", "SQLITE_IOERR", 10);
    }
    const reply = msg.message;
    if (!reply.ok) {
      const sqliteCode = reply.sqliteCode || 0;
      const protoCode = reply.code || 0;
      let errName = "SQLITE_ERROR";
      let numCode = sqliteCode || 1;
      if (sqliteCode !== 0) {
        errName = sqliteCodeToName(sqliteCode);
      } else if (protoCode === 1004 || protoCode === 1005) {
        errName = "SQLITE_PERM";
        numCode = 3;
      } else if (protoCode === 1008) {
        errName = "SQLITE_BUSY";
        numCode = 5;
      } else if (protoCode === 1009) {
        errName = "SQLITE_IOERR";
        numCode = 10;
      }
      throw new SqliteError(reply.message || "RustSQL error", errName, numCode);
    }
    return reply.data;
  }

  _abortWorker() {
    this._isOpen = false;
    if (this._port) {
      try { this._port.close(); } catch (_) {}
      this._port = null;
    }
    if (this._worker) {
      try { this._worker.terminate(); } catch (_) {}
      this._worker = null;
    }
    this._signal = null;
    this._txDepth = 0;
    this._explicitTx = false;
    this._savepointDepth = 0;
  }

  prepare(sql) {
    this._ensureOpen();
    const s = String(sql);
    if (this.isRemote) {
      const stmts = splitSqlStatements(s);
      if (stmts.length === 0) {
        throw new SqliteError("The supplied SQL string contains no statements", "SQLITE_RANGE", 25);
      }
      if (stmts.length > 1) {
        throw new SqliteError("The supplied SQL string contains more than one statement", "SQLITE_RANGE", 25);
      }
      // Compile & validate syntax on server (and immediately release server stmt slot)
      this._rpc({ op: "prepare_check", sql: s });
      return new Statement(this, s, null);
    }
    return new Statement(this, s, this._local.prepare(s));
  }

  _updateTxDepthAfterExec(sql) {
    for (const part of splitSqlStatements(sql)) {
      const toks = leadingSqlTokens(part, 3);
      if (toks.length === 0) continue;
      const kw = toks[0];
      if (kw === "BEGIN") {
        this._explicitTx = true;
        this._txDepth = Math.max(1, this._txDepth + 1);
      } else if (kw === "SAVEPOINT") {
        this._savepointDepth++;
        this._txDepth = Math.max(1, this._txDepth + 1);
      } else if (kw === "RELEASE") {
        if (this._savepointDepth > 0) this._savepointDepth--;
        if (!this._explicitTx && this._savepointDepth === 0) {
          this._txDepth = 0;
        } else if (this._txDepth > 1) {
          this._txDepth--;
        }
      } else if (kw === "COMMIT" || kw === "END") {
        this._txDepth = 0;
        this._explicitTx = false;
        this._savepointDepth = 0;
      } else if (kw === "ROLLBACK") {
        // Ignore `ROLLBACK [TRANSACTION] TO [SAVEPOINT] <name>` so outer transaction depth stays intact!
        if (toks[1] === "TO" || (toks[1] === "TRANSACTION" && toks[2] === "TO")) {
          continue;
        }
        this._txDepth = 0;
        this._explicitTx = false;
        this._savepointDepth = 0;
      }
    }
  }

  exec(sql) {
    this._ensureOpen();
    const s = String(sql);
    if (this.isRemote && this.readonly && !isReadonlySql(s)) {
      throw new SqliteError("attempt to write a readonly database", "SQLITE_READONLY", 8);
    }
    if (this._verbose) this._verbose(s);

    if (this.isRemote) {
      this._rpc({ op: "query", sql: s, params: null, safeIntegers: false });
    } else {
      this._local.exec(s);
    }
    this._updateTxDepthAfterExec(s);
    return this;
  }

  pragma(source, options = {}) {
    this._ensureOpen();
    const raw = String(source).trim();
    if (!raw || splitSqlStatements(`PRAGMA ${raw}`).length !== 1) {
      throw new SqliteError("pragma() expects a single PRAGMA statement", "SQLITE_RANGE", 25);
    }
    const sql = `PRAGMA ${raw}`;
    const stmt = this.prepare(sql).raw(false).safeIntegers(false);
    if (options && options.simple) {
      return stmt.pluck(true).get();
    }
    return stmt.all();
  }

  transaction(fn) {
    if (typeof fn !== "function") {
      throw new TypeError("Expected first argument to be a function");
    }
    const db = this;
    const makeTx = (beginSql) => {
      return function (...args) {
        db._ensureOpen();
        const depth = db._txDepth;
        if (depth === 0) {
          db.exec(beginSql);
        } else {
          db.exec(`SAVEPOINT _rs_tx_${depth}`);
          db._txDepth = depth + 1;
        }
        try {
          const result = fn.apply(this, args);
          if (result && typeof result.then === "function") {
            throw new TypeError("Transaction function cannot return a promise");
          }
          if (depth === 0) {
            db.exec("COMMIT");
          } else {
            db.exec(`RELEASE SAVEPOINT _rs_tx_${depth}`);
            db._txDepth = depth;
          }
          return result;
        } catch (err) {
          try {
            if (depth === 0) {
              db.exec("ROLLBACK");
            } else {
              db.exec(`ROLLBACK TO SAVEPOINT _rs_tx_${depth}; RELEASE SAVEPOINT _rs_tx_${depth}`);
              db._txDepth = depth;
            }
          } catch (_) {
            db._txDepth = depth;
          }
          throw err;
        }
      };
    };

    const wrapper = makeTx("BEGIN");
    wrapper.default = wrapper;
    wrapper.deferred = makeTx("BEGIN DEFERRED");
    wrapper.immediate = makeTx("BEGIN IMMEDIATE");
    wrapper.exclusive = makeTx("BEGIN EXCLUSIVE");
    return wrapper;
  }

  defaultSafeIntegers(toggleState = true) {
    this._defaultSafeIntegers = Boolean(toggleState);
    return this;
  }

  unsafeMode(unsafe = true) {
    this._ensureOpen();
    this._unsafeMode = Boolean(unsafe);
    return this;
  }

  createTagStore(maxSize = 1000) {
    this._ensureOpen();
    return new SQLTagStore(this, maxSize);
  }

  /**
   * Returns a SQLite binary database image Buffer. Works on BOTH local SQLite and remote `rustsql://`!
   */
  serialize(options = {}) {
    this._ensureOpen();
    if (this.isRemote) {
      const raw = this._rpc({ op: "dump" });
      return Buffer.from(raw);
    }
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rustsql-ser-"));
    try {
      try { fs.chmodSync(tmpDir, 0o700); } catch (_) {}
      const tmp = path.join(tmpDir, "snapshot.db");
      const escaped = tmp.replace(/'/g, "''");
      if (this.inTransaction) {
        if (this.memory) {
          throw new SqliteError(
            "Cannot serialize in-memory SQLite database while a transaction is active",
            "SQLITE_MISUSE",
            21
          );
        }
        const sqlite = loadNodeSqlite();
        const ro = new sqlite.DatabaseSync(this.name, { readOnly: true });
        try {
          ro.exec(`VACUUM INTO '${escaped}'`);
        } finally {
          ro.close();
        }
      } else {
        this._local.exec(`VACUUM INTO '${escaped}'`);
      }
      return fs.readFileSync(tmp);
    } finally {
      try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
    }
  }

  /**
   * Online backup to a local SQLite file. Works on BOTH local SQLite and remote `rustsql://`!
   */
  async backup(destinationFile, options = {}) {
    this._ensureOpen();
    if (!this.isRemote) {
      const sqlite = loadNodeSqlite();
      const totalPages = await sqlite.backup(this._local, destinationFile, options);
      return { totalPages: Number(totalPages ?? 0), remainingPages: 0 };
    }
    const dir = path.dirname(destinationFile);
    if (dir && dir !== ".") {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmp = `${destinationFile}.tmp.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}`;
    const { totalBytes } = this._rpc({ op: "backup_file", tmpPath: tmp, destPath: destinationFile });
    const totalPages = Math.max(1, Math.ceil(totalBytes / 4096));
    if (typeof options.progress === "function") {
      options.progress({ totalPages, remainingPages: 0 });
    }
    return { totalPages, remainingPages: 0 };
  }

  enableDefensive(active = true) {
    this._ensureOpen();
    this._defensive = Boolean(active);
    if (!this.isRemote && typeof this._local.enableDefensive === "function") {
      this._local.enableDefensive(this._defensive);
    }
    return this;
  }

  enableLoadExtension(allow = true) {
    this._ensureOpen();
    if (this.isRemote && allow) {
      throw new SqliteError(
        "Remote RustSQL server does not allow client-side native C extension loading",
        "SQLITE_PERM",
        3
      );
    }
    this._allowExtension = Boolean(allow);
    if (!this.isRemote && typeof this._local.enableLoadExtension === "function") {
      this._local.enableLoadExtension(this._allowExtension);
    }
    return this;
  }

  loadExtension(extensionPath, entryPoint) {
    this._ensureOpen();
    if (this.isRemote) {
      throw new SqliteError(
        `loadExtension('${extensionPath}') is only available for local SQLite databases`,
        "SQLITE_PERM",
        3
      );
    }
    if (entryPoint !== undefined) {
      this._local.loadExtension(extensionPath, entryPoint);
    } else {
      this._local.loadExtension(extensionPath);
    }
    return this;
  }

  function(name, optionsOrCb, maybeCb) {
    this._ensureOpen();
    if (this.isRemote) {
      throw new SqliteError(
        `Custom JS SQLite function '${name}' requires in-process SQLite and cannot run inside remote RustSQL server`,
        "SQLITE_MISUSE",
        21
      );
    }
    if (typeof optionsOrCb === "function") {
      this._local.function(name, optionsOrCb);
    } else {
      const opts = {
        deterministic: Boolean(optionsOrCb.deterministic),
        directOnly: Boolean(optionsOrCb.directOnly),
        useBigIntArguments: Boolean(optionsOrCb.safeIntegers || optionsOrCb.useBigIntArguments),
        varargs: Boolean(optionsOrCb.varargs),
      };
      this._local.function(name, opts, maybeCb);
    }
    return this;
  }

  aggregate(name, options) {
    this._ensureOpen();
    if (this.isRemote) {
      throw new SqliteError(
        `Custom JS SQLite aggregate '${name}' requires in-process SQLite and cannot run inside remote RustSQL server`,
        "SQLITE_MISUSE",
        21
      );
    }
    this._local.aggregate(name, options);
    return this;
  }

  table(name, _options) {
    this._ensureOpen();
    throw new SqliteError(
      `Virtual table '${name}' registration via JS generators is not supported on remote RustSQL or node:sqlite`,
      "SQLITE_MISUSE",
      21
    );
  }

  createSession(options) {
    this._ensureOpen();
    if (this.isRemote) {
      throw new SqliteError(
        "createSession() requires in-process SQLite and is not available over remote rustsql://",
        "SQLITE_MISUSE",
        21
      );
    }
    return this._local.createSession(options);
  }

  applyChangeset(changeset, options) {
    this._ensureOpen();
    if (this.isRemote) {
      throw new SqliteError(
        "applyChangeset() requires in-process SQLite and is not available over remote rustsql://",
        "SQLITE_MISUSE",
        21
      );
    }
    return this._local.applyChangeset(changeset, options);
  }

  setAuthorizer(cb) {
    this._ensureOpen();
    if (this.isRemote) {
      throw new SqliteError(
        "setAuthorizer() requires in-process SQLite; configure RBAC roles in rustsql.toml for remote access control",
        "SQLITE_MISUSE",
        21
      );
    }
    return this._local.setAuthorizer(cb);
  }

  close() {
    if (!this._isOpen) return this;
    if (this.isRemote) {
      try {
        if (this._port && this._signal && Atomics.load(this._signal, 1) === 0) {
          this._rpc({ op: "close" });
        }
      } catch (_) {}
      this._abortWorker();
    } else {
      this._isOpen = false;
      this._local.close();
      this._local = null;
    }
    this._txDepth = 0;
    this._explicitTx = false;
    this._savepointDepth = 0;
    return this;
  }

  [Symbol.dispose]() {
    this.close();
  }

  [util.inspect.custom]() {
    return `RustSQLDatabase { name: ${JSON.stringify(this.name)}, remote: ${this.isRemote}, open: ${this._isOpen}, inTransaction: ${this.inTransaction} }`;
  }
}

/**
 * `better-sqlite3` drop-in class:
 * - `db.open` is a `boolean` getter
 * - Callable both as `new Database(path, opts)` AND `Database(path, opts)`
 * - Exposes static `Database.SqliteError`
 */
class BetterSqlite3Database extends BaseDatabase {
  get open() {
    return this._isOpen;
  }
}

export const Database = new Proxy(BetterSqlite3Database, {
  apply(Target, _thisArg, argArray) {
    return new Target(...argArray);
  },
});
Database.SqliteError = SqliteError;

/**
 * Node.js built-in `node:sqlite` (`DatabaseSync`) drop-in class:
 * - `db.isOpen` is a `boolean` getter
 * - `db.open()` is a method (supports `{ open: false }` deferred open + reopen after `close()`)
 */
export class DatabaseSync extends BaseDatabase {
  open() {
    this._openInternal();
  }
}

/**
 * Top-level `backup(sourceDb, destinationFile, options)` matching `node:sqlite`.
 */
export async function backup(sourceDb, destinationFile, options = {}) {
  const res = await sourceDb.backup(destinationFile, options);
  return res.totalPages;
}

/**
 * `node:sqlite` `constants` export.
 */
export const constants = (() => {
  try {
    return loadNodeSqlite().constants || {};
  } catch (_) {
    return {};
  }
})();

export default Database;
