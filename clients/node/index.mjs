import fs from "node:fs";
import net from "node:net";
import tls from "node:tls";
import crypto from "node:crypto";
export {
  Database,
  DatabaseSync,
  Statement,
  StatementSync,
  SqliteError,
  backup,
  constants,
  default,
} from "./sync.mjs";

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
const MSG_USE_DB = 0x42;
const MSG_DUMP_DB = 0x43;
const MSG_DUMP_CHUNK = 0x44;

export class RustSqlError extends Error {
  constructor(message, code = 0, sqliteCode = 0) {
    super(message);
    this.name = "RustSqlError";
    this.code = code;
    this.sqliteCode = sqliteCode;
  }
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
  try {
    return decodeURIComponent(s);
  } catch (err) {
    throw new RustSqlError(`Invalid percent-encoding in DSN ${label}: ${err.message}`);
  }
}

function packValue(v) {
  if (v === null || v === undefined) {
    return Buffer.from([0]);
  }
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
  if (typeof v === "string") {
    return Buffer.concat([Buffer.from([3]), packStr(v)]);
  }
  if (Buffer.isBuffer(v)) {
    return Buffer.concat([Buffer.from([4]), packBytes(v)]);
  }
  if (ArrayBuffer.isView(v)) {
    return Buffer.concat([Buffer.from([4]), packBytes(Buffer.from(v.buffer, v.byteOffset, v.byteLength))]);
  }
  throw new RustSqlError(`Unsupported parameter type: ${typeof v}`);
}

function packParams(params) {
  if (params === null || params === undefined) {
    return Buffer.from([0]);
  }
  if (Array.isArray(params)) {
    if (params.length === 0) return Buffer.from([0]);
    const hdr = Buffer.allocUnsafe(5);
    hdr[0] = 1;
    hdr.writeUInt32BE(params.length, 1);
    return Buffer.concat([hdr, ...params.map(packValue)]);
  }
  if (!isPlainObject(params)) {
    throw new RustSqlError(`Parameters must be an Array or plain Object, got ${Object.prototype.toString.call(params)}`);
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

function bigIntToSafeNumber(big) {
  return big >= BigInt(Number.MIN_SAFE_INTEGER) && big <= BigInt(Number.MAX_SAFE_INTEGER)
    ? Number(big)
    : big;
}

function readStr(buf, pos) {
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

function readValue(buf, pos) {
  if (pos < 0 || pos >= buf.length) {
    throw new RustSqlError("Truncated value tag in wire frame");
  }
  const tag = buf[pos++];
  if (tag === 0) return [null, pos];
  if (tag === 1) {
    if (buf.length - pos < 8) throw new RustSqlError("Truncated int64 in wire frame");
    const big = buf.readBigInt64BE(pos);
    return [bigIntToSafeNumber(big), pos + 8];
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

function decodeError(payload, reader = null) {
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

function hintByte(hint, fallback) {
  if (hint === undefined || hint === null) return fallback;
  const norm = String(hint).toLowerCase();
  if (norm === "olap") return 1;
  if (norm === "sqlite") return 2;
  if (norm === "auto") return 0;
  throw new RustSqlError(`Invalid engine hint: ${hint}`);
}

function stripIpv6Brackets(host) {
  if (host.startsWith("[") && host.endsWith("]")) {
    return host.slice(1, -1);
  }
  return host;
}

const MAX_IDLE_BUFFER_BYTES = 1024 * 1024;

class FrameReader {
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
      this._failAll(err);
    });
    socket.on("close", () => {
      const err = this.closedErr || new RustSqlError("Connection closed");
      this._failAll(err);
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
      if (this.paused && this.totalBytes < MAX_IDLE_BUFFER_BYTES && !this.socket.destroyed) {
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

  _drain() {
    while (this.waiters.length > 0) {
      if (this.totalBytes < 8) {
        if (this.closedErr) {
          this.waiters.shift().reject(this.closedErr);
        }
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
        if (this.closedErr) {
          this.waiters.shift().reject(this.closedErr);
        }
        return;
      }
      this._consumeBytes(8);
      const payload = len > 0 ? this._consumeBytes(len) : Buffer.alloc(0);
      this.waiters.shift().resolve({ msgType, flags, payload });
    }
  }

  _failAll(err) {
    if (!this.closedErr) {
      this.closedErr = err;
    }
    this.chunks = [];
    this.headOffset = 0;
    this.totalBytes = 0;
    if (!this.socket.destroyed) {
      this.socket.destroy();
    }
    while (this.waiters.length > 0) {
      this.waiters.shift().reject(this.closedErr);
    }
  }
}

export class PreparedStatement {
  constructor(client, stmtId, paramCount) {
    this._client = client;
    this.stmtId = stmtId;
    this.paramCount = paramCount;
    this._closed = false;
  }

  async execute(params = null, engine = undefined) {
    if (this._closed) {
      throw new RustSqlError("PreparedStatement is closed");
    }
    return this._client._serialized(async () => {
      const hdr = Buffer.allocUnsafe(5);
      hdr.writeUInt32BE(this.stmtId, 0);
      hdr[4] = hintByte(engine, this._client._defaultHint);
      const payload = Buffer.concat([hdr, packParams(params)]);
      await this._client._writeFrame(MSG_EXECUTE, 0, payload);
      return this._client._readResult();
    });
  }

  async close() {
    if (this._closed) return;
    this._closed = true;
    return this._client._serialized(async () => {
      const p = Buffer.allocUnsafe(4);
      p.writeUInt32BE(this.stmtId, 0);
      await this._client._writeFrame(MSG_CLOSE_STMT, 0, p);
    });
  }
}

export class RustSqlClient {
  constructor(socket, reader, sessionId, database, defaultHint, timeoutMs) {
    this._socket = socket;
    this._reader = reader;
    this.sessionId = sessionId;
    this.database = database;
    this._defaultHint = defaultHint;
    this._timeoutMs = timeoutMs;
    this._queue = Promise.resolve();
  }

  static async connect(dsn) {
    let u;
    try {
      u = new URL(dsn);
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

    let timeoutMs = 10000;
    if (u.searchParams.has("timeout_ms")) {
      const rawTimeout = u.searchParams.get("timeout_ms");
      const parsed = rawTimeout === "" ? NaN : Number(rawTimeout);
      if (!Number.isInteger(parsed) || parsed <= 0) {
        throw new RustSqlError(`Invalid timeout_ms: ${rawTimeout}`);
      }
      timeoutMs = parsed;
    }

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
      ca = fs.readFileSync(caPemPath);
    }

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
          const err = new RustSqlError(`Connect timeout after ${timeoutMs}ms`);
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
                rejectUnauthorized: !insecure,
                minVersion: "TLSv1.2",
                ca,
              },
              onReady
            )
          : net.createConnection({ host, port }, onReady);
        s.setTimeout(timeoutMs, onTimeout);
        s.once("error", onErr);
      });

    let socket;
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
    const reader = new FrameReader(socket);

    const writeFrame = (msgType, flags, payload) =>
      new Promise((resolve, reject) => {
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

    const withHandshakeTimeout = (promise) => {
      let timer;
      return Promise.race([
        promise,
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            const err = new RustSqlError(`Authentication handshake timeout after ${timeoutMs}ms`);
            reader._failAll(err);
            reject(err);
          }, timeoutMs);
        }),
      ]).finally(() => clearTimeout(timer));
    };

    try {
      return await withHandshakeTimeout((async () => {
        // 1. AuthHello
        const ver = Buffer.allocUnsafe(2);
        ver.writeUInt16BE(PROTO_VERSION, 0);
        const caps = Buffer.allocUnsafe(4);
        caps.writeUInt32BE(0, 0);
        await writeFrame(MSG_AUTH_HELLO, 0, Buffer.concat([ver, packStr(username), packStr(database), caps]));

        // 2. AuthChallenge
        const chall = await reader.readFrame();
        if (chall.msgType === MSG_ERROR) throw decodeError(chall.payload, reader);
        if (chall.msgType !== MSG_AUTH_CHALLENGE || chall.payload.length < 32) {
          throw new RustSqlError(`Expected AuthChallenge, got 0x${chall.msgType.toString(16)}`);
        }
        const nonce = chall.payload.subarray(0, 32);

        // 3. AuthResponse
        const key = crypto.createHash("sha256").update(password, "utf8").digest();
        const mac = crypto.createHmac("sha256", key).update(nonce).digest();
        await writeFrame(MSG_AUTH_RESPONSE, 0, mac);

        // 4. AuthOk
        const ok = await reader.readFrame();
        if (ok.msgType === MSG_ERROR) throw decodeError(ok.payload, reader);
        if (ok.msgType !== MSG_AUTH_OK || ok.payload.length < 8) {
          throw new RustSqlError(`Expected AuthOk, got 0x${ok.msgType.toString(16)}`);
        }
        const sessionId = ok.payload.readBigUInt64BE(0);
        const [dbName] = readStr(ok.payload, 8);
        return new RustSqlClient(socket, reader, sessionId, dbName, defaultHint, timeoutMs);
      })());
    } catch (err) {
      socket.destroy();
      throw err;
    }
  }

  _withTimeout(promise) {
    if (!this._timeoutMs || this._timeoutMs <= 0) return promise;
    let timer;
    return Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          const err = new RustSqlError(`Operation timed out after ${this._timeoutMs}ms`, 1008, 5);
          this._reader._failAll(err);
          reject(err);
        }, this._timeoutMs);
      }),
    ]).finally(() => clearTimeout(timer));
  }

  _serialized(fn) {
    const run = this._queue.then(
      () => this._withTimeout(fn()),
      () => this._withTimeout(fn())
    );
    this._queue = run.catch(() => {});
    return run;
  }

  _writeFrame(msgType, flags, payload) {
    return new Promise((resolve, reject) => {
      if (payload.length > MAX_PAYLOAD_LEN) {
        reject(new RustSqlError(`Outbound payload exceeds 64 MiB (${payload.length})`));
        return;
      }
      if (this._socket.destroyed) {
        reject(new RustSqlError("Connection is closed"));
        return;
      }
      const hdr = Buffer.allocUnsafe(8);
      hdr[0] = 0x52;
      hdr[1] = 0x53;
      hdr[2] = msgType;
      hdr[3] = flags;
      hdr.writeUInt32BE(payload.length, 4);
      this._socket.write(payload.length > 0 ? Buffer.concat([hdr, payload]) : hdr, (err) =>
        err ? reject(err) : resolve()
      );
    });
  }

  async ping() {
    return this._serialized(async () => {
      await this._writeFrame(MSG_PING, 0, Buffer.alloc(0));
      const f = await this._reader.readFrame();
      if (f.msgType === MSG_ERROR) throw decodeError(f.payload, this._reader);
      if (f.msgType !== MSG_PONG) {
        const err = new RustSqlError(`Unexpected ping reply 0x${f.msgType.toString(16)}`);
        this._reader._failAll(err);
        throw err;
      }
    });
  }

  async useDatabase(database) {
    return this._serialized(async () => {
      await this._writeFrame(MSG_USE_DB, 0, packStr(database));
      const f = await this._reader.readFrame();
      if (f.msgType === MSG_ERROR) throw decodeError(f.payload, this._reader);
      if (f.msgType !== MSG_AUTH_OK || f.payload.length < 8) {
        const err = new RustSqlError(`Unexpected UseDb reply 0x${f.msgType.toString(16)}`);
        this._reader._failAll(err);
        throw err;
      }
      try {
        const [dbName] = readStr(f.payload, 8);
        this.database = dbName;
      } catch (err) {
        this._reader._failAll(err);
        throw err;
      }
    });
  }

  async query(sql, params = null, engine = undefined) {
    return this._serialized(async () => {
      const payload = Buffer.concat([
        Buffer.from([hintByte(engine, this._defaultHint)]),
        packStr(sql),
        packParams(params),
      ]);
      await this._writeFrame(MSG_QUERY, 0, payload);
      return this._readResult();
    });
  }

  async exec(sql, params = null) {
    return this.query(sql, params);
  }

  async prepare(sql) {
    return this._serialized(async () => {
      await this._writeFrame(MSG_PREPARE, 0, packStr(sql));
      const f = await this._reader.readFrame();
      if (f.msgType === MSG_ERROR) throw decodeError(f.payload, this._reader);
      if (f.msgType !== MSG_PREPARE_OK || f.payload.length < 8) {
        const err = new RustSqlError(`Expected PrepareOk, got 0x${f.msgType.toString(16)}`);
        this._reader._failAll(err);
        throw err;
      }
      return new PreparedStatement(this, f.payload.readUInt32BE(0), f.payload.readUInt32BE(4));
    });
  }

  async serialize() {
    return this._serialized(async () => {
      await this._writeFrame(MSG_DUMP_DB, 0, Buffer.alloc(0));
      const chunks = [];
      while (true) {
        const f = await this._reader.readFrame();
        if (f.msgType === MSG_ERROR) throw decodeError(f.payload, this._reader);
        if (f.msgType !== MSG_DUMP_CHUNK) {
          const err = new RustSqlError(`Unexpected dump message 0x${f.msgType.toString(16)}`);
          this._reader._failAll(err);
          throw err;
        }
        chunks.push(f.payload);
        if ((f.flags & FLAG_MORE) === 0) break;
      }
      return Buffer.concat(chunks);
    });
  }

  async _readResult() {
    let columns = [];
    let seenHeader = false;
    const rows = [];
    while (true) {
      const { msgType, payload } = await this._reader.readFrame();
      if (msgType === MSG_RESULT_HEADER) {
        if (payload.length < 5) {
          const err = new RustSqlError("Malformed ResultHeader");
          this._reader._failAll(err);
          throw err;
        }
        const colCount = payload.readUInt32BE(1);
        if (colCount > Math.floor((payload.length - 5) / 8)) {
          const err = new RustSqlError(`Invalid ResultHeader colCount: ${colCount}`);
          this._reader._failAll(err);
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
          this._reader._failAll(err);
          throw err;
        }
      } else if (msgType === MSG_ROW_CHUNK) {
        if (!seenHeader) {
          const err = new RustSqlError("Received RowChunk before ResultHeader");
          this._reader._failAll(err);
          throw err;
        }
        if (payload.length < 8) {
          const err = new RustSqlError("Malformed RowChunk");
          this._reader._failAll(err);
          throw err;
        }
        const rowCount = payload.readUInt32BE(0);
        const colCount = payload.readUInt32BE(4);
        const rem = payload.length - 8;
        if (rowCount > 0 && (colCount === 0 || colCount !== columns.length || rowCount * colCount > rem)) {
          const err = new RustSqlError(`Invalid RowChunk dims: ${rowCount}x${colCount} (expected cols=${columns.length})`);
          this._reader._failAll(err);
          throw err;
        }
        let pos = 8;
        try {
          for (let r = 0; r < rowCount; r++) {
            const row = new Array(colCount);
            for (let c = 0; c < colCount; c++) {
              [row[c], pos] = readValue(payload, pos);
            }
            rows.push(row);
          }
        } catch (err) {
          this._reader._failAll(err);
          throw err;
        }
      } else if (msgType === MSG_RESULT_END) {
        if (payload.length < 33) {
          const err = new RustSqlError("Malformed ResultEnd");
          this._reader._failAll(err);
          throw err;
        }
        const engine = payload[0] === 1 ? "OLAP" : "SQLITE";
        const rowsAffected = bigIntToSafeNumber(payload.readBigUInt64BE(1));
        const lastInsertRowid = bigIntToSafeNumber(payload.readBigInt64BE(9));
        const elapsedUs = Number(payload.readBigUInt64BE(25));
        return { columns, rows, rowsAffected, lastInsertRowid, engine, elapsedUs };
      } else if (msgType === MSG_ERROR) {
        throw decodeError(payload, this._reader);
      } else {
        const err = new RustSqlError(`Unexpected message type 0x${msgType.toString(16)}`);
        this._reader._failAll(err);
        throw err;
      }
    }
  }

  async close() {
    this._socket.end();
    this._socket.destroy();
  }
}
