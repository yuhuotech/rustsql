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
  if (Buffer.isBuffer(v) || v instanceof Uint8Array) {
    return Buffer.concat([Buffer.from([4]), packBytes(Buffer.from(v))]);
  }
  throw new RustSqlError(`Unsupported parameter type: ${typeof v}`);
}

function packParams(params) {
  if (!params || (Array.isArray(params) && params.length === 0)) {
    return Buffer.from([0]);
  }
  if (Array.isArray(params)) {
    const hdr = Buffer.allocUnsafe(5);
    hdr[0] = 1;
    hdr.writeUInt32BE(params.length, 1);
    return Buffer.concat([hdr, ...params.map(packValue)]);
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

function readStr(buf, pos) {
  const n = buf.readUInt32BE(pos);
  pos += 4;
  return [buf.subarray(pos, pos + n).toString("utf8"), pos + n];
}

function readValue(buf, pos) {
  const tag = buf[pos++];
  if (tag === 0) return [null, pos];
  if (tag === 1) {
    const big = buf.readBigInt64BE(pos);
    const num = big >= BigInt(Number.MIN_SAFE_INTEGER) && big <= BigInt(Number.MAX_SAFE_INTEGER)
      ? Number(big)
      : big;
    return [num, pos + 8];
  }
  if (tag === 2) return [buf.readDoubleBE(pos), pos + 8];
  if (tag === 3) return readStr(buf, pos);
  if (tag === 4) {
    const n = buf.readUInt32BE(pos);
    pos += 4;
    return [Buffer.from(buf.subarray(pos, pos + n)), pos + n];
  }
  throw new RustSqlError(`Unknown SqlValue tag: ${tag}`);
}

function decodeError(payload) {
  const code = payload.readUInt32BE(0);
  const sqliteCode = payload.readInt32BE(4);
  const [msg] = readStr(payload, 8);
  return new RustSqlError(msg, code, sqliteCode);
}

function hintByte(hint, fallback) {
  if (hint === "olap") return 1;
  if (hint === "sqlite") return 2;
  if (hint === "auto") return 0;
  return fallback;
}

class FrameReader {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.waiters = [];
    this.closedErr = null;

    socket.on("data", (chunk) => {
      this.buf = this.buf.length === 0 ? chunk : Buffer.concat([this.buf, chunk]);
      this._drain();
    });
    socket.on("error", (err) => {
      this.closedErr = err;
      this._rejectAll(err);
    });
    socket.on("close", () => {
      const err = this.closedErr || new RustSqlError("Connection closed");
      this.closedErr = err;
      this._rejectAll(err);
    });
  }

  readFrame() {
    return new Promise((resolve, reject) => {
      this.waiters.push({ resolve, reject });
      this._drain();
    });
  }

  _drain() {
    while (this.waiters.length > 0) {
      if (this.buf.length < 8) {
        if (this.closedErr) {
          this.waiters.shift().reject(this.closedErr);
        }
        return;
      }
      if (this.buf[0] !== 0x52 || this.buf[1] !== 0x53) {
        this.waiters.shift().reject(new RustSqlError("Invalid frame magic"));
        return;
      }
      const msgType = this.buf[2];
      const flags = this.buf[3];
      const len = this.buf.readUInt32BE(4);
      if (this.buf.length < 8 + len) {
        if (this.closedErr) {
          this.waiters.shift().reject(this.closedErr);
        }
        return;
      }
      const payload = Buffer.from(this.buf.subarray(8, 8 + len));
      this.buf = this.buf.subarray(8 + len);
      this.waiters.shift().resolve({ msgType, flags, payload });
    }
  }

  _rejectAll(err) {
    while (this.waiters.length > 0) {
      this.waiters.shift().reject(err);
    }
  }
}

export class PreparedStatement {
  constructor(client, stmtId, paramCount) {
    this._client = client;
    this.stmtId = stmtId;
    this.paramCount = paramCount;
  }

  async execute(params = null, engine = undefined) {
    const hdr = Buffer.allocUnsafe(5);
    hdr.writeUInt32BE(this.stmtId, 0);
    hdr[4] = hintByte(engine, this._client._defaultHint);
    const payload = Buffer.concat([hdr, packParams(params)]);
    await this._client._writeFrame(MSG_EXECUTE, 0, payload);
    return this._client._readResult();
  }

  async close() {
    const p = Buffer.allocUnsafe(4);
    p.writeUInt32BE(this.stmtId, 0);
    await this._client._writeFrame(MSG_CLOSE_STMT, 0, p);
  }
}

export class RustSqlClient {
  constructor(socket, reader, sessionId, database, defaultHint) {
    this._socket = socket;
    this._reader = reader;
    this.sessionId = sessionId;
    this.database = database;
    this._defaultHint = defaultHint;
  }

  static async connect(dsn) {
    const u = new URL(dsn);
    if (u.protocol !== "rustsql:") {
      throw new RustSqlError(`Unsupported DSN scheme: ${u.protocol}`);
    }
    const host = u.hostname || "127.0.0.1";
    const port = Number(u.port || 6330);
    const username = decodeURIComponent(u.username || "root");
    const password = decodeURIComponent(u.password || "");
    const database = (u.pathname.replace(/^\/+/, "").split("/")[0]) || "default";
    const defaultHint = hintByte((u.searchParams.get("engine") || "auto").toLowerCase(), 0);

    const tlsMode = (u.searchParams.get("tls") || "off").toLowerCase();
    const useTls = tlsMode === "require" || tlsMode === "on" || tlsMode === "true" || tlsMode === "insecure";
    const socket = await new Promise((resolve, reject) => {
      const s = useTls
        ? tls.connect(
            {
              host,
              port,
              servername: net.isIP(host) ? undefined : host,
              rejectUnauthorized: tlsMode !== "insecure",
            },
            () => resolve(s)
          )
        : net.createConnection({ host, port }, () => resolve(s));
      s.once("error", reject);
    });
    socket.setNoDelay(true);
    const reader = new FrameReader(socket);

    const writeFrame = (msgType, flags, payload) =>
      new Promise((resolve, reject) => {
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

    // 1. AuthHello
    const ver = Buffer.allocUnsafe(2);
    ver.writeUInt16BE(PROTO_VERSION, 0);
    const caps = Buffer.allocUnsafe(4);
    caps.writeUInt32BE(0, 0);
    await writeFrame(MSG_AUTH_HELLO, 0, Buffer.concat([ver, packStr(username), packStr(database), caps]));

    // 2. AuthChallenge
    const chall = await reader.readFrame();
    if (chall.msgType === MSG_ERROR) {
      socket.destroy();
      throw decodeError(chall.payload);
    }
    if (chall.msgType !== MSG_AUTH_CHALLENGE) {
      socket.destroy();
      throw new RustSqlError(`Expected AuthChallenge, got 0x${chall.msgType.toString(16)}`);
    }
    const nonce = chall.payload.subarray(0, 32);

    // 3. AuthResponse
    const key = crypto.createHash("sha256").update(password, "utf8").digest();
    const mac = crypto.createHmac("sha256", key).update(nonce).digest();
    await writeFrame(MSG_AUTH_RESPONSE, 0, mac);

    // 4. AuthOk
    const ok = await reader.readFrame();
    if (ok.msgType === MSG_ERROR) {
      socket.destroy();
      throw decodeError(ok.payload);
    }
    if (ok.msgType !== MSG_AUTH_OK) {
      socket.destroy();
      throw new RustSqlError(`Expected AuthOk, got 0x${ok.msgType.toString(16)}`);
    }
    const sessionId = ok.payload.readBigUInt64BE(0);
    const [dbName] = readStr(ok.payload, 8);
    return new RustSqlClient(socket, reader, sessionId, dbName, defaultHint);
  }

  _writeFrame(msgType, flags, payload) {
    return new Promise((resolve, reject) => {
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
    await this._writeFrame(MSG_PING, 0, Buffer.alloc(0));
    const f = await this._reader.readFrame();
    if (f.msgType === MSG_ERROR) throw decodeError(f.payload);
    if (f.msgType !== MSG_PONG) throw new RustSqlError(`Unexpected ping reply 0x${f.msgType.toString(16)}`);
  }

  async useDatabase(database) {
    await this._writeFrame(MSG_USE_DB, 0, packStr(database));
    const f = await this._reader.readFrame();
    if (f.msgType === MSG_ERROR) throw decodeError(f.payload);
    const [dbName] = readStr(f.payload, 8);
    this.database = dbName;
  }

  async query(sql, params = null, engine = undefined) {
    const payload = Buffer.concat([
      Buffer.from([hintByte(engine, this._defaultHint)]),
      packStr(sql),
      packParams(params),
    ]);
    await this._writeFrame(MSG_QUERY, 0, payload);
    return this._readResult();
  }

  async exec(sql, params = null) {
    return this.query(sql, params);
  }

  async prepare(sql) {
    await this._writeFrame(MSG_PREPARE, 0, packStr(sql));
    const f = await this._reader.readFrame();
    if (f.msgType === MSG_ERROR) throw decodeError(f.payload);
    if (f.msgType !== MSG_PREPARE_OK) {
      throw new RustSqlError(`Expected PrepareOk, got 0x${f.msgType.toString(16)}`);
    }
    return new PreparedStatement(this, f.payload.readUInt32BE(0), f.payload.readUInt32BE(4));
  }

  async _readResult() {
    let columns = [];
    const rows = [];
    while (true) {
      const { msgType, payload } = await this._reader.readFrame();
      if (msgType === MSG_RESULT_HEADER) {
        const colCount = payload.readUInt32BE(1);
        let pos = 5;
        columns = [];
        for (let i = 0; i < colCount; i++) {
          let name, declType;
          [name, pos] = readStr(payload, pos);
          [declType, pos] = readStr(payload, pos);
          columns.push({ name, declType });
        }
      } else if (msgType === MSG_ROW_CHUNK) {
        const rowCount = payload.readUInt32BE(0);
        const colCount = payload.readUInt32BE(4);
        let pos = 8;
        for (let r = 0; r < rowCount; r++) {
          const row = new Array(colCount);
          for (let c = 0; c < colCount; c++) {
            [row[c], pos] = readValue(payload, pos);
          }
          rows.push(row);
        }
      } else if (msgType === MSG_RESULT_END) {
        const engine = payload[0] === 1 ? "OLAP" : "SQLITE";
        const rowsAffected = Number(payload.readBigUInt64BE(1));
        const lastInsertRowid = Number(payload.readBigInt64BE(9));
        const elapsedUs = Number(payload.readBigUInt64BE(25));
        return { columns, rows, rowsAffected, lastInsertRowid, engine, elapsedUs };
      } else if (msgType === MSG_ERROR) {
        throw decodeError(payload);
      } else {
        throw new RustSqlError(`Unexpected message type 0x${msgType.toString(16)}`);
      }
    }
  }

  async close() {
    this._socket.end();
    this._socket.destroy();
  }
}
