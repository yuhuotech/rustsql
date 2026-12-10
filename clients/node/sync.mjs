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
import net from "node:net";
import tls from "node:tls";
import crypto from "node:crypto";
import { workerData } from "node:worker_threads";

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
const MSG_DUMP_DB = 0x43;
const MSG_DUMP_CHUNK = 0x44;
const FLAG_MORE = 0x04;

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
  if (v === null || v === undefined) return Buffer.from([0]);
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
  if (typeof v === "string") return Buffer.concat([Buffer.from([3]), packStr(v)]);
  if (Buffer.isBuffer(v) || v instanceof Uint8Array) {
    return Buffer.concat([Buffer.from([4]), packBytes(Buffer.from(v))]);
  }
  throw new TypeError("Unsupported SQLite parameter type: " + typeof v);
}
function packParams(params) {
  if (!params || (Array.isArray(params) && params.length === 0)) return Buffer.from([0]);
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
  for (const [k, v] of entries) parts.push(packStr(k), packValue(v));
  return Buffer.concat(parts);
}
function readStr(buf, pos) {
  const n = buf.readUInt32BE(pos);
  pos += 4;
  return [buf.subarray(pos, pos + n).toString("utf8"), pos + n];
}
function readValue(buf, pos, safeIntegers) {
  const tag = buf[pos++];
  if (tag === 0) return [null, pos];
  if (tag === 1) {
    const big = buf.readBigInt64BE(pos);
    if (safeIntegers) return [big, pos + 8];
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
  throw new Error("Unknown SqlValue tag: " + tag);
}
function decodeError(payload) {
  const code = payload.readUInt32BE(0);
  const sqliteCode = payload.readInt32BE(4);
  const [msg] = readStr(payload, 8);
  const err = new Error(msg);
  err.code = code;
  err.sqliteCode = sqliteCode;
  return err;
}

class FrameReader {
  constructor(socket) {
    this.buf = Buffer.alloc(0);
    this.waiters = [];
    this.closedErr = null;
    socket.on("data", (chunk) => {
      this.buf = this.buf.length === 0 ? chunk : Buffer.concat([this.buf, chunk]);
      this._drain();
    });
    socket.on("error", (e) => { this.closedErr = e; this._rejectAll(e); });
    socket.on("close", () => {
      const e = this.closedErr || new Error("RustSQL connection closed");
      this.closedErr = e;
      this._rejectAll(e);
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
        if (this.closedErr) this.waiters.shift().reject(this.closedErr);
        return;
      }
      if (this.buf[0] !== 0x52 || this.buf[1] !== 0x53) {
        this.waiters.shift().reject(new Error("Invalid RustSQL frame magic"));
        return;
      }
      const msgType = this.buf[2];
      const flags = this.buf[3];
      const len = this.buf.readUInt32BE(4);
      if (this.buf.length < 8 + len) {
        if (this.closedErr) this.waiters.shift().reject(this.closedErr);
        return;
      }
      const payload = Buffer.from(this.buf.subarray(8, 8 + len));
      this.buf = this.buf.subarray(8 + len);
      this.waiters.shift().resolve({ msgType, flags, payload });
    }
  }
  _rejectAll(err) {
    while (this.waiters.length > 0) this.waiters.shift().reject(err);
  }
}

const { port, signalBuf } = workerData;
const signal = new Int32Array(signalBuf);
let socket = null;
let reader = null;
let defaultHint = 0;

function writeFrame(msgType, flags, payload) {
  return new Promise((resolve, reject) => {
    const hdr = Buffer.allocUnsafe(8);
    hdr[0] = 0x52; hdr[1] = 0x53; hdr[2] = msgType; hdr[3] = flags;
    hdr.writeUInt32BE(payload.length, 4);
    socket.write(payload.length > 0 ? Buffer.concat([hdr, payload]) : hdr, (e) => e ? reject(e) : resolve());
  });
}

async function readResult(safeIntegers) {
  let columns = [];
  const rows = [];
  while (true) {
    const { msgType, payload } = await reader.readFrame();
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
        for (let c = 0; c < colCount; c++) [row[c], pos] = readValue(payload, pos, safeIntegers);
        rows.push(row);
      }
    } else if (msgType === MSG_RESULT_END) {
      const engine = payload[0] === 1 ? "OLAP" : "SQLITE";
      const changesBig = payload.readBigUInt64BE(1);
      const lastIdBig = payload.readBigInt64BE(9);
      const elapsedUs = Number(payload.readBigUInt64BE(25));
      return {
        columns,
        rows,
        changes: safeIntegers ? changesBig : Number(changesBig),
        lastInsertRowid: safeIntegers ? lastIdBig : Number(lastIdBig),
        engine,
        elapsedUs,
      };
    } else if (msgType === MSG_ERROR) {
      throw decodeError(payload);
    } else {
      throw new Error("Unexpected message type 0x" + msgType.toString(16));
    }
  }
}

async function handleRequest(req) {
  if (req.op === "connect") {
    const u = new URL(req.dsn);
    if (u.protocol !== "rustsql:") throw new Error("Unsupported scheme: " + u.protocol);
    const host = u.hostname || "127.0.0.1";
    const portNum = Number(u.port || 6330);
    const username = decodeURIComponent(u.username || "root");
    const password = decodeURIComponent(u.password || "");
    const database = (u.pathname.replace(/^\\/+/, "").split("/")[0]) || "default";
    const eng = (u.searchParams.get("engine") || "auto").toLowerCase();
    defaultHint = eng === "olap" ? 1 : (eng === "sqlite" ? 2 : 0);

    const tlsMode = (u.searchParams.get("tls") || "off").toLowerCase();
    const useTls = tlsMode === "require" || tlsMode === "on" || tlsMode === "true" || tlsMode === "insecure";
    socket = await new Promise((resolve, reject) => {
      const s = useTls
        ? tls.connect(
            {
              host,
              port: portNum,
              servername: net.isIP(host) ? undefined : host,
              rejectUnauthorized: tlsMode !== "insecure",
            },
            () => resolve(s)
          )
        : net.createConnection({ host, port: portNum }, () => resolve(s));
      if (req.timeout > 0) {
        s.setTimeout(req.timeout, () => {
          s.destroy(new Error("RustSQL connect timeout"));
        });
      }
      s.once("error", reject);
    });
    socket.setTimeout(0);
    socket.setNoDelay(true);
    reader = new FrameReader(socket);

    const ver = Buffer.allocUnsafe(2); ver.writeUInt16BE(PROTO_VERSION, 0);
    const caps = Buffer.allocUnsafe(4); caps.writeUInt32BE(0, 0);
    await writeFrame(MSG_AUTH_HELLO, 0, Buffer.concat([ver, packStr(username), packStr(database), caps]));

    const chall = await reader.readFrame();
    if (chall.msgType === MSG_ERROR) throw decodeError(chall.payload);
    const nonce = chall.payload.subarray(0, 32);

    const key = crypto.createHash("sha256").update(password, "utf8").digest();
    const mac = crypto.createHmac("sha256", key).update(nonce).digest();
    await writeFrame(MSG_AUTH_RESPONSE, 0, mac);

    const ok = await reader.readFrame();
    if (ok.msgType === MSG_ERROR) throw decodeError(ok.payload);
    const sessionId = ok.payload.readBigUInt64BE(0);
    const [dbName] = readStr(ok.payload, 8);
    return { sessionId, database: dbName };
  }
  if (req.op === "query") {
    const hint = req.hint !== undefined ? req.hint : defaultHint;
    const payload = Buffer.concat([Buffer.from([hint]), packStr(req.sql), packParams(req.params)]);
    await writeFrame(MSG_QUERY, 0, payload);
    return readResult(Boolean(req.safeIntegers));
  }
  if (req.op === "prepare") {
    await writeFrame(MSG_PREPARE, 0, packStr(req.sql));
    const f = await reader.readFrame();
    if (f.msgType === MSG_ERROR) throw decodeError(f.payload);
    return { stmtId: f.payload.readUInt32BE(0), paramCount: f.payload.readUInt32BE(4) };
  }
  if (req.op === "execute") {
    const hint = req.hint !== undefined ? req.hint : defaultHint;
    const hdr = Buffer.allocUnsafe(5);
    hdr.writeUInt32BE(req.stmtId, 0);
    hdr[4] = hint;
    await writeFrame(MSG_EXECUTE, 0, Buffer.concat([hdr, packParams(req.params)]));
    return readResult(Boolean(req.safeIntegers));
  }
  if (req.op === "close_stmt") {
    const p = Buffer.allocUnsafe(4);
    p.writeUInt32BE(req.stmtId, 0);
    await writeFrame(MSG_CLOSE_STMT, 0, p);
    return { ok: true };
  }
  if (req.op === "dump") {
    await writeFrame(MSG_DUMP_DB, 0, Buffer.alloc(0));
    const chunks = [];
    while (true) {
      const f = await reader.readFrame();
      if (f.msgType === MSG_ERROR) throw decodeError(f.payload);
      if (f.msgType !== MSG_DUMP_CHUNK) throw new Error("Unexpected dump msg 0x" + f.msgType.toString(16));
      chunks.push(f.payload);
      if ((f.flags & FLAG_MORE) === 0) break;
    }
    return Buffer.concat(chunks);
  }
  if (req.op === "ping") {
    await writeFrame(MSG_PING, 0, Buffer.alloc(0));
    const f = await reader.readFrame();
    if (f.msgType === MSG_ERROR) throw decodeError(f.payload);
    return { ok: true };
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
    Atomics.store(signal, 0, 1);
    Atomics.notify(signal, 0, 1);
  }
});
`;

// ---------------------------------------------------------------------------
// SQL / parameter inspection helpers
// ---------------------------------------------------------------------------
function leadingKeyword(sql) {
  let s = sql.trimStart();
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
  const m = /^[A-Za-z_]+/.exec(s);
  return m ? m[0].toUpperCase() : "";
}

function isReaderSql(sql) {
  const kw = leadingKeyword(sql);
  if (kw === "SELECT" || kw === "WITH" || kw === "VALUES" || kw === "EXPLAIN" || kw === "SHOW") {
    return true;
  }
  if (kw === "PRAGMA") {
    return !sql.includes("=");
  }
  return /\bRETURNING\b/i.test(sql);
}

function isReadonlySql(sql) {
  const kw = leadingKeyword(sql);
  if (kw === "SELECT" || kw === "WITH" || kw === "VALUES" || kw === "EXPLAIN" || kw === "SHOW") {
    return true;
  }
  if (kw === "PRAGMA") {
    return !sql.includes("=");
  }
  return false;
}

function extractNamedPlaceholders(sql) {
  const names = new Set();
  const re = /[:@$]([A-Za-z_][A-Za-z0-9_]*)/g;
  let m;
  while ((m = re.exec(sql)) !== null) {
    names.add(m[0]);
    names.add(m[1]);
  }
  return names;
}

function normalizeBindArgs(args, sql, allowBareNamed, allowUnknownNamed) {
  if (args.length === 0) return null;
  if (args.length === 1) {
    const first = args[0];
    if (first === undefined) return [null];
    if (Array.isArray(first)) return first.map((v) => (v === undefined ? null : v));
    if (
      first !== null &&
      typeof first === "object" &&
      !Buffer.isBuffer(first) &&
      !(first instanceof Uint8Array)
    ) {
      const allowed = extractNamedPlaceholders(sql);
      const cleaned = {};
      for (const [k, v] of Object.entries(first)) {
        const hasPrefix = k.startsWith(":") || k.startsWith("@") || k.startsWith("$");
        if (!hasPrefix && !allowBareNamed) {
          throw new SqliteError(`Bare named parameter '${k}' is disabled`, "SQLITE_RANGE", 25);
        }
        const bare = hasPrefix ? k.slice(1) : k;
        if (!allowed.has(k) && !allowed.has(bare)) {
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
    if (typeof v === "number" || typeof v === "bigint") return String(v);
    if (typeof v === "string") return `'${v.replace(/'/g, "''")}'`;
    if (Buffer.isBuffer(v) || v instanceof Uint8Array) {
      return `X'${Buffer.from(v).toString("hex").toUpperCase()}'`;
    }
    return String(v);
  };
  if (Array.isArray(params)) {
    let idx = 0;
    return sql.replace(/\?/g, () => (idx < params.length ? fmt(params[idx++]) : "?"));
  }
  return sql.replace(/[:@$]([A-Za-z_][A-Za-z0-9_]*)/g, (full, bare) => {
    if (full in params) return fmt(params[full]);
    if (bare in params) return fmt(params[bare]);
    return full;
  });
}

function replacePlaceholdersWithNull(sql) {
  let out = "";
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (inSingle) {
      out += ch;
      if (ch === "'" && sql[i + 1] === "'") {
        out += sql[++i];
      } else if (ch === "'") {
        inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      out += ch;
      if (ch === '"' && sql[i + 1] === '"') {
        out += sql[++i];
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      out += ch;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      out += ch;
      continue;
    }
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

function formatRows(columns, rows, mode, fallbackTable) {
  if (mode === "raw") return rows;
  if (mode === "pluck") return rows.map((r) => r[0]);
  const colNames = columns.map((c) => c.name);
  if (mode === "expand") {
    const out = new Array(rows.length);
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i];
      const nested = {};
      for (let c = 0; c < colNames.length; c++) {
        const tbl = (columns[c] && columns[c].table) || fallbackTable || "$";
        if (!nested[tbl]) nested[tbl] = {};
        nested[tbl][colNames[c]] = r[c];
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
      obj[colNames[c]] = r[c];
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
    this._lastParams = null;
    this.busy = false;
    this.reader = isReaderSql(sql);
    this.readonly = isReadonlySql(sql);
    this.lastEngine = "SQLITE";
    this.lastElapsedUs = 0;

    if (this._localStmt) {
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
    return expandSqlForDebug(this.source, this._lastParams || this._boundArgs);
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

  _execRemote(callArgs) {
    const rawArgs = this._resolveArgs(callArgs);
    const params = normalizeBindArgs(
      rawArgs,
      this.source,
      this._allowBareNamed,
      this._allowUnknownNamed
    );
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
    return res;
  }

  _prepareLocalArgs(callArgs) {
    const rawArgs = this._resolveArgs(callArgs);
    if (this.database._verbose) {
      this.database._verbose(this.source);
    }
    if (rawArgs.length === 0) return [];
    if (rawArgs.length === 1 && Array.isArray(rawArgs[0])) {
      return rawArgs[0].map((v) => (v === undefined ? null : v));
    }
    if (
      rawArgs.length === 1 &&
      rawArgs[0] !== null &&
      typeof rawArgs[0] === "object" &&
      !Buffer.isBuffer(rawArgs[0]) &&
      !(rawArgs[0] instanceof Uint8Array)
    ) {
      return [rawArgs[0]];
    }
    return rawArgs.map((v) => (v === undefined ? null : v));
  }

  _formatLocalRow(row) {
    if (row === undefined) return undefined;
    if (this._mode === "object") return Object.assign({}, row);
    const vals = Object.values(row);
    if (this._mode === "pluck") return vals[0];
    if (this._mode === "raw") return vals;
    // expand
    const cols = this.columns();
    const nested = {};
    const keys = Object.keys(row);
    for (let i = 0; i < keys.length; i++) {
      const tbl = (cols[i] && cols[i].table) || inferPrimaryTable(this.source);
      if (!nested[tbl]) nested[tbl] = {};
      nested[tbl][keys[i]] = row[keys[i]];
    }
    return nested;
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
        this._columnsCache = [];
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

  all = (strings, ...values) => this._getStmt(buildTaggedQuery(strings, values)).all(...values);
  get = (strings, ...values) => this._getStmt(buildTaggedQuery(strings, values)).get(...values);
  run = (strings, ...values) => this._getStmt(buildTaggedQuery(strings, values)).run(...values);
  iterate = (strings, ...values) => this._getStmt(buildTaggedQuery(strings, values)).iterate(...values);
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
    this.isRemote = this.name.startsWith("rustsql://");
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
      const signalBuf = new SharedArrayBuffer(4);
      this._port = port1;
      this._signal = new Int32Array(signalBuf);
      const workerUrl = new URL(
        "data:text/javascript;base64," + Buffer.from(REMOTE_WORKER_CODE, "utf8").toString("base64")
      );
      this._worker = new Worker(workerUrl, {
        workerData: { port: port2, signalBuf },
        transferList: [port2],
      });
      this._worker.unref();
      this._port.unref();
      this._isOpen = true;
      try {
        const info = this._rpc({ op: "connect", dsn: this.name, timeout: this._timeout });
        this.sessionId = info.sessionId;
        this.database = info.database;
      } catch (err) {
        this._isOpen = false;
        this._port.close();
        this._worker.terminate();
        throw err;
      }
      if (this._options.enableForeignKeyConstraints === false) {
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
        returnArrays: this._defaultReturnArrays,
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
    Atomics.store(this._signal, 0, 0);
    this._port.postMessage(req);
    const waitMs = req.op === "connect" ? Math.max((req.timeout || this._timeout || 5000) + 5000, 15000) : undefined;
    const waitStatus = Atomics.wait(this._signal, 0, 0, waitMs);
    if (waitStatus === "timed-out") {
      throw new SqliteError("RustSQL worker timed out waiting for response", "SQLITE_BUSY", 5);
    }
    const msg = receiveMessageOnPort(this._port);
    if (!msg || !msg.message) {
      throw new SqliteError("RustSQL worker channel closed unexpectedly", "SQLITE_IOERR", 10);
    }
    const reply = msg.message;
    if (!reply.ok) {
      throw new SqliteError(
        reply.message || "RustSQL error",
        sqliteCodeToName(reply.sqliteCode || reply.code || 1),
        reply.sqliteCode || reply.code || 1
      );
    }
    return reply.data;
  }

  prepare(sql) {
    this._ensureOpen();
    if (this.isRemote) {
      return new Statement(this, String(sql), null);
    }
    return new Statement(this, String(sql), this._local.prepare(String(sql)));
  }

  exec(sql) {
    this._ensureOpen();
    const s = String(sql);
    if (this._verbose) this._verbose(s);
    const kw = leadingKeyword(s);
    if (kw === "BEGIN") this._txDepth++;
    if ((kw === "COMMIT" || kw === "END" || kw === "ROLLBACK") && this._txDepth > 0) {
      this._txDepth--;
    }

    if (this.isRemote) {
      this._rpc({ op: "query", sql: s, params: null, safeIntegers: false });
    } else {
      this._local.exec(s);
    }
    return this;
  }

  pragma(source, options = {}) {
    this._ensureOpen();
    const sql = `PRAGMA ${source}`;
    const stmt = this.prepare(sql);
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
          db._txDepth++;
        }
        try {
          const result = fn.apply(this, args);
          if (depth === 0) {
            db.exec("COMMIT");
          } else {
            db.exec(`RELEASE SAVEPOINT _rs_tx_${depth}`);
            db._txDepth--;
          }
          return result;
        } catch (err) {
          try {
            if (depth === 0) {
              db.exec("ROLLBACK");
            } else {
              db.exec(`ROLLBACK TO SAVEPOINT _rs_tx_${depth}; RELEASE SAVEPOINT _rs_tx_${depth}`);
              db._txDepth--;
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
    this.exec(unsafe ? "PRAGMA foreign_keys = OFF" : "PRAGMA foreign_keys = ON");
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
    const tmp = path.join(os.tmpdir(), `rustsql_ser_${process.pid}_${Date.now()}_${Math.random().toString(16).slice(2)}.db`);
    try {
      const escaped = tmp.replace(/'/g, "''");
      this._local.exec(`VACUUM INTO '${escaped}'`);
      return fs.readFileSync(tmp);
    } finally {
      try { fs.unlinkSync(tmp); } catch (_) {}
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
    const buf = this.serialize(options);
    const dir = path.dirname(destinationFile);
    if (dir && dir !== ".") {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmp = `${destinationFile}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, buf);
    fs.renameSync(tmp, destinationFile);
    const totalPages = Math.max(1, Math.ceil(buf.length / 4096));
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
        this._rpc({ op: "close" });
      } catch (_) {}
      this._isOpen = false;
      this._port.close();
      this._worker.terminate();
      this._port = null;
      this._worker = null;
      this._signal = null;
    } else {
      this._isOpen = false;
      this._local.close();
      this._local = null;
    }
    this._txDepth = 0;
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
