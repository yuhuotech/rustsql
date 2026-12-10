import fs from "node:fs";
import { workerData } from "node:worker_threads";
import {
  FLAG_MORE,
  MSG_CLOSE_STMT,
  MSG_DUMP_CHUNK,
  MSG_DUMP_DB,
  MSG_ERROR,
  MSG_EXECUTE,
  MSG_PING,
  MSG_PONG,
  MSG_PREPARE,
  MSG_PREPARE_OK,
  MSG_QUERY,
  FrameReader,
  RustSqlError,
  decodeError,
  dialSocket,
  packParams,
  packStr,
  parseDsn,
  performAuthHandshake,
  readQueryResult,
  writeFrame,
} from "./wire.mjs";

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
  markWorkerDead(`RustSQL worker exited (code=${code})`);
});

function withOpTimeout(promise) {
  if (!opTimeoutMs || opTimeoutMs <= 0) return promise;
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => {
        const err = new RustSqlError(`RustSQL operation timed out after ${opTimeoutMs}ms`, 1008, 5);
        if (reader) reader._failAll(err);
        reject(err);
      }, opTimeoutMs);
    }),
  ]).finally(() => clearTimeout(timer));
}

async function handleConnect(req) {
  const cfg = parseDsn(req.dsn, req.timeout > 0 ? req.timeout : 10000);
  defaultHint = cfg.defaultHint;
  opTimeoutMs = cfg.timeoutMs;
  socket = await dialSocket(cfg);
  reader = new FrameReader(socket);
  try {
    const auth = await withOpTimeout(performAuthHandshake(socket, reader, cfg));
    return { sessionId: auth.sessionId, database: auth.database, timeoutMs: cfg.timeoutMs };
  } catch (err) {
    if (socket) {
      socket.destroy();
      socket = null;
    }
    throw err;
  }
}

async function handleBackupFile(req) {
  await writeFrame(socket, MSG_DUMP_DB, 0, Buffer.alloc(0));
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
        const e = new RustSqlError(`Unexpected dump msg 0x${f.msgType.toString(16)}`);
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
    if (fd !== -1) {
      try { fs.closeSync(fd); } catch (_) {}
    }
    try { fs.unlinkSync(req.tmpPath); } catch (_) {}
    if (streamActive && reader) {
      reader._failAll(err);
    }
    throw err;
  }
}

async function handleRequest(req) {
  switch (req.op) {
    case "connect":
      return handleConnect(req);
    case "query":
      return withOpTimeout((async () => {
        const hint = req.hint !== undefined ? req.hint : defaultHint;
        const payload = Buffer.concat([Buffer.from([hint]), packStr(req.sql), packParams(req.params)]);
        await writeFrame(socket, MSG_QUERY, 0, payload);
        return readQueryResult(reader, { safeIntegers: Boolean(req.safeIntegers) });
      })());
    case "prepare_check":
      return withOpTimeout((async () => {
        await writeFrame(socket, MSG_PREPARE, 0, packStr(req.sql));
        const f = await reader.readFrame();
        if (f.msgType === MSG_ERROR) throw decodeError(f.payload, reader);
        if (f.msgType !== MSG_PREPARE_OK || f.payload.length < 8) {
          const e = new RustSqlError("Unexpected prepare reply");
          reader._failAll(e);
          throw e;
        }
        const stmtId = f.payload.readUInt32BE(0);
        const paramCount = f.payload.readUInt32BE(4);
        const closeBuf = Buffer.allocUnsafe(4);
        closeBuf.writeUInt32BE(stmtId, 0);
        await writeFrame(socket, MSG_CLOSE_STMT, 0, closeBuf);
        return { paramCount };
      })());
    case "prepare":
      return withOpTimeout((async () => {
        await writeFrame(socket, MSG_PREPARE, 0, packStr(req.sql));
        const f = await reader.readFrame();
        if (f.msgType === MSG_ERROR) throw decodeError(f.payload, reader);
        if (f.msgType !== MSG_PREPARE_OK || f.payload.length < 8) {
          const e = new RustSqlError("Unexpected prepare reply");
          reader._failAll(e);
          throw e;
        }
        return { stmtId: f.payload.readUInt32BE(0), paramCount: f.payload.readUInt32BE(4) };
      })());
    case "execute":
      return withOpTimeout((async () => {
        const hint = req.hint !== undefined ? req.hint : defaultHint;
        const hdr = Buffer.allocUnsafe(5);
        hdr.writeUInt32BE(req.stmtId, 0);
        hdr[4] = hint;
        await writeFrame(socket, MSG_EXECUTE, 0, Buffer.concat([hdr, packParams(req.params)]));
        return readQueryResult(reader, { safeIntegers: Boolean(req.safeIntegers) });
      })());
    case "close_stmt":
      return withOpTimeout((async () => {
        const p = Buffer.allocUnsafe(4);
        p.writeUInt32BE(req.stmtId, 0);
        await writeFrame(socket, MSG_CLOSE_STMT, 0, p);
        return { ok: true };
      })());
    case "dump":
      return withOpTimeout((async () => {
        await writeFrame(socket, MSG_DUMP_DB, 0, Buffer.alloc(0));
        const chunks = [];
        while (true) {
          const f = await reader.readFrame();
          if (f.msgType === MSG_ERROR) throw decodeError(f.payload, reader);
          if (f.msgType !== MSG_DUMP_CHUNK) {
            const e = new RustSqlError(`Unexpected dump msg 0x${f.msgType.toString(16)}`);
            reader._failAll(e);
            throw e;
          }
          chunks.push(f.payload);
          if ((f.flags & FLAG_MORE) === 0) break;
        }
        return Buffer.concat(chunks);
      })());
    case "backup_file":
      return withOpTimeout(handleBackupFile(req));
    case "ping":
      return withOpTimeout((async () => {
        await writeFrame(socket, MSG_PING, 0, Buffer.alloc(0));
        const f = await reader.readFrame();
        if (f.msgType === MSG_ERROR) throw decodeError(f.payload, reader);
        if (f.msgType !== MSG_PONG) {
          const e = new RustSqlError(`Unexpected ping reply 0x${f.msgType.toString(16)}`);
          reader._failAll(e);
          throw e;
        }
        return { ok: true };
      })());
    case "close":
      if (socket) {
        socket.end();
        socket.destroy();
        socket = null;
      }
      return { ok: true };
    default:
      throw new RustSqlError(`Unknown worker op: ${req.op}`);
  }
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
