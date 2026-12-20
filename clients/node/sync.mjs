import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import util from "node:util";
import { createRequire } from "node:module";
import { MessageChannel, Worker, receiveMessageOnPort } from "node:worker_threads";
import { SqliteError, redactDsn, splitMultiHostDsn, sqliteCodeToName } from "./wire.mjs";
import { isReadonlySql, leadingSqlTokens, lexStmtHeadTokens, splitSqlStatements } from "./sql_utils.mjs";
import { SQLTagStore, Statement, StatementSync } from "./sync_statement.mjs";

export { SqliteError, Statement, StatementSync };

const require = createRequire(import.meta.url);

function loadNodeSqlite() {
  return require("node:sqlite");
}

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

// ---------------------------------------------------------------------------
// Shared BaseDatabase powering both `Database` (better-sqlite3) and `DatabaseSync` (node:sqlite)
// ---------------------------------------------------------------------------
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
    this._savepoints = [];
    this._isOpen = false;
    this._openGeneration = 0;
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
      this._worker = new Worker(new URL("./sync_worker.mjs", import.meta.url), {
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
      this._openGeneration++;
      let connectWaitTimeout = this._timeout || 5000;
      try {
        const { normalized, endpoints } = splitMultiHostDsn(this.name);
        const u = new URL(normalized);
        const dsnTimeout = Number(u.searchParams.get("timeout_ms"));
        const perEndpoint = Number.isInteger(dsnTimeout) && dsnTimeout > 0
          ? dsnTimeout
          : (this._timeout || 10000);
        const epCount = Math.max(1, Array.isArray(endpoints) ? endpoints.length : 1);
        connectWaitTimeout = Math.max(connectWaitTimeout, perEndpoint * epCount);
      } catch (_) {}
      try {
        const info = this._rpc({
          op: "connect",
          dsn: this.name,
          timeout: this._timeout,
          waitTimeout: connectWaitTimeout,
        });
        this.sessionId = info.sessionId;
        this.database = info.database;
        if (info.timeoutMs && info.timeoutMs > 0) {
          this._timeout = info.timeoutMs;
        }
        if (this._options.enableForeignKeyConstraints === false && !this.readonly) {
          this.exec("PRAGMA foreign_keys = OFF");
        }
      } catch (err) {
        this._abortWorker();
        throw err;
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
      this._openGeneration++;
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
    if (this.isRemote) {
      return redactDsn(this.name);
    }
    return this.name;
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
      waitMs = Math.max((req.waitTimeout || req.timeout || this._timeout || 5000) * 2 + 2000, 5000);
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
    this._openGeneration++;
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
    this._savepoints = [];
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
      this._rpc({ op: "prepare_check", sql: s });
      return new Statement(this, s, null);
    }
    return new Statement(this, s, this._local.prepare(s));
  }

  _recomputeTxDepth() {
    this._txDepth = (this._explicitTx ? 1 : 0) + this._savepoints.length;
  }

  _syncLocalTxState() {
    if (!this.isRemote && this._local && "isTransaction" in this._local && !this._local.isTransaction) {
      this._explicitTx = false;
      this._savepoints.length = 0;
      this._txDepth = 0;
    }
  }

  _markTxIfFailedMultiStmt(sql) {
    const stmts = splitSqlStatements(sql);
    if (stmts.length <= 1) return;
    for (const part of stmts) {
      const toks = leadingSqlTokens(part, 1);
      if (toks[0] === "BEGIN") {
        this._explicitTx = true;
      } else if (toks[0] === "SAVEPOINT") {
        this._savepoints.push("");
      }
    }
    this._recomputeTxDepth();
  }

  _updateTxDepthAfterExec(sql) {
    for (const part of splitSqlStatements(sql)) {
      const toks = lexStmtHeadTokens(part, 5);
      if (toks.length === 0) continue;
      const kw = toks[0].toUpperCase();
      if (kw === "BEGIN") {
        this._explicitTx = true;
      } else if (kw === "SAVEPOINT") {
        this._savepoints.push((toks[1] || "").toLowerCase());
      } else if (kw === "RELEASE") {
        const name =
          toks.length >= 3 && toks[1].toUpperCase() === "SAVEPOINT"
            ? toks[2].toLowerCase()
            : (toks[1] || "").toLowerCase();
        const pos = this._savepoints.lastIndexOf(name);
        if (pos >= 0) {
          this._savepoints.length = pos;
        } else if (this._savepoints.length > 0) {
          this._savepoints.pop();
        }
      } else if (kw === "COMMIT" || kw === "END") {
        this._explicitTx = false;
        this._savepoints.length = 0;
      } else if (kw === "ROLLBACK") {
        let idx = 1;
        if (idx < toks.length && toks[idx].toUpperCase() === "TRANSACTION") idx++;
        if (idx < toks.length && toks[idx].toUpperCase() === "TO") {
          idx++;
          if (idx < toks.length && toks[idx].toUpperCase() === "SAVEPOINT") idx++;
          if (idx < toks.length) {
            const target = toks[idx].toLowerCase();
            const pos = this._savepoints.lastIndexOf(target);
            if (pos >= 0) this._savepoints.length = pos + 1;
          }
          continue;
        }
        this._explicitTx = false;
        this._savepoints.length = 0;
      }
    }
    this._recomputeTxDepth();
    this._syncLocalTxState();
  }

  exec(sql) {
    this._ensureOpen();
    const s = String(sql);
    if (this.isRemote && this.readonly && !isReadonlySql(s)) {
      throw new SqliteError("attempt to write a readonly database", "SQLITE_READONLY", 8);
    }
    if (this._verbose) this._verbose(s);

    if (this.isRemote) {
      try {
        this._rpc({ op: "query", sql: s, params: null, safeIntegers: false });
      } catch (err) {
        if (this._isOpen) this._markTxIfFailedMultiStmt(s);
        throw err;
      }
    } else {
      try {
        this._local.exec(s);
      } finally {
        this._syncLocalTxState();
      }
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
        db._syncLocalTxState();
        const depth = db._txDepth;
        const baseSpLen = db._savepoints.length;
        const spName = `_rs_tx_${depth}`;
        if (depth === 0) {
          db.exec(beginSql);
        } else {
          db.exec(`SAVEPOINT ${spName}`);
        }
        try {
          const result = fn.apply(this, args);
          if (result && typeof result.then === "function") {
            throw new TypeError("Transaction function cannot return a promise");
          }
          if (depth === 0) {
            db.exec("COMMIT");
          } else {
            db.exec(`RELEASE SAVEPOINT ${spName}`);
          }
          return result;
        } catch (err) {
          try {
            if (depth === 0) {
              db.exec("ROLLBACK");
            } else {
              db.exec(`ROLLBACK TO SAVEPOINT ${spName}; RELEASE SAVEPOINT ${spName}`);
            }
          } catch (_) {
            if (depth === 0) {
              db._explicitTx = false;
              db._savepoints.length = 0;
            } else if (db._savepoints.length > baseSpLen) {
              db._savepoints.length = baseSpLen;
            }
            db._recomputeTxDepth();
            db._syncLocalTxState();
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
      this._openGeneration++;
      this._local.close();
      this._local = null;
    }
    this._txDepth = 0;
    this._explicitTx = false;
    this._savepoints = [];
    return this;
  }

  [Symbol.dispose]() {
    this.close();
  }

  [util.inspect.custom]() {
    const safeName = this.isRemote ? redactDsn(this.name) : this.name;
    return `RustSQLDatabase { name: ${JSON.stringify(safeName)}, remote: ${this.isRemote}, open: ${this._isOpen}, inTransaction: ${this.inTransaction} }`;
  }
}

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

export class DatabaseSync extends BaseDatabase {
  open() {
    this._openInternal();
  }
}

export async function backup(sourceDb, destinationFile, options = {}) {
  const res = await sourceDb.backup(destinationFile, options);
  return res.totalPages;
}

export const constants = (() => {
  try {
    return loadNodeSqlite().constants || {};
  } catch (_) {
    return {};
  }
})();

export default Database;
