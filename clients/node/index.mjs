import {
  FLAG_MORE,
  MSG_AUTH_OK,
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
  MSG_USE_DB,
  FrameReader,
  RustSqlError,
  decodeError,
  dialSocket,
  hintByte,
  packParams,
  packStr,
  parseDsn,
  performAuthHandshake,
  readQueryResult,
  readStr,
  writeFrame,
} from "./wire.mjs";

export { RustSqlError };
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
      await writeFrame(this._client._socket, MSG_EXECUTE, 0, payload);
      return readQueryResult(this._client._reader);
    });
  }

  async close() {
    if (this._closed) return;
    this._closed = true;
    if (this._client._closed) return;
    return this._client._serialized(async () => {
      const p = Buffer.allocUnsafe(4);
      p.writeUInt32BE(this.stmtId, 0);
      await writeFrame(this._client._socket, MSG_CLOSE_STMT, 0, p);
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
    this._closed = false;
    this._queue = Promise.resolve();
  }

  static async connect(dsn) {
    const cfg = parseDsn(dsn, 10000);
    const socket = await dialSocket(cfg);
    const reader = new FrameReader(socket);

    const withHandshakeTimeout = (promise) => {
      let timer;
      return Promise.race([
        promise,
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            const err = new RustSqlError(`Authentication handshake timeout after ${cfg.timeoutMs}ms`);
            reader._failAll(err);
            reject(err);
          }, cfg.timeoutMs);
        }),
      ]).finally(() => clearTimeout(timer));
    };

    try {
      const { sessionId, database } = await withHandshakeTimeout(
        performAuthHandshake(socket, reader, cfg)
      );
      return new RustSqlClient(socket, reader, sessionId, database, cfg.defaultHint, cfg.timeoutMs);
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
    const exec = () => {
      if (this._closed) {
        return Promise.reject(new RustSqlError("Client is closed"));
      }
      return this._withTimeout(fn());
    };
    const run = this._queue.then(exec, exec);
    this._queue = run.catch(() => {});
    return run;
  }

  async ping() {
    return this._serialized(async () => {
      await writeFrame(this._socket, MSG_PING, 0, Buffer.alloc(0));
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
      await writeFrame(this._socket, MSG_USE_DB, 0, packStr(database));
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
      await writeFrame(this._socket, MSG_QUERY, 0, payload);
      return readQueryResult(this._reader);
    });
  }

  async exec(sql, params = null) {
    return this.query(sql, params);
  }

  async prepare(sql) {
    return this._serialized(async () => {
      await writeFrame(this._socket, MSG_PREPARE, 0, packStr(sql));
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
      await writeFrame(this._socket, MSG_DUMP_DB, 0, Buffer.alloc(0));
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

  async close() {
    if (this._closed) return;
    this._closed = true;
    this._reader._failAll(new RustSqlError("Client is closed"));
    this._socket.end();
    this._socket.destroy();
  }
}
