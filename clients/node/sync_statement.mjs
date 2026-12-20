import { SqliteError, isPlainObject } from "./wire.mjs";
import {
  defineProp,
  expandSqlForDebug,
  formatRows,
  inferPrimaryTable,
  isReaderSql,
  isReadonlySql,
  normalizeBindArgs,
  normalizeCell,
  normalizeLocalBindVal,
  replacePlaceholdersWithNull,
} from "./sql_utils.mjs";

// ---------------------------------------------------------------------------
// Statement / StatementSync (covers 100% of better-sqlite3 & node:sqlite)
// ---------------------------------------------------------------------------
export class Statement {
  constructor(db, sql, localNativeStmt = null) {
    this.database = db;
    this._openGeneration = db._openGeneration;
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
      if (typeof this._localStmt.setReadBigInts === "function") {
        this._localStmt.setReadBigInts(Boolean(this._safeIntegers));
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

  _ensureValid() {
    this.database._ensureOpen();
    if (this._openGeneration !== this.database._openGeneration) {
      throw new SqliteError(
        "The database connection was reopened; this statement is no longer valid",
        "SQLITE_MISUSE",
        21
      );
    }
  }

  _execRemote(callArgs, rawPositional = false) {
    this._ensureValid();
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
    this._ensureValid();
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
        defineProp(cleaned, k, normalizeLocalBindVal(v));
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
    if (this.busy) {
      throw new TypeError("This statement is busy executing a query");
    }
    if (this.database.isRemote) {
      const res = this._execRemote(args);
      return formatRows(res.columns, res.rows, this._mode, inferPrimaryTable(this.source));
    }
    const rows = this._localStmt.all(...this._prepareLocalArgs(args));
    return rows.map((r) => this._formatLocalRow(r));
  }

  get(...args) {
    if (this.busy) {
      throw new TypeError("This statement is busy executing a query");
    }
    if (this.database.isRemote) {
      const res = this._execRemote(args);
      if (res.rows.length === 0) return undefined;
      return formatRows(res.columns, [res.rows[0]], this._mode, inferPrimaryTable(this.source))[0];
    }
    const row = this._localStmt.get(...this._prepareLocalArgs(args));
    return this._formatLocalRow(row);
  }

  run(...args) {
    if (this.busy) {
      throw new TypeError("This statement is busy executing a query");
    }
    if (this.database.isRemote) {
      const res = this._execRemote(args);
      return { changes: res.changes, lastInsertRowid: res.lastInsertRowid };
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
        const res = this._execRemote(args);
        const rows = formatRows(res.columns, res.rows, this._mode, inferPrimaryTable(this.source));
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
    if (this.busy) {
      throw new TypeError("This statement is busy executing a query");
    }
    if (this.database.isRemote) {
      const res = this._execRemote(values, true);
      return formatRows(res.columns, res.rows, this._mode, inferPrimaryTable(this.source));
    }
    const rows = this._localStmt.all(...this._prepareLocalArgs(values, true));
    return rows.map((r) => this._formatLocalRow(r));
  }

  _getTagged(values) {
    if (this.busy) {
      throw new TypeError("This statement is busy executing a query");
    }
    if (this.database.isRemote) {
      const res = this._execRemote(values, true);
      if (res.rows.length === 0) return undefined;
      return formatRows(res.columns, [res.rows[0]], this._mode, inferPrimaryTable(this.source))[0];
    }
    const row = this._localStmt.get(...this._prepareLocalArgs(values, true));
    return this._formatLocalRow(row);
  }

  _runTagged(values) {
    if (this.busy) {
      throw new TypeError("This statement is busy executing a query");
    }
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
        const res = this._execRemote(values, true);
        const rows = formatRows(res.columns, res.rows, this._mode, inferPrimaryTable(this.source));
        for (const r of rows) yield r;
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
    this._ensureValid();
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
      const clean = replacePlaceholdersWithNull(this.source.trim().replace(/;+$/, ""));
      try {
        const probe = this.database._rpc({
          op: "query",
          sql: `SELECT * FROM (${clean}\n) LIMIT 0`,
          params: null,
          safeIntegers: false,
        });
        this._columnsCache = probe.columns;
      } catch (_) {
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

export class SQLTagStore {
  constructor(db, maxSize = 1000) {
    this._db = db;
    this._capacity = Math.max(1, Number(maxSize) || 1000);
    this._cache = new Map();
    this._dbGeneration = db._openGeneration;
  }

  get db() { return this._db; }
  get size() { return this._cache.size; }
  get capacity() { return this._capacity; }

  clear() {
    this._cache.clear();
  }

  _getStmt(sql) {
    this._db._ensureOpen();
    if (this._dbGeneration !== this._db._openGeneration) {
      this._cache.clear();
      this._dbGeneration = this._db._openGeneration;
    }
    let stmt = this._cache.get(sql);
    if (stmt) {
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
