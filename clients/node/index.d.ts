export type SqlValue = null | number | bigint | string | Buffer;
export type EngineKind = "SQLITE" | "OLAP";
export type EngineHint = "auto" | "olap" | "sqlite";

export interface ColumnDef {
  name: string;
  declType: string;
}

export interface QueryResult {
  columns: ColumnDef[];
  rows: SqlValue[][];
  rowsAffected: number;
  lastInsertRowid: number;
  engine: EngineKind;
  elapsedUs: number;
}

export class RustSqlError extends Error {
  readonly code: number;
  readonly sqliteCode: number;
}

export class PreparedStatement {
  readonly stmtId: number;
  readonly paramCount: number;
  execute(params?: SqlValue[] | Record<string, SqlValue>, engine?: EngineHint): Promise<QueryResult>;
  close(): Promise<void>;
}

export class RustSqlClient {
  readonly sessionId: bigint;
  readonly database: string;
  static connect(dsn: string): Promise<RustSqlClient>;
  ping(): Promise<void>;
  query(sql: string, params?: SqlValue[] | Record<string, SqlValue>, engine?: EngineHint): Promise<QueryResult>;
  exec(sql: string, params?: SqlValue[] | Record<string, SqlValue>): Promise<QueryResult>;
  prepare(sql: string): Promise<PreparedStatement>;
  useDatabase(database: string): Promise<void>;
  close(): Promise<void>;
}
