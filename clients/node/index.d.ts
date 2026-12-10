export type SqlValue = null | number | bigint | string | Buffer;
export type SqlParam = SqlValue | undefined | boolean | Uint8Array | ArrayBufferView;
export type EngineKind = "SQLITE" | "OLAP";
export type EngineHint = "auto" | "olap" | "sqlite";

export interface ColumnDef {
  name: string;
  declType: string;
}

export interface QueryResult {
  columns: ColumnDef[];
  rows: SqlValue[][];
  rowsAffected: number | bigint;
  lastInsertRowid: number | bigint;
  engine: EngineKind;
  elapsedUs: number;
}

export class RustSqlError extends Error {
  readonly code: number;
  readonly sqliteCode: number;
  constructor(message: string, code?: number, sqliteCode?: number);
}

export class SqliteError extends Error {
  readonly code: string;
  readonly sqliteCode: number;
  constructor(message: string, code?: string, sqliteCode?: number);
}

export class PreparedStatement {
  readonly stmtId: number;
  readonly paramCount: number;
  execute(params?: SqlParam[] | Record<string, SqlParam>, engine?: EngineHint): Promise<QueryResult>;
  close(): Promise<void>;
}

export class RustSqlClient {
  readonly sessionId: bigint;
  readonly database: string;
  static connect(dsn: string): Promise<RustSqlClient>;
  ping(): Promise<void>;
  query(sql: string, params?: SqlParam[] | Record<string, SqlParam>, engine?: EngineHint): Promise<QueryResult>;
  exec(sql: string, params?: SqlParam[] | Record<string, SqlParam>): Promise<QueryResult>;
  prepare(sql: string): Promise<PreparedStatement>;
  useDatabase(database: string): Promise<void>;
  serialize(): Promise<Buffer>;
  close(): Promise<void>;
}

export interface RunResult {
  changes: number | bigint;
  lastInsertRowid: number | bigint;
}

export interface ColumnDefinition {
  name: string;
  column: string | null;
  table: string | null;
  database: string | null;
  type: string | null;
}

export interface DatabaseOptions {
  readonly?: boolean;
  readOnly?: boolean;
  open?: boolean;
  fileMustExist?: boolean;
  timeout?: number;
  verbose?: (sql: string) => void;
  safeIntegers?: boolean;
  readBigInts?: boolean;
  returnArrays?: boolean;
  allowBareNamedParameters?: boolean;
  allowUnknownNamedParameters?: boolean;
  enableForeignKeyConstraints?: boolean;
  defensive?: boolean;
  allowExtension?: boolean;
}

export interface PragmaOptions {
  simple?: boolean;
}

export interface BackupMetadata {
  totalPages: number;
  remainingPages: number;
}

export interface BackupOptions {
  progress?: (info: BackupMetadata) => number | void;
  rate?: number;
  source?: string;
  target?: string;
}

export interface SQLiteLimits {
  length: number;
  sqlLength: number;
  column: number;
  exprDepth: number;
  compoundSelect: number;
  vdbeOp: number;
  functionArg: number;
  attach: number;
  likePatternLength: number;
  variableNumber: number;
  triggerDepth: number;
}

export interface SQLTagStore {
  readonly db: Database | DatabaseSync;
  readonly size: number;
  readonly capacity: number;
  clear(): void;
  all<T = Record<string, SqlValue>>(strings: TemplateStringsArray, ...values: unknown[]): T[];
  get<T = Record<string, SqlValue>>(strings: TemplateStringsArray, ...values: unknown[]): T | undefined;
  run(strings: TemplateStringsArray, ...values: unknown[]): RunResult;
  iterate<T = Record<string, SqlValue>>(strings: TemplateStringsArray, ...values: unknown[]): IterableIterator<T>;
}

export class Statement {
  readonly database: Database | DatabaseSync;
  readonly source: string;
  readonly sourceSQL: string;
  readonly expandedSQL: string;
  readonly reader: boolean;
  readonly readonly: boolean;
  readonly busy: boolean;
  readonly lastEngine: EngineKind;
  readonly lastElapsedUs: number;

  pluck(toggleState?: boolean): this;
  expand(toggleState?: boolean): this;
  raw(toggleState?: boolean): this;
  bind(...params: unknown[]): this;
  safeIntegers(toggleState?: boolean): this;
  setAllowBareNamedParameters(enabled?: boolean): this;
  setAllowUnknownNamedParameters(enabled?: boolean): this;
  setReadBigInts(enabled?: boolean): this;
  setReturnArrays(enabled?: boolean): this;

  all<T = Record<string, SqlValue>>(...params: unknown[]): T[];
  get<T = Record<string, SqlValue>>(...params: unknown[]): T | undefined;
  run(...params: unknown[]): RunResult;
  iterate<T = Record<string, SqlValue>>(...params: unknown[]): IterableIterator<T>;
  columns(): ColumnDefinition[];
}

export { Statement as StatementSync };

export interface Transaction<F extends (...args: any[]) => any> {
  (...args: Parameters<F>): ReturnType<F>;
  default: (...args: Parameters<F>) => ReturnType<F>;
  deferred: (...args: Parameters<F>) => ReturnType<F>;
  immediate: (...args: Parameters<F>) => ReturnType<F>;
  exclusive: (...args: Parameters<F>) => ReturnType<F>;
}

interface BaseDatabaseMethods {
  readonly name: string;
  readonly isRemote: boolean;
  readonly memory: boolean;
  readonly readonly: boolean;
  readonly isOpen: boolean;
  readonly inTransaction: boolean;
  readonly isTransaction: boolean;
  readonly sessionId?: bigint;
  readonly database?: string;
  readonly limits: SQLiteLimits;

  location(dbName?: string): string | null;
  prepare(sql: string): Statement;
  exec(sql: string): this;
  pragma(source: string, options?: PragmaOptions): any;
  transaction<F extends (...args: any[]) => any>(fn: F): Transaction<F>;
  defaultSafeIntegers(toggleState?: boolean): this;
  unsafeMode(unsafe?: boolean): this;
  createTagStore(maxSize?: number): SQLTagStore;
  serialize(options?: { attached?: string }): Buffer;
  backup(destinationFile: string, options?: BackupOptions): Promise<BackupMetadata>;
  enableDefensive(active?: boolean): this;
  enableLoadExtension(allow?: boolean): this;
  loadExtension(path: string, entryPoint?: string): this;
  function(name: string, cb: (...params: unknown[]) => unknown): this;
  function(name: string, options: Record<string, unknown>, cb: (...params: unknown[]) => unknown): this;
  aggregate(name: string, options: Record<string, unknown>): this;
  table(name: string, options: Record<string, unknown>): this;
  createSession(options?: Record<string, unknown>): unknown;
  applyChangeset(changeset: Uint8Array, options?: Record<string, unknown>): boolean;
  setAuthorizer(cb: ((...args: unknown[]) => number) | null): void;
  close(): this;
  [Symbol.dispose](): void;
}

/**
 * Complete `better-sqlite3` drop-in Database (callable with or without `new`).
 */
export interface Database extends BaseDatabaseMethods {
  readonly open: boolean;
}

export interface DatabaseConstructor {
  new (location?: string, options?: DatabaseOptions): Database;
  (location?: string, options?: DatabaseOptions): Database;
  SqliteError: typeof SqliteError;
}

export const Database: DatabaseConstructor;

/**
 * Complete Node.js built-in `node:sqlite` (`DatabaseSync`) drop-in class.
 */
export class DatabaseSync implements BaseDatabaseMethods {
  readonly name: string;
  readonly isRemote: boolean;
  readonly memory: boolean;
  readonly readonly: boolean;
  readonly isOpen: boolean;
  readonly inTransaction: boolean;
  readonly isTransaction: boolean;
  readonly sessionId?: bigint;
  readonly database?: string;
  readonly limits: SQLiteLimits;

  constructor(location?: string, options?: DatabaseOptions);
  open(): void;
  location(dbName?: string): string | null;
  prepare(sql: string): Statement;
  exec(sql: string): this;
  pragma(source: string, options?: PragmaOptions): any;
  transaction<F extends (...args: any[]) => any>(fn: F): Transaction<F>;
  defaultSafeIntegers(toggleState?: boolean): this;
  unsafeMode(unsafe?: boolean): this;
  createTagStore(maxSize?: number): SQLTagStore;
  serialize(options?: { attached?: string }): Buffer;
  backup(destinationFile: string, options?: BackupOptions): Promise<BackupMetadata>;
  enableDefensive(active?: boolean): this;
  enableLoadExtension(allow?: boolean): this;
  loadExtension(path: string, entryPoint?: string): this;
  function(name: string, cb: (...params: unknown[]) => unknown): this;
  function(name: string, options: Record<string, unknown>, cb: (...params: unknown[]) => unknown): this;
  aggregate(name: string, options: Record<string, unknown>): this;
  table(name: string, options: Record<string, unknown>): this;
  createSession(options?: Record<string, unknown>): unknown;
  applyChangeset(changeset: Uint8Array, options?: Record<string, unknown>): boolean;
  setAuthorizer(cb: ((...args: unknown[]) => number) | null): void;
  close(): this;
  [Symbol.dispose](): void;
}

export function backup(
  sourceDb: Database | DatabaseSync,
  destinationFile: string,
  options?: BackupOptions
): Promise<number>;

export const constants: Record<string, number>;

export default Database;
