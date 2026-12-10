import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import Database, {
  DatabaseSync,
  RustSqlClient,
  SqliteError,
  Statement,
  StatementSync,
  backup,
  constants,
} from "./index.mjs";

const dsn = process.env.RUSTSQL_TEST_DSN;

/**
 * Exhaustive drop-in suite exercising EVERY `better-sqlite3` AND `node:sqlite` API
 * against the EXACT same function for BOTH local SQLite and remote `rustsql://`.
 */
async function runExhaustiveSuite(location, expectRemote) {
  const loggedSql = [];

  // 1. Callable WITHOUT `new` (better-sqlite3 style) + verbose hook + static SqliteError
  const db = Database(location, {
    verbose: (s) => loggedSql.push(s),
    timeout: 5000,
  });
  assert.equal(Database.SqliteError, SqliteError);
  assert.equal(Statement, StatementSync);
  assert.equal(db.isRemote, expectRemote);
  assert.equal(db.open, true);
  assert.equal(db.isOpen, true);
  assert.equal(db.memory, !expectRemote);
  assert.equal(db.readonly, false);
  assert.equal(db.inTransaction, false);
  assert.equal(db.isTransaction, false);
  assert.ok(db.limits.column >= 100);
  if (expectRemote) {
    assert.ok(db.location().startsWith("rustsql://"));
  } else {
    assert.equal(db.location(), null); // :memory:
  }

  db.enableDefensive(true);
  db.unsafeMode(false);
  db.pragma("journal_mode = WAL");
  const fk = db.pragma("foreign_keys", { simple: true });
  assert.equal(fk, 1);

  db.exec(`CREATE TABLE IF NOT EXISTS full_orders (
    id INTEGER PRIMARY KEY,
    channel TEXT,
    amount REAL,
    big_id INTEGER,
    note TEXT
  )`);
  assert.ok(loggedSql.length > 0);

  // 2. Transactions: default, immediate, nested savepoints, auto-rollback
  const insertBatch = db.transaction((items) => {
    assert.equal(db.inTransaction, true);
    assert.equal(db.isTransaction, true);
    const ins = db.prepare(
      "INSERT INTO full_orders (id, channel, amount, big_id, note) VALUES (?, ?, ?, ?, ?)"
    );
    assert.equal(ins.database, db);
    assert.equal(ins.reader, false);
    assert.equal(ins.readonly, false);

    for (const item of items) {
      const r = ins.run(item.id, item.channel, item.amount, item.bigId, item.note);
      assert.equal(r.changes, 1);
    }

    // Nested transaction (savepoint) that rolls back without hurting outer tx
    try {
      db.transaction(() => {
        ins.run(8888, "web", 1.0, 1n, "nested_rb");
        throw new Error("nested_boom");
      })();
    } catch (e) {
      assert.equal(e.message, "nested_boom");
    }
  });

  const batch = [];
  const bigSnowflake = 9007199254740995n; // > Number.MAX_SAFE_INTEGER!
  for (let i = 1; i <= 90; i++) {
    batch.push({
      id: i,
      channel: i % 3 === 0 ? "web" : i % 3 === 1 ? "ios" : "android",
      amount: i * 10.5,
      bigId: bigSnowflake + BigInt(i),
      note: i % 10 === 0 ? null : `order-${i}`,
    });
  }
  insertBatch.immediate(batch);
  assert.equal(db.inTransaction, false);
  assert.equal(db.prepare("SELECT * FROM full_orders WHERE id = ?").get(8888), undefined);

  // 3. Statement metadata: columns() BEFORE execution, source/sourceSQL, expandedSQL, reader/readonly, busy
  const selStmt = db.prepare(
    "SELECT id, channel, amount FROM full_orders WHERE id = ? ORDER BY id"
  );
  assert.equal(selStmt.source, selStmt.sourceSQL);
  assert.equal(selStmt.reader, true);
  assert.equal(selStmt.readonly, true);
  const colsBefore = selStmt.columns();
  assert.deepEqual(
    colsBefore.map((c) => c.name),
    ["id", "channel", "amount"]
  );

  // 4. bind() permanent binding + expandedSQL
  const boundStmt = db
    .prepare("SELECT id, channel FROM full_orders WHERE id = ?")
    .bind(2);
  assert.deepEqual(boundStmt.get(), { id: 2, channel: "android" });
  assert.throws(() => boundStmt.bind(3), TypeError);
  assert.ok(boundStmt.expandedSQL.includes("2"));

  // 5. pluck(), raw() / setReturnArrays(), expand()
  assert.equal(db.prepare("SELECT COUNT(*) FROM full_orders").pluck().get(), 90);
  assert.deepEqual(
    db.prepare("SELECT id, channel FROM full_orders WHERE id = ?").setReturnArrays(true).all([1]),
    [[1, "ios"]]
  );
  const expanded = db
    .prepare("SELECT id, channel FROM full_orders WHERE id = ?")
    .expand(true)
    .get(1);
  assert.deepEqual(expanded, { full_orders: { id: 1, channel: "ios" } });

  // 6. iterate() + busy state check
  const iterStmt = db.prepare("SELECT id FROM full_orders WHERE id <= 3 ORDER BY id");
  assert.equal(iterStmt.busy, false);
  const iter = iterStmt.iterate();
  const first = iter.next();
  assert.equal(iterStmt.busy, true);
  assert.deepEqual(first.value, { id: 1 });
  const rest = [...iter];
  assert.equal(iterStmt.busy, false);
  assert.deepEqual(rest, [{ id: 2 }, { id: 3 }]);

  // 7. safeIntegers / setReadBigInts / defaultSafeIntegers (64-bit precision > 2^53!)
  const bigRow = db
    .prepare("SELECT id, big_id FROM full_orders WHERE id = ?")
    .safeIntegers(true)
    .get(1);
  assert.equal(typeof bigRow.id, "bigint");
  assert.equal(bigRow.big_id, bigSnowflake + 1n);

  db.defaultSafeIntegers(true);
  const bigRow2 = db.prepare("SELECT id, big_id FROM full_orders WHERE id = ?").get(2);
  assert.equal(bigRow2.big_id, bigSnowflake + 2n);
  db.defaultSafeIntegers(false);

  // 8. Named parameters: allowBareNamedParameters & allowUnknownNamedParameters
  const namedStmt = db
    .prepare("SELECT id, note FROM full_orders WHERE id = :id")
    .setAllowUnknownNamedParameters(true);
  assert.deepEqual(namedStmt.get({ id: 10, unusedExtra: "ignored" }), { id: 10, note: null });

  const strictBareStmt = db
    .prepare("SELECT id FROM full_orders WHERE id = :id")
    .setAllowBareNamedParameters(false);
  assert.throws(() => strictBareStmt.get({ id: 10 }));
  assert.deepEqual(strictBareStmt.get({ ":id": 10 }), { id: 10 });

  // 9. createTagStore() (node:sqlite SQL tagged template API)
  const sql = db.createTagStore(16);
  assert.equal(sql.db, db);
  assert.equal(sql.capacity, 16);
  const tagOne = sql.get`SELECT id, channel FROM full_orders WHERE id = ${3}`;
  assert.deepEqual(tagOne, { id: 3, channel: "web" });
  const tagAgg = sql.all`SELECT channel, COUNT(*) AS cnt FROM full_orders GROUP BY channel ORDER BY channel`;
  assert.deepEqual(tagAgg, [
    { channel: "android", cnt: 30 },
    { channel: "ios", cnt: 30 },
    { channel: "web", cnt: 30 },
  ]);
  assert.equal(sql.size, 2);
  sql.clear();
  assert.equal(sql.size, 0);

  // 10. serialize() & backup() & top-level backup() — works BOTH locally AND remotely!
  const serialized = db.serialize();
  assert.ok(Buffer.isBuffer(serialized));
  assert.equal(serialized.subarray(0, 16).toString("utf8"), "SQLite format 3\0");

  const tmpBackup = path.join(os.tmpdir(), `rustsql_test_backup_${expectRemote ? "remote" : "local"}_${process.pid}.db`);
  try {
    let progressCalled = false;
    const meta = await db.backup(tmpBackup, {
      progress: (p) => {
        progressCalled = true;
        return p.remainingPages;
      },
    });
    assert.ok(meta.totalPages >= 1);
    assert.equal(meta.remainingPages, 0);
    if (expectRemote) assert.equal(progressCalled, true);

    // Open the backed-up file with local SQLite and verify exact 90 rows!
    const verifyDb = new Database(tmpBackup, { readonly: true });
    assert.equal(verifyDb.prepare("SELECT COUNT(*) FROM full_orders").pluck().get(), 90);
    verifyDb.close();

    // Also test top-level node:sqlite `backup(sourceDb, dest)`
    const pages = await backup(db, tmpBackup);
    assert.ok(pages >= 1);
  } finally {
    try { fs.unlinkSync(tmpBackup); } catch (_) {}
  }

  // 11. Local-only in-process SQLite hooks vs explicit remote SqliteError
  if (!expectRemote) {
    db.function("double_it", (x) => x * 2);
    assert.equal(db.prepare("SELECT double_it(21)").pluck().get(), 42);
    db.aggregate("sum_plus_ten", {
      start: 10,
      step: (acc, v) => acc + v,
    });
    assert.equal(db.prepare("SELECT sum_plus_ten(id) FROM full_orders WHERE id <= 3").pluck().get(), 16);
  } else {
    assert.throws(() => db.function("double_it", (x) => x * 2), SqliteError);
    assert.throws(() => db.aggregate("my_agg", { start: 0, step: (a, b) => a + b }), SqliteError);
    assert.throws(() => db.loadExtension("./foo.so"), SqliteError);
    assert.throws(() => db.createSession(), SqliteError);
    assert.throws(() => db.setAuthorizer(() => 0), SqliteError);
  }

  // 12. DatabaseSync deferred open + reopen + Symbol.dispose
  const ds = new DatabaseSync(location, { open: false });
  assert.equal(ds.isOpen, false);
  ds.open();
  assert.equal(ds.isOpen, true);
  assert.equal(ds.prepare("SELECT 1 + 1").pluck().get(), 2);
  ds[Symbol.dispose]();
  assert.equal(ds.isOpen, false);
  ds.open(); // reopen after close!
  assert.equal(ds.isOpen, true);
  ds.close();

  db.close();
  assert.equal(db.open, false);
  assert.equal(db.isOpen, false);
}

// Check constants export
assert.equal(typeof constants, "object");

// 1. Local SQLite mode
await runExhaustiveSuite(":memory:", false);

// Local-mode Round 2 regressions (NODE2-02, NODE2-05, NODE2-06)
{
  const arrDb = new Database(":memory:", { returnArrays: true });
  arrDb.exec("CREATE TABLE arr_t (id INTEGER, v TEXT); INSERT INTO arr_t VALUES (1, 'ok');");
  assert.deepEqual(arrDb.prepare("SELECT id, v FROM arr_t").raw(false).get(), { id: 1, v: "ok" });
  assert.deepEqual(arrDb.prepare("SELECT id, v FROM arr_t").expand(true).get(), { arr_t: { id: 1, v: "ok" } });
  // NODE2-02: local JOIN with duplicate column names must preserve both columns in raw() and expand()
  arrDb.exec("CREATE TABLE arr_t2 (id INTEGER, v TEXT); INSERT INTO arr_t2 VALUES (1, 'right');");
  assert.deepEqual(
    arrDb.prepare("SELECT arr_t.id, arr_t.v, arr_t2.id, arr_t2.v FROM arr_t JOIN arr_t2 ON arr_t.id = arr_t2.id").raw(true).get(),
    [1, "ok", 1, "right"]
  );
  assert.deepEqual(
    arrDb.prepare("SELECT arr_t.id, arr_t.v, arr_t2.id, arr_t2.v FROM arr_t JOIN arr_t2 ON arr_t.id = arr_t2.id").expand(true).get(),
    { arr_t: { id: 1, v: "ok" }, arr_t2: { id: 1, v: "right" } }
  );
  // NODE2-05: local BLOB returns Buffer, boolean & DataView bind uniformly
  const dv = new DataView(new Uint8Array([0xca, 0xfe]).buffer);
  const locTyped = arrDb.prepare("SELECT ? AS b, ? AS d").raw(false).get(true, dv);
  assert.equal(locTyped.b, 1);
  assert.ok(Buffer.isBuffer(locTyped.d) && locTyped.d.equals(Buffer.from([0xca, 0xfe])));
  // NODE2-06: __proto__ column name creates own data property without mutating prototype
  const protoRow = arrDb.prepare('SELECT 42 AS "__proto__"').raw(false).get();
  assert.equal(Object.prototype.hasOwnProperty.call(protoRow, "__proto__"), true);
  assert.equal(protoRow["__proto__"], 42);
  // NODE2-05: pragma() works cleanly even with returnArrays: true and safeIntegers: true
  arrDb.defaultSafeIntegers(true);
  assert.equal(typeof arrDb.pragma("foreign_keys", { simple: true }), "number");
  arrDb.close();
}

console.log("Exhaustive Node.js suite (local SQLite) PASSED!");

if (!dsn) {
  console.log("RUSTSQL_TEST_DSN not set, skipping remote tests");
  process.exit(0);
}

// 2. Remote RustSQL mode (exact same suite!)
await runExhaustiveSuite(dsn, true);
console.log("Exhaustive Node.js suite (remote rustsql://) PASSED!");

// 3. Async RustSqlClient smoke check + concurrent Promise.all serialization (NODE-01) + serialize()
const client = await RustSqlClient.connect(dsn);
await client.ping();
const res = await client.query(
  "SELECT channel, COUNT(*) AS cnt FROM full_orders GROUP BY channel ORDER BY channel",
  null,
  "olap"
);
assert.equal(res.engine, "OLAP");
assert.deepEqual(res.rows, [
  ["android", 30],
  ["ios", 30],
  ["web", 30],
]);

// Concurrent Promise.all on single RustSqlClient must never interleave responses (NODE-01)
const concurrent = await Promise.all(
  Array.from({ length: 10 }, (_, idx) => client.query("SELECT ?", [idx + 100]))
);
for (let i = 0; i < 10; i++) {
  assert.deepEqual(concurrent[i].rows, [[i + 100]]);
}
const asyncImg = await client.serialize();
assert.ok(Buffer.isBuffer(asyncImg));
assert.equal(asyncImg.subarray(0, 16).toString("utf8"), "SQLite format 3\0");
await client.close();

// 4. Regression checks: nested tx rollback preserves outer inTransaction (NODE-02),
//    rejects async tx fn, remote BLOB is Buffer, unknown tls rejected, local returnArrays + expand
await assert.rejects(() => RustSqlClient.connect("rustsql://127.0.0.1:1/default?tls=bogus"));
await assert.rejects(() => RustSqlClient.connect("rustsql://127.0.0.1:1/default?timeout_ms=0"));
const regDb = new Database(dsn);
const blobRow = regDb.prepare("SELECT X'DEADBEEF' AS b").get();
assert.ok(Buffer.isBuffer(blobRow.b), "remote BLOB must be Buffer, not plain Uint8Array");
assert.throws(
  () => regDb.transaction(async () => {})(),
  TypeError,
  "async transaction function must be rejected"
);
const outerTx = regDb.transaction(() => {
  try {
    regDb.transaction(() => {
      throw new Error("inner_fail");
    })();
  } catch (_) {}
  assert.equal(regDb.inTransaction, true, "outer tx must remain active after nested savepoint rollback");
});
outerTx();
assert.equal(regDb.inTransaction, false);
regDb.close();

// 5. Round 2 remote regressions (NODE2-03..NODE2-07)
if (dsn) {
  await assert.rejects(() => RustSqlClient.connect("rustsql:///default"));
  await assert.rejects(() => RustSqlClient.connect("rustsql://127.0.0.1:0/default"));
  await assert.rejects(() => RustSqlClient.connect("rustsql://127.0.0.1:6330/default?ca_pem="));
  const c2 = await RustSqlClient.connect(dsn);
  await assert.rejects(() => c2.query("SELECT ?", new Date()), /plain Object|Array/);
  await c2.close();

  // NODE2-03: readonly + enableForeignKeyConstraints: false must open cleanly, reject writes/multi-stmt/CTE writes
  const roDb = new Database(dsn, { readonly: true, enableForeignKeyConstraints: false });
  assert.equal(roDb.prepare("SELECT 1").pluck().get(), 1);
  assert.throws(() => roDb.prepare("SELECT 1; SELECT 2"), SqliteError);
  assert.throws(() => roDb.pragma("foreign_keys; DROP TABLE full_orders"), SqliteError);
  assert.throws(() => roDb.exec("WITH x AS (SELECT 1) INSERT INTO full_orders (id) VALUES (7777)"), SqliteError);
  assert.throws(() => roDb.exec("PRAGMA query_only(OFF)"), SqliteError);
  roDb.close();

  // NODE2-06: named prefix separation, Statement busy guard, tx depth via Statement
  const r2Db = new Database(dsn);
  assert.throws(() => r2Db.prepare("SELECT :a").get({ "@a": 1 }), SqliteError);
  const busyStmt = r2Db.prepare("SELECT id FROM full_orders WHERE id <= 2 ORDER BY id");
  const it = busyStmt.iterate();
  it.next();
  assert.throws(() => busyStmt.bind(1), TypeError);
  assert.throws(() => busyStmt.iterate().next(), TypeError);
  it.return();
  r2Db.prepare("BEGIN").run();
  assert.equal(r2Db.inTransaction, true);
  r2Db.prepare("ROLLBACK").run();
  assert.equal(r2Db.inTransaction, false);
  r2Db.close();
}

console.log(`Async RustSqlClient PASSED! OLAP=${JSON.stringify(res.rows)} (${res.elapsedUs} us)`);
