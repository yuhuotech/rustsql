import assert from "node:assert/strict";
import { RustSqlClient } from "./index.mjs";

const dsn = process.env.RUSTSQL_TEST_DSN;
if (!dsn) {
  console.log("RUSTSQL_TEST_DSN not set, skipping");
  process.exit(0);
}

const client = await RustSqlClient.connect(dsn);
await client.ping();

await client.exec(`CREATE TABLE IF NOT EXISTS node_orders (
  id INTEGER PRIMARY KEY,
  channel TEXT,
  amount REAL,
  note TEXT
)`);

const stmt = await client.prepare(
  "INSERT INTO node_orders (id, channel, amount, note) VALUES (?, ?, ?, ?)"
);
await client.exec("BEGIN");
for (let i = 1; i <= 90; i++) {
  const ch = i % 3 === 0 ? "web" : i % 3 === 1 ? "ios" : "android";
  await stmt.execute([i, ch, i * 10.5, i % 10 === 0 ? null : `order-${i}`]);
}
await client.exec("COMMIT");
await stmt.close();

const res = await client.query(
  "SELECT channel, COUNT(*) AS cnt, ROUND(SUM(amount), 1) AS total FROM node_orders GROUP BY channel ORDER BY channel",
  null,
  "olap"
);
assert.equal(res.engine, "OLAP");
assert.equal(res.rows.length, 3);
assert.deepEqual(res.rows[0][0], "android");
assert.deepEqual(res.rows[0][1], 30);

// Verify NULL & named params
const nullCheck = await client.query(
  "SELECT id, note FROM node_orders WHERE id = :id",
  { id: 10 }
);
assert.deepEqual(nullCheck.rows, [[10, null]]);

await client.close();
console.log(`Node.js SDK passed! OLAP result=${JSON.stringify(res.rows)} (${res.elapsedUs} us)`);
