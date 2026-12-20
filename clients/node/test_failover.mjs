import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { Worker } from "node:worker_threads";
import { RustSqlClient } from "./index.mjs";
import {
  MSG_AUTH_CHALLENGE,
  MSG_AUTH_OK,
  MSG_ERROR,
  MSG_PONG,
  FrameReader,
  packStr,
  writeFrame,
} from "./wire.mjs";

function listenOnFreePort(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      resolve(server.address().port);
    });
  });
}

function createHealthyMockServer() {
  let accepts = 0;
  const server = net.createServer((socket) => {
    accepts++;
    const reader = new FrameReader(socket);
    (async () => {
      try {
        await reader.readFrame(); // AuthHello
        const challenge = Buffer.alloc(36);
        challenge.fill(0x11, 0, 32);
        await writeFrame(socket, MSG_AUTH_CHALLENGE, 0, challenge);
        await reader.readFrame(); // AuthResponse
        const okHdr = Buffer.alloc(8);
        okHdr.writeBigUInt64BE(42n, 0);
        await writeFrame(socket, MSG_AUTH_OK, 0, Buffer.concat([okHdr, packStr("default")]));
        while (true) {
          await reader.readFrame();
          await writeFrame(socket, MSG_PONG, 0, Buffer.alloc(0));
        }
      } catch (_) {
        socket.destroy();
      }
    })();
  });
  return { server, getAccepts: () => accepts };
}

test("Node async and sync clients fail over when endpoint 1 drops during auth handshake", async () => {
  // Endpoint 1 accepts TCP then immediately closes before sending AuthChallenge.
  const brokenSrv = net.createServer((socket) => {
    socket.destroy();
  });
  const healthy = createHealthyMockServer();

  const p1 = await listenOnFreePort(brokenSrv);
  const p2 = await listenOnFreePort(healthy.server);
  const dsn = `rustsql://root:root@127.0.0.1:${p1},127.0.0.1:${p2}/default?timeout_ms=1000`;

  try {
    const client = await RustSqlClient.connect(dsn);
    assert.equal(client.sessionId, 42n);
    assert.equal(client.database, "default");
    await client.close();

    // Run sync Database (which blocks its calling thread via Atomics.wait) in a Worker so
    // the mock TCP servers on the main event loop remain responsive.
    await new Promise((resolve, reject) => {
      const workerUrl = new URL("./index.mjs", import.meta.url).href;
      const w = new Worker(
        `import(${JSON.stringify(workerUrl)}).then(({ Database }) => {
           const db = new Database(${JSON.stringify(dsn)});
           db.close();
         }).catch((e) => { console.error(e); process.exit(1); });`,
        { eval: true }
      );
      w.once("error", reject);
      w.once("exit", (code) => {
        if (code === 0) resolve();
        else reject(new Error(`sync Database failover worker exited with code ${code}`));
      });
    });
    assert.equal(healthy.getAccepts(), 2);
  } finally {
    brokenSrv.close();
    healthy.server.close();
  }
});

test("Node client fails fast on server Auth error (1004) without dialing endpoint 2", async () => {
  const authRejectSrv = net.createServer((socket) => {
    const reader = new FrameReader(socket);
    (async () => {
      try {
        await reader.readFrame(); // AuthHello
        const hdr = Buffer.alloc(8);
        hdr.writeUInt32BE(1004, 0);
        hdr.writeInt32BE(0, 4);
        await writeFrame(socket, MSG_ERROR, 0, Buffer.concat([hdr, packStr("bad password")]));
      } catch (_) {
      } finally {
        socket.destroy();
      }
    })();
  });
  const healthy = createHealthyMockServer();

  const p1 = await listenOnFreePort(authRejectSrv);
  const p2 = await listenOnFreePort(healthy.server);
  const dsn = `rustsql://root:wrong@127.0.0.1:${p1},127.0.0.1:${p2}/default?timeout_ms=1000`;

  try {
    await assert.rejects(
      () => RustSqlClient.connect(dsn),
      (err) => err && err.code === 1004
    );
    assert.equal(healthy.getAccepts(), 0, "must not dial endpoint 2 after Auth error 1004");
  } finally {
    authRejectSrv.close();
    healthy.server.close();
  }
});

test("Node parseDsn ignores ca_pem when tls=off, location() redacts multi-host password, and Statement checks openGeneration", async () => {
  const { DatabaseSync } = await import("./index.mjs");
  const { parseDsn } = await import("./wire.mjs");

  // 1. Explicit tls=off must ignore ca_pem without attempting to read the file.
  const cfgOff = parseDsn("rustsql://root:pw@127.0.0.1:6330/default?tls=off&ca_pem=/nonexistent/ca.pem");
  assert.equal(cfgOff.useTls, false);
  assert.equal(cfgOff.ca, undefined);

  // 2. Multi-host Database.location() must redact password instead of falling back to raw DSN.
  const healthy = createHealthyMockServer();
  const p = await listenOnFreePort(healthy.server);
  const dsn = `rustsql://root:s3cr3tPass@127.0.0.1:${p},127.0.0.1:${p}/default?timeout_ms=1000`;
  try {
    const loc = await new Promise((resolve, reject) => {
      const workerUrl = new URL("./index.mjs", import.meta.url).href;
      const w = new Worker(
        `import { parentPort } from "node:worker_threads";
         import(${JSON.stringify(workerUrl)}).then(({ Database }) => {
           const db = new Database(${JSON.stringify(dsn)});
           const loc = db.location();
           db.close();
           parentPort.postMessage(loc);
         }).catch((e) => { console.error(e); process.exit(1); });`,
        { eval: true }
      );
      let result = null;
      w.on("message", (m) => { result = m; });
      w.once("error", reject);
      w.once("exit", (code) => {
        if (code === 0) resolve(result);
        else reject(new Error(`worker exited with code ${code}`));
      });
    });
    assert.equal(typeof loc, "string");
    assert.ok(!loc.includes("s3cr3tPass"), `location() leaked multi-host password: ${loc}`);
  } finally {
    healthy.server.close();
  }

  // 3. Statement bound to an old openGeneration must fail after close() + reopen().
  const db = new DatabaseSync(":memory:");
  db.exec("CREATE TABLE t (x INT)");
  const stmt = db.prepare("SELECT 1 AS v");
  assert.equal(stmt.get().v, 1);
  db.close();
  db.open();
  assert.throws(() => stmt.get(), /not open|reopened|closed|no longer valid/i);
  db.close();
});

test("Node tls=prefer does not downgrade to plaintext on TLS handshake timeout", async () => {
  let accepts = 0;
  const stalledSrv = net.createServer((socket) => {
    accepts++;
    socket.on("error", () => {});
  });
  const p = await listenOnFreePort(stalledSrv);
  const dsn = `rustsql://root:root@127.0.0.1:${p}/default?tls=prefer&timeout_ms=100`;
  try {
    await assert.rejects(() => RustSqlClient.connect(dsn));
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(accepts, 1, `tls=prefer downgraded after timeout (accepts=${accepts})`);
  } finally {
    stalledSrv.close();
  }
});

test("Node tls=prefer fails closed on TLS fatal alert, pre-validates ca_pem, and ignores hostname keyword in DNS failover", async () => {
  const { parseDsn } = await import("./wire.mjs");

  // 1. Corrupt/non-PEM ca_pem must fail fast in parseDsn before dialing any endpoint.
  assert.throws(
    () => parseDsn("rustsql://root:pw@127.0.0.1:6330/default?tls=require&ca_pem=/etc/hosts"),
    (err) => err && err.code === 1007
  );

  // 2. TLS fatal alert under tls=prefer MUST NOT downgrade to plaintext (accepts == 1).
  let alertAccepts = 0;
  const alertSrv = net.createServer((socket) => {
    alertAccepts++;
    socket.once("data", () => {
      socket.write(Buffer.from([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]));
      socket.end();
    });
    socket.on("error", () => {});
  });
  const pAlert = await listenOnFreePort(alertSrv);
  try {
    await assert.rejects(() =>
      RustSqlClient.connect(`rustsql://root:root@127.0.0.1:${pAlert}/default?tls=prefer&timeout_ms=1000`)
    );
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(alertAccepts, 1, `tls=prefer downgraded after TLS fatal alert (accepts=${alertAccepts})`);
  } finally {
    alertSrv.close();
  }

  // 3. Multi-host failover when endpoint 1 hostname contains 'hostname' and fails DNS (ENOTFOUND)
  // must NOT be misclassified as a TLS cert error and must succeed via healthy endpoint 2.
  const healthy = createHealthyMockServer();
  const pHealthy = await listenOnFreePort(healthy.server);
  try {
    const client = await RustSqlClient.connect(
      `rustsql://root:root@no-such-hostname-999999.invalid:6330,127.0.0.1:${pHealthy}/default?tls=prefer&timeout_ms=1500`
    );
    assert.equal(client.database, "default");
    client.close();
  } finally {
    healthy.server.close();
  }
});
