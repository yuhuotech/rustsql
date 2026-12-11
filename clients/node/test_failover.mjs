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
