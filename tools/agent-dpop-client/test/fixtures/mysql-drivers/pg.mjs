import assert from "node:assert/strict";
import { connect } from "node:net";
import pg from "pg";
import { setTimeout as delay } from "node:timers/promises";
const options = { host: "127.0.0.1", port: Number(process.argv[2]), user: "veilway",
  database: "ignored", password: "", ssl: false, connectionTimeoutMillis: 5000 };
const client = new pg.Client(options);
async function cancelAfterSession(processId, secretKey) {
  const packet = Buffer.alloc(16);
  packet.writeUInt32BE(16);
  packet.writeUInt32BE(80877102, 4);
  packet.writeInt32BE(processId, 8);
  packet.writeInt32BE(secretKey, 12);
  const socket = connect(options.port, options.host);
  socket.setTimeout(4000, () => socket.destroy(new Error("Cancellation did not end")));
  socket.write(packet);
  const received = [];
  for await (const chunk of socket) received.push(chunk);
  assert.equal(Buffer.concat(received).length, 0, "CancelRequest has no response message");
}
await client.connect();
try {
  await client.query("BEGIN");
  await client.query("CREATE TEMP TABLE native_pg (id INTEGER, value TEXT)");
  await client.query("INSERT INTO native_pg VALUES ($1,$2)", [7, null]);
  await client.query("COMMIT");
  await client.query("BEGIN");
  await client.query("INSERT INTO native_pg VALUES ($1,$2)", [8, "rollback"]);
  await client.query("ROLLBACK");
  const query = { name: "prepared_fixture", text: "SELECT id,value FROM native_pg WHERE id > $1", values: [0] };
  assert.deepEqual((await client.query(query)).rows, [{ id: 7, value: null }]);
  assert.deepEqual((await client.query(query)).rows, [{ id: 7, value: null }]);
  const large = await client.query("SELECT repeat('p', 1048576) AS data");
  assert.equal(large.rows[0].data, "p".repeat(1048576));
  const original = (await client.query("SELECT pg_backend_pid() AS pid")).rows[0].pid;
  const unrelated = new pg.Client(options);
  await unrelated.connect();
  try {
    const retired = new pg.Client(options);
    await retired.connect();
    const expiredKey = [retired.processID, retired.secretKey];
    await retired.end();
    await delay(100);
    const waiting = unrelated.query("SELECT 48 AS value FROM pg_sleep(1)");
    await cancelAfterSession(...expiredKey);
    await cancelAfterSession(unrelated.processID, unrelated.secretKey ^ 1);
    const query = new pg.Query("SELECT pg_sleep(12)");
    const finished = new Promise((resolve, reject) => {
      query.callback = (error, result) => error ? reject(error) : resolve(result);
    });
    const cancelled = assert.rejects(finished, error => error.code === "57014");
    client.query(query);
    await delay(100);
    new pg.Client(options).cancel(client, query);
    await cancelled;
    assert.equal((await client.query("SELECT pg_backend_pid() AS pid")).rows[0].pid, original);
    assert.equal((await waiting).rows[0].value, 48);
  } finally { await unrelated.end(); }
} finally { await client.end(); }
