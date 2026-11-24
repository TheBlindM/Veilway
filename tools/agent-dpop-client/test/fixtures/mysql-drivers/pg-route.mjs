import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { connect } from "node:net";
import pg from "pg";

async function client(tunnel) {
  const { port, parameters } = tunnel;
  const password = (await readFile(parameters.client_config_path, "utf8")).trim().split(":").at(-1);
  return new pg.Client({ host: "127.0.0.1", port: Number(port), user: "veilway", database: "local",
    password, ssl: false, connectionTimeoutMillis: 5000, query_timeout: 8000 });
}

function startQuery(connection) {
  const query = new pg.Query("SELECT 52 AS value FROM pg_sleep(2)");
  const completed = new Promise((resolve, reject) => {
    query.callback = (error, result) => error ? reject(error) : resolve(result);
  });
  connection.query(query);
  return completed;
}

async function sendCancel(port, [processId, secretKey]) {
  const packet = Buffer.alloc(16);
  packet.writeUInt32BE(16);
  packet.writeUInt32BE(80877102, 4);
  packet.writeInt32BE(processId, 8);
  packet.writeInt32BE(secretKey, 12);
  const socket = connect(Number(port), "127.0.0.1");
  socket.setTimeout(4000, () => socket.destroy(new Error("Cancellation did not finish")));
  try {
    socket.write(packet);
    for await (const data of socket) assert.equal(data.length, 0);
  } finally { socket.destroy(); }
}

export async function verifyPgCutover(firstTunnel, secondTunnel, { changeTarget, queriesRunning }) {
  const { port: firstPort } = firstTunnel;
  const { port: secondPort } = secondTunnel;
  const first = await client(firstTunnel);
  const second = await client(secondTunnel);
  const clients = [first, second];
  for (const connection of clients) connection.on("error", () => {});
  const cluster = async connection => (await connection.query("SHOW cluster_name")).rows[0].cluster_name;
  try {
    await first.connect();
    await second.connect();
    assert.equal(await cluster(first), "fixture-a");
    assert.equal(await cluster(second), "fixture-b");
    const oldKey = [first.processID, first.secretKey];

    const queryA = startQuery(first);
    const queryB = startQuery(second);
    await sendCancel(secondPort, oldKey);
    assert.equal((await queryA).rows[0].value, 52);
    assert.equal((await queryB).rows[0].value, 52);

    const cancellationA = assert.rejects(startQuery(first), { code: "57014" });
    const cancellationB = assert.rejects(startQuery(second), { code: "57014" });
    await queriesRunning();
    await Promise.all([
      sendCancel(firstPort, oldKey),
      sendCancel(secondPort, [second.processID, second.secretKey]),
      cancellationA,
      cancellationB,
    ]);
    assert.equal(await cluster(first), "fixture-a");
    assert.equal(await cluster(second), "fixture-b");

    const retiring = assert.rejects(startQuery(first), /terminat|closed|connection/i);
    await changeTarget();
    await retiring;
    const replacement = await client(firstTunnel);
    clients.push(replacement);
    replacement.on("error", () => {});
    await replacement.connect();
    assert.equal(await cluster(replacement), "fixture-b");
    const query = startQuery(replacement);
    await sendCancel(firstPort, oldKey);
    assert.equal((await query).rows[0].value, 52);
  } finally {
    await Promise.allSettled(clients.map(connection => connection.end()));
  }
}
