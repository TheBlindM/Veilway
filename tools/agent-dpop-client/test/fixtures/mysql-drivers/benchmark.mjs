// Runs only inside the disposable TLS MySQL fixture, with an empty local gateway.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { cpus } from "node:os";
import { setTimeout as delay } from "node:timers/promises";

export function percentiles(samples) {
  const sorted = samples.toSorted((a, b) => a - b);
  const at = (p) => Number(sorted[Math.ceil(p * sorted.length) - 1].toFixed(3));
  return { samples: samples.length, p50_ms: at(0.5), p95_ms: at(0.95), p99_ms: at(0.99), max_ms: at(1) };
}

export async function benchmark(
  { gatewayPid, controlStore, withTunnel },
  { api, app, connect, admin, allowed, expected },
) {
  const control = controlStore();
  const count = () =>
    control
      .prepare(
        "SELECT count(*) AS n FROM operation_decisions d JOIN operation_outcomes o ON o.operation_id=d.id WHERE d.application_id=? AND d.decision='allow' AND o.outcome='success'",
      )
      .get(app.id).n;
  const query = async (client) => {
    const start = performance.now();
    const [rows] = await client.query(allowed);
    const latency = performance.now() - start;
    assert.deepEqual(rows, expected);
    return latency;
  };
  const stats = { cpu: cpus()[0].model, node: process.version, runs: [] };
  try {
    await admin.query("SET GLOBAL general_log=OFF");
    const direct = [];
    for (let i = 0; i < 120; i++) direct.push(await query(admin));
    stats.direct = percentiles(direct);
    await withTunnel(app.id, async (port, file) => {
      for (const concurrency of [1, 4, 8]) {
        // Stay below the 256 operations/s device budget without pacing the measured burst.
        await delay(1050);
        const clients = [];
        try {
          for (let i = 0; i < concurrency; i++) clients.push(await connect(port, file));
          await Promise.all(clients.map(query));
          const before = count();
          const timings = [];
          const start = performance.now();
          await Promise.all(
            clients.map(async (client) => {
              for (let i = 0; i < 120 / concurrency; i++) timings.push(await query(client));
            }),
          );
          const elapsed = performance.now() - start;
          const completed = count() - before;
          assert.equal(completed, 120);
          stats.runs.push({
            concurrency,
            ...percentiles(timings),
            audited_per_second: Number(((1000 * completed) / elapsed).toFixed(1)),
          });
        } finally {
          await Promise.all(clients.map((client) => client.end()));
        }
      }
      const change = (enabled) =>
        api("/applications/" + app.id + "/policy", {
          method: "PUT",
          code: 204,
          body: { enabled, max_duration_seconds: 30 },
        });
      await delay(1050);
      const revocations = [];
      for (let i = 0; i < 100; i++) {
        const client = await connect(port, file);
        client.on("error", () => {});
        try {
          await query(client);
          const stream = client.connection.stream;
          assert.ok(!stream.destroyed);
          const start = performance.now();
          const closed = new Promise((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error("client remained open")), 5000);
            stream.once("close", () => {
              clearTimeout(timer);
              resolve(performance.now() - start);
            });
          });
          const [ms] = await Promise.all([closed, change(false)]);
          revocations.push(ms);
        } finally {
          client.destroy();
        }
        await change(true);
      }
      stats.disable_to_close = percentiles(revocations);
    });
    const status = await readFile("/proc/" + gatewayPid + "/status", "utf8");
    stats.gateway_peak_rss_kib = Number(/^VmHWM:\s+(\d+)/m.exec(status)[1]);
    console.log(JSON.stringify(stats, null, 2));
  } finally {
    control.close();
  }
}
