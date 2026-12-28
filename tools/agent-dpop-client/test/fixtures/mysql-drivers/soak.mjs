// Two isolated applications on one disposable gateway. The probe is revoked
// while the other eight connections keep writing real, synchronous audits.
import assert from "node:assert/strict";
import { readFile, stat } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";
import { percentiles } from "./benchmark.mjs";

const seconds = Number(process.env.VEILWAY_SOAK_SECONDS ?? 600);
assert.ok(Number.isInteger(seconds) && seconds >= 10 && seconds <= 7200, "duration must be 10..7200 seconds");
const maxP99 = Number(process.env.VEILWAY_SOAK_CLOSE_P99_MS ?? 100);
assert.ok(Number.isFinite(maxP99) && maxP99 > 0, "close P99 budget must be positive");
const now = () => performance.now();
const until = async (deadline) => {
  const remaining = deadline - now();
  if (remaining > 0) await delay(Math.ceil(remaining));
};

export async function soak(
  { gatewayPid, controlStore, withTunnel, until: waitFor },
  { api, app, probe, connect, admin, allowed, expected },
) {
  const db = controlStore();
  const queries = [],
    closes = [],
    acks = [],
    windows = [];
  const file = db.prepare("PRAGMA database_list").get().file;
  // Only the fixture connection is read-only. Do not change the gateway's
  // journal or synchronous settings to improve the score.
  db.exec("PRAGMA query_only=ON");
  assert.equal(db.prepare("PRAGMA journal_mode").get().journal_mode, "wal");
  const change = (enabled) =>
    api("/applications/" + probe.id + "/policy", {
      method: "PUT",
      code: 204,
      body: { enabled, max_duration_seconds: 30 },
    });
  const run = async (client) => {
    const start = now();
    const [rows] = await client.query({ sql: allowed, timeout: 5000 });
    assert.deepEqual(rows, expected);
    return now() - start;
  };
  async function revoke(port, config) {
    const client = await connect(port, config);
    client.on("error", () => {});
    let timer;
    try {
      await run(client);
      const stream = client.connection.stream;
      assert.ok(!stream.destroyed);
      const start = now();
      const closed = new Promise((resolve, reject) => {
        timer = setTimeout(() => reject(new Error("revocation timed out")), 5000);
        stream.once("close", () => resolve(now() - start));
      });
      const [elapsed, ack] = await Promise.all([closed, change(false).then(() => now() - start)]);
      closes.push(elapsed);
      acks.push(ack);
    } finally {
      clearTimeout(timer);
      client.destroy();
    }
    await change(true);
  }
  try {
    await admin.query("SET GLOBAL general_log=OFF");
    await withTunnel(app.id, (port, config) =>
      withTunnel(probe.id, async (probePort, probeConfig) => {
        const clients = [];
        try {
          for (let i = 0; i < 8; i++) clients.push(await connect(port, config));
          const start = now(),
            end = start + seconds * 1000;
          let nextWindow = start + 30000,
            q = 0,
            r = 0,
            stopped = false;
          async function pressure() {
            let rotate = start + 240000;
            while (!stopped && now() < end) {
              if (now() >= rotate) {
                for (let i = 0; i < clients.length; i++) {
                  await clients[i].end();
                  clients[i] = await connect(port, config);
                }
                rotate = now() + 240000;
              }
              // Never sprint to recover a missed 40 ms slot. A slow round
              // lowers reported throughput instead of accumulating a backlog.
              const tick = now();
              queries.push(...(await Promise.all(clients.map(run))));
              await until(tick + 40);
            }
          }
          async function sampleWindow() {
            const status = await readFile("/proc/" + gatewayPid + "/status", "utf8");
            const sample = {
              seconds: Math.round((now() - start) / 1000),
              queries: queries.length > q ? percentiles(queries.slice(q)) : null,
              close: closes.length > r ? percentiles(closes.slice(r)) : null,
              ack: acks.length > r ? percentiles(acks.slice(r)) : null,
              rss_kib: Number(/^VmRSS:\s+(\d+)/m.exec(status)[1]),
              wal_bytes: (await stat(file + "-wal")).size,
            };
            windows.push(sample);
            console.error("window", JSON.stringify(sample));
            q += sample.queries?.samples ?? 0;
            r += sample.close?.samples ?? 0;
            nextWindow += 30000;
          }
          async function probes() {
            while (!stopped && now() < end) {
              const tick = now();
              await revoke(probePort, probeConfig);
              await until(Math.min(tick + 1000, end));
              // Reserve the last window for the final in-flight query batch.
              if (
                now() >= nextWindow &&
                end - nextWindow >= 1000 &&
                now() < end - 1000 &&
                queries.length > q
              ) {
                await sampleWindow();
              }
            }
          }
          const jobs = [pressure(), probes()];
          try {
            await Promise.all(jobs);
          } finally {
            stopped = true;
            await Promise.allSettled(jobs);
          }
          const elapsed = (now() - start) / 1000;
          await sampleWindow();
          assert.equal(q, queries.length);
          assert.equal(r, closes.length);
          for (const [application, count] of [
            [app, queries.length],
            [probe, closes.length],
          ]) {
            const row = db
              .prepare(
                `SELECT count(*) AS decisions,
                   sum(CASE WHEN d.decision='allow' AND o.outcome='success'
                     AND o.row_count=1 AND o.delivery_interrupted=0 THEN 1 ELSE 0 END) AS completed
                 FROM operation_decisions d LEFT JOIN operation_outcomes o ON o.operation_id=d.id
                 WHERE d.application_id=? AND d.operation='query'`,
              )
              .get(application.id);
            assert.equal(row.decisions, count);
            assert.equal(row.completed, count);
          }
          const ended = db.prepare(
            "SELECT count(*) AS n FROM connection_sessions WHERE application_id=? AND close_reason='application_disabled'",
          );
          await waitFor(() => ended.get(probe.id).n === closes.length, 5000);
          assert.equal(db.prepare("PRAGMA quick_check").get().quick_check, "ok");
          assert.equal(db.prepare("PRAGMA foreign_key_check").get(), undefined);
          const stats = {
            seconds,
            elapsed,
            queries: percentiles(queries),
            disable_to_close: percentiles(closes),
            disable_to_ack: percentiles(acks),
            close_over_budget: closes.filter((ms) => ms > maxP99).length,
            budget_ms: maxP99,
            audited_queries: queries.length + closes.length,
            confirmed_disabled: ended.get(probe.id).n,
            audited_per_second: (queries.length + closes.length) / elapsed,
            windows,
          };
          console.log(JSON.stringify(stats, null, 2));
          assert.ok(closes.length >= Math.floor(seconds * 0.9), "too few successful revocations");
          assert.ok(stats.disable_to_close.p99_ms <= maxP99, `disable P99 exceeded ${maxP99} ms`);
          assert.ok(stats.audited_per_second >= 150, "sustained audit throughput below 150/s");
        } finally {
          for (const client of clients) client.destroy();
        }
      }),
    );
  } finally {
    db.close();
  }
}
