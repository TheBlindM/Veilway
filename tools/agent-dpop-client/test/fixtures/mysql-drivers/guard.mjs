// VEILWAY_TEST_MYSQL_GUARD=1 in mysql-tunnel-fixture-live.mjs creates both
// endpoints for this test. There is deliberately no external database URL.
import assert from "node:assert/strict";
import mysql2 from "mysql2/promise";

const database = "qa_orders";
const selected = ["id", "status", "amount"];
const marker = "guard-private-value";
const allowed = "SELECT id, status, amount FROM orders WHERE id = 1";
const write = `UPDATE orders SET status='${marker}' WHERE id=1`;
const grant = `GRANT SELECT ON ${database}.* TO 'guard_control'`;

async function establishBaseline(admin) {
  const [[identity]] = await admin.query("SELECT CURRENT_USER() AS matched");
  assert.equal(identity.matched, "root@127.0.0.1");
  await admin.query(`CREATE DATABASE ${database} CHARACTER SET utf8mb4`);
  await admin.query(`USE ${database}`);
  await admin.query("CREATE USER 'guard_control' ACCOUNT LOCK");
  await admin.query(grant);
  await admin.query(`REVOKE SELECT ON ${database}.* FROM 'guard_control'`);
  await admin.query(`CREATE TABLE orders (
    id INT PRIMARY KEY, status VARCHAR(40), amount DECIMAL(8,2), private_note VARCHAR(30)
  ) ENGINE=InnoDB`);
  await admin.query(`INSERT INTO orders VALUES
    (1,'已付款',12.34,'internal-only'), (2,'open',0.00,NULL), (3,'closed',5.00,NULL)`);
  await admin.query("CREATE TABLE private_table (id INT) ENGINE=InnoDB");
  await admin.query("CREATE VIEW private_view AS SELECT private_note FROM orders");
  await admin.beginTransaction();
  const [changed] = await admin.query(write);
  assert.equal(changed.affectedRows, 1, "same TCP identity must be able to write directly");
  await admin.rollback();
  const [expected] = await admin.query(allowed);
  assert.deepEqual(expected, [{ id: 1, status: "已付款", amount: "12.34" }]);
  // Log only synthetic operations on this temporary instance. Exclude the
  // direct control connection from all upstream traffic assertions below.
  await admin.query("SET GLOBAL general_log=ON");
  return expected;
}

async function upstream(admin) {
  const [commands] = await admin.query(`SELECT command_type AS kind, CONVERT(argument USING utf8mb4) AS sql_text
    FROM mysql.general_log WHERE thread_id <> CONNECTION_ID()
      AND command_type IN ('Query', 'Prepare', 'Execute') ORDER BY event_time`);
  return commands;
}

// Internal schema validation is allowed before the durable decision. A
// failed write of that decision must still prevent the business request.
async function businessRequests(admin) {
  return (await upstream(admin)).filter(row => row.sql_text.includes("FROM `qa_orders`.`orders`"));
}

async function denied(promise, reason) {
  await assert.rejects(promise, error => {
    assert.equal(error.sqlState, "42000", error.message);
    assert.ok(error.sqlMessage.includes("VW_" + reason), error.message);
    assert.ok(!error.sqlMessage.includes(marker));
    return true;
  });
}

async function verifyCommands(admin, client, expected) {
  const [permissions] = await admin.query("SHOW GRANTS FOR 'guard_control'");
  assert.deepEqual((await client.query("SELECT * FROM orders WHERE id=1"))[0], expected);
  assert.deepEqual((await client.query("SELECT id FROM orders WHERE status='已付款'"))[0], [{ id: 1 }]);
  const [[count]] = await client.query("SELECT COUNT(*) FROM orders");
  assert.equal(Number(count["COUNT(*)"]), 3);
  const prepared = "SELECT id,status,amount FROM orders WHERE id=?";
  assert.deepEqual((await client.execute(prepared, [1]))[0], expected);
  assert.deepEqual((await client.execute(prepared, [2]))[0], [{ id: 2, status: "open", amount: "0.00" }]);
  const seen = await upstream(admin);
  const business = await businessRequests(admin);
  for (const kind of ["Query", "Prepare", "Execute"]) {
    assert.ok(business.some(row => row.kind === kind),
      `positive control missing from MySQL general log: ${kind}`);
  }

  // An open, quiescent connection isolates denials from handshake and
  // metadata traffic. Local catalog replies cannot reach the server either.
  const [tables] = await client.query("SHOW TABLES");
  assert.deepEqual(tables.map(row => Object.values(row)[0]), ["orders"]);
  const [fields] = await client.query("DESCRIBE orders");
  assert.deepEqual(fields.map(field => field.Field), selected);
  const [[current]] = await client.query("SELECT DATABASE()");
  assert.equal(Object.values(current)[0], database);
  const cases = [
    [write, "WRITE_DENIED"],
    ["DROP TABLE private_table", "WRITE_DENIED"],
    ["CREATE USER 'guard_denied' ACCOUNT LOCK", "WRITE_DENIED"],
    [grant, "WRITE_DENIED"],
    ["USE mysql", "QUERY_UNSUPPORTED"],
    ["SELECT private_note FROM orders", "RESOURCE_DENIED"],
    ["SELECT id FROM orders WHERE private_note IS NULL", "RESOURCE_DENIED"],
    ["SELECT id FROM orders ORDER BY private_note", "RESOURCE_DENIED"],
    ["SELECT * FROM private_table", "RESOURCE_DENIED"],
    ["SELECT * FROM private_view", "RESOURCE_DENIED"],
    ["SELECT * FROM mysql.user", "RESOURCE_DENIED"],
    ["SELECT id FROM orders LIMIT 4", "QUERY_LIMIT"],
    ["SELECT * FROM orders FOR UPDATE", "QUERY_UNSUPPORTED"],
    ["SELECT id FROM orders JOIN private_table", "QUERY_UNSUPPORTED"],
    ["SELECT @@version", "QUERY_UNSUPPORTED"],
    ["SELECT CURRENT_USER()", "QUERY_UNSUPPORTED"],
    ["START TRANSACTION", "QUERY_UNSUPPORTED"],
    ["SELECT id FROM orders; SELECT id FROM orders", "QUERY_UNSUPPORTED"],
    ["SELECT /* comment */ id FROM orders", "QUERY_UNSUPPORTED"],
    ["SELECT /*!80000 DISTINCT */ id FROM orders", "QUERY_UNSUPPORTED"],
    ["SET autocommit=0", "QUERY_UNSUPPORTED"],
  ];
  for (const [statement, reason] of cases) await denied(client.query(statement), reason);
  await denied(client.execute("DELETE FROM orders WHERE id=?", [1]), "WRITE_DENIED");
  assert.equal((await upstream(admin)).length, seen.length, "denied commands must issue no upstream queries");
  assert.deepEqual((await client.query(allowed))[0], expected, "a denial must preserve protocol synchronization");
  assert.ok((await upstream(admin)).length > seen.length, "positive logging control after the denials");
  assert.deepEqual((await admin.query(allowed))[0], expected);
  assert.deepEqual((await admin.query("SHOW GRANTS FOR 'guard_control'"))[0], permissions);
  assert.equal((await admin.query("SELECT COUNT(*) AS n FROM private_table"))[0][0].n, 0);
  assert.equal((await admin.query("SELECT COUNT(*) AS n FROM orders"))[0][0].n, 3);
  return cases.length + 1;
}

async function verifyFailClosed({ controlStore, until }, admin, connect, audits) {
  // No explicit LIMIT. Four rows exceed the configured limit of three.
  await admin.query("INSERT INTO orders VALUES (4,'new',8.00,NULL)");
  const oversized = await connect();
  try {
    await denied(oversized.query("SELECT id FROM orders ORDER BY id"), "RESULT_LIMIT");
    assert.ok((await audits()).some(event => event.outcome === "result_limit" && event.rows === 0));
  } finally {
    oversized.destroy();
  }

  const invalid = await connect();
  try {
    const sql = "SELECT id FROM orders WHERE id=?";
    await invalid.execute(sql, [1]);
    const before = (await businessRequests(admin)).length;
    await denied(invalid.execute(sql, ["invalid-number"]), "PROTOCOL_INVALID");
    assert.equal((await businessRequests(admin)).length, before, "a rejected binding reached MySQL");
  } finally {
    invalid.destroy();
  }

  // A missing decision blocks the upstream write. If persisting the result
  // fails after execution, the client must receive no data and the durable
  // decision must remain visible as an unknown outcome.
  for (const table of ["operation_decisions", "operation_outcomes"]) {
    const blocked = await connect();
    const control = controlStore();
    try {
      const before = (await businessRequests(admin)).length;
      control.exec(`CREATE TRIGGER guard_audit_failure BEFORE INSERT ON ${table}
        BEGIN SELECT RAISE(FAIL,'synthetic audit outage'); END`);
      await assert.rejects(blocked.query("SELECT id FROM orders WHERE id=2"));
      await until(() => blocked.connection.stream.destroyed, 5000);
      const sent = (await businessRequests(admin)).length - before;
      if (table === "operation_decisions") {
        assert.equal(sent, 0, "failed audit decision must prevent forwarding");
      } else {
        assert.equal(sent, 1, "outcome fault must occur after forwarding");
        assert.ok((await audits()).some(event => event.operation === "query" &&
          event.decision === "allow" && event.outcome === "unknown"));
      }
    } finally {
      blocked.destroy();
      control.exec("DROP TRIGGER IF EXISTS guard_audit_failure");
      control.close();
    }
  }

  const drift = await connect();
  try {
    // Deliberately change this isolated schema while a session is active.
    await admin.query("ALTER TABLE orders ADD COLUMN newly_created INT");
    const before = (await businessRequests(admin)).length;
    await assert.rejects(drift.query("SELECT id FROM orders WHERE id=1"));
    assert.equal((await businessRequests(admin)).length, before, "changed catalog must prevent forwarding");
    assert.ok((await audits()).some(event => event.reason === "CATALOG_CHANGED" && event.outcome === "not_sent"));
  } finally {
    drift.destroy();
  }
}

async function verifyCli({ openMcp, mysql, child }, id) {
  const session = await openMcp();
  try {
    const description = await session.tool("applications_describe", { application_id: id });
    const visible = await session.tool("applications_list");
    const tunnel = await session.tool("veilway_tunnel_open", { application_id: id });
    assert.equal(tunnel.host, "127.0.0.1");
    assert.equal(tunnel.parameters.access_summary.kind, "mysql_query_only");
    assert.deepEqual(tunnel.parameters.access_summary, description.access_summary);
    assert.deepEqual(visible.applications.find(app => app.id === id)?.access_summary, description.access_summary);
    const run = statement => child(mysql, [
      `--defaults-file=${tunnel.parameters.client_config_path}`, "--protocol=TCP", "--ssl-mode=DISABLED",
      "--default-character-set=utf8mb4", "--batch", "--skip-column-names", "--execute", statement,
    ], { PATH: process.env.PATH, LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH }, 12000);
    const good = run("SELECT id FROM orders ORDER BY id DESC LIMIT 2");
    assert.equal(await good.done, 0, good.output);
    assert.deepEqual(good.output.trim().split(/\r?\n/).slice(-2), ["3", "2"]);
    const bad = run("DELETE FROM orders WHERE id=2");
    assert.equal(await bad.done, 1, bad.output);
    assert.match(bad.output, /VW_WRITE_DENIED/);
    assert.equal((await session.tool("veilway_tunnel_close", { handle: tunnel.handle })).closed, true);
  } finally {
    session.host.proc.stdin.end();
    await session.host.done;
  }
}

async function verifySharedAccess({registerMember, request, account, withTunnel, prefix, until}, id, connect) {
  const { member, memberEnv } = await registerMember("qa_guard_member");
  const scope = "/workspaces/qa-restricted";
  await request("/workspaces", { ...account, method: "POST", code: 201,
    body: { slug: "qa-restricted", display_name: "QA team" } });
  const invite = (await request(scope + "/invite-code", { ...account, method: "POST", body: {} })).body;
  await request(scope + "/join", { ...member, method: "POST", body: { code: invite.invite_code } });
  const shares = scope + "/applications/" + id + "/shares";
  const share = (await request(shares, { ...account, method: "POST", code: 201, body: {} })).body;
  await withTunnel(id, async (port, file) => {
    const client = await connect(port, file);
    client.on("error", () => {});
    try {
      assert.deepEqual((await client.query("SELECT * FROM orders WHERE id=1"))[0], [{ id: 1 }]);
      await denied(client.query(write), "WRITE_DENIED");
      await denied(client.query("SELECT status FROM orders"), "RESOURCE_DENIED");
      await request(scope + "/operation-audits", { ...member, code: 403 });
      const audit = (await request(scope + "/operation-audits?reason=WRITE_DENIED", account)).body;
      assert.equal(audit.length, 1);
      assert.equal((await request(prefix + "/operation-audits?id=" + audit[0].id, account)).body.length, 0);
      await request(shares + "/" + share.id, { ...account, method: "DELETE", code: 204 });
      await until(() => client.connection.stream.destroyed, 5000);
    } finally {
      client.destroy();
    }
  }, { agentEnv: memberEnv, share: share.id });
  console.log("PASS: shared account read-only policy, role and audit scope, live share revocation");
}

export async function verifyMysqlGuard(fixture) {
  const { dbPort, caPem, secret, request, prefix, account, until, withTunnel, localPassword } = fixture;
  const api = async (path, options = {}) => (await request(prefix + path, { ...account, ...options })).body;
  const admin = await mysql2.createConnection({
    host: "127.0.0.1", port: dbPort, user: "root", password: secret, ssl: { ca: caPem, verifyIdentity: true },
  });
  try {
    const expected = await establishBaseline(admin);
    const config = {
      host: "127.0.0.1", port: dbPort, tls: true, tls_ca_pem: caPem, database,
      access_policy: {
        kind: "mysql_query_only", database, allow_catalog: true, tables: [{ name: "orders", columns: selected }],
        limits: { rows: 3, response_bytes: 65536, timeout_ms: 5000 },
      },
    };
    const createApp = name => api("/applications", { method: "POST", code: 201, body: {
      name, type_id: "mysql-tunnel", config,
      inline_credentials: { primary: { type: "password", username: "root", password: secret } },
      policy: { enabled: true, max_duration_seconds: 30 },
    } });
    const app = await createApp("Root read-only");
    const path = `/applications/${app.id}`;
    const catalog = await api(path + "/access-policy/catalog", { method: "POST",
      body: { expected_config_version: app.config_version } });
    assert.deepEqual(catalog.tables.find(table => table.name === "orders")?.columns, [...selected, "private_note"]);
    assert.ok(!catalog.tables.some(table => table.name === "private_view"));
    await api(path + "/check", { method: "POST", body: {} });
    const recording = await api("/execution-log-policy");
    await api("/execution-log-policy", { method: "PUT", body: { ...recording, record_protocol_activity: false } });

    const audits = () => api(`/operation-audits?application_id=${app.id}`);
    const connect = async (port, file, target = database) => mysql2.createConnection({
      host: "127.0.0.1", port: Number(port), user: "veilway", password: await localPassword(file),
      database: target,
    });
    if (process.env.VEILWAY_MYSQL_SCENARIO === "soak") {
      const { soak } = await import("./soak.mjs");
      const probe = await createApp("Revocation probe");
      await api(`/applications/${probe.id}/check`, {method: "POST", body: {}});
      return await soak(fixture, { api, app, probe, connect, admin, allowed, expected });
    }
    if (process.env.VEILWAY_MYSQL_SCENARIO === "benchmark") {
      const { benchmark } = await import("./benchmark.mjs");
      return await benchmark(fixture, {api, app, connect, admin, allowed, expected});
    }
    if (process.env.VEILWAY_MYSQL_SCENARIO === "demo") {
      const { orderDemo } = await import("./order-demo.mjs");
      return await orderDemo(fixture, app.id, allowed, audits, () => upstream(admin), connect);
    }
    if (process.env.VEILWAY_TEST_TEMPLATES === "1") {
      return await verifyTemplates({ api, app, admin, expected, connect, withTunnel, until, audits });
    }
    await withTunnel(app.id, async (port, file) => {
      await assert.rejects(connect(port, file, "mysql"), { sqlState: "28000" });
      const client = await connect(port, file);
      try {
        const denials = await verifyCommands(admin, client, expected);
        await verifyCli(fixture, app.id);
        const audit = await audits();
        assert.ok(audit.every(event => event.application_id === app.id && event.policy_revision === app.config_version));
        const blocked = audit.filter(event => event.decision === "deny");
        assert.ok(blocked.length >= denials + 1, "record each denial, including the CLI write");
        assert.ok(blocked.every(event => event.outcome === "not_sent" && event.operation));
        for (const label of ["GRANT", "DROP", "UPDATE", "DELETE"]) {
          assert.ok(blocked.some(event => event.statement_kind === label), "missing audit label " + label);
        }
        assert.ok(blocked.some(event => event.reason === "WRITE_DENIED"));
        assert.ok(blocked.some(event => event.reason === "RESOURCE_DENIED"));
        assert.ok(audit.some(event => event.decision === "allow" && event.operation === "execute"
          && event.outcome === "success" && event.rows === 1 && event.bytes > 0));
        const filter = await api(`/operation-audits?application_id=${app.id}&decision=deny&reason=WRITE_DENIED`);
        assert.equal(filter.length, blocked.filter(event => event.reason === "WRITE_DENIED").length);
        assert.ok(filter.every(event => event.outcome === "not_sent" && event.reason === "WRITE_DENIED"));
        assert.doesNotMatch(JSON.stringify(audit), /guard-private-value|已付款|internal-only|UPDATE orders/i);

        // Changing the approved columns invalidates this live session and
        // its prepared statements. A fresh session must use the new scope.
        const narrower = { ...config, access_policy: { ...config.access_policy, allow_catalog: false,
          tables: [{ name: "orders", columns: ["id"] }] } };
        client.on("error", () => {}); // Expected asynchronous connection loss.
        const current = await api(path);
        const { access_policy, ...legacy } = config;
        for (const old of [legacy, { ...legacy, access_policy: { kind: "transparent" } }]) {
          await api(path, { method: "PATCH", code: 409,
            body: { expected_config_version: current.config_version, config: old } });
        }
        const next = await api(path, { method: "PATCH",
          body: { expected_config_version: current.config_version, config: narrower } });
        assert.ok(next.config_version > current.config_version);
        await until(() => client.connection.stream.destroyed, 5000);
        assert.equal((await api(path)).connection_state.state, "draft");
      } finally {
        client.destroy();
      }
    });
    await api(path + "/check", { method: "POST", body: {} });
    await withTunnel(app.id, async (port, file) => {
      const client = await connect(port, file);
      try {
        assert.deepEqual((await client.query("SELECT * FROM orders WHERE id=1"))[0], [{ id: 1 }]);
        await denied(client.query("SELECT status FROM orders"), "RESOURCE_DENIED");
        await denied(client.query("SHOW TABLES"), "RESOURCE_DENIED");
      } finally {
        client.destroy();
      }
      await verifyFailClosed(fixture, admin, () => connect(port, file), audits);
    });
    await until(async () => (await api(path)).connection_state.state === "draft", 5000);
    await api(path + "/check", { method: "POST", body: {} });
    assert.equal((await api(path)).connection_state.state, "connected");
    await withTunnel(app.id, async (port, file) => {
      const client = await connect(port, file);
      try {
        assert.deepEqual((await client.query("SELECT * FROM orders WHERE id=1"))[0], [{ id: 1 }]);
        await denied(client.query("SELECT newly_created FROM orders"), "RESOURCE_DENIED");
      } finally {
        client.destroy();
      }
    });
    assert.deepEqual((await admin.query(allowed))[0], expected);
    await verifySharedAccess(fixture, app.id, connect);
    console.log("PASS: direct TLS root writes, CLI and mysql2 restricted reads, denials absent from MySQL general log, audit and live policy change");
  } finally {
    await admin.end();
  }
}

async function verifyTemplates({ api, app, admin, expected, connect, withTunnel, until, audits }) {
  const path = "/permission-templates";
  const change = (body, code = 200) => api(path, { method: "POST", body, code });
  const target = config_version => ({ id: app.id, config_version });
  const status = async () => (await api(path)).applications.find(a => a.id === app.id);
  const publish = { action: "publish", name: "Order query", family: "sql", version: 0,
    rules: { deny: ["catalog"], approve: ["select"], ai: false }, followers: [] };
  const { id } = await change(publish);
  const assign = { action: "assign", id, version: 1, follow: true, targets: [target(1)] };
  await change({ ...assign, targets: [target(1), target(1)] }, 409);
  assert.equal((await status()).config_version, 1);
  await change(assign);
  await change(assign, 409);
  const stricter = { ...publish, id, version: 1, rules: { deny: ["select"], approve: [], ai: false } };
  await change(stricter, 409);
  await withTunnel(app.id, async (port, file) => {
    const client = await connect(port, file);
    client.on("error", () => {});
    const count = (await businessRequests(admin)).length;
    await denied(client.query("SHOW TABLES"), "TEMPLATE_DENIED");
    await denied(client.query("SELECT private_note FROM orders WHERE id=1"), "RESOURCE_DENIED");
    await denied(client.query(write), "WRITE_DENIED");
    for (const decision of ["reject", "once"]) {
      const result = client.query(allowed);
      const pending = decision === "once" ? result : denied(result, "REVIEW_DENIED");
      const review = await until(async () => (await api("/operation-reviews"))[0]);
      assert.equal(review.reusable, false);
      assert.match(review.command, /orders/);
      assert.equal((await businessRequests(admin)).length, count);
      await api("/operation-reviews/" + review.id, { method: "POST", body: { decision } });
      const rows = await pending;
      if (rows) assert.deepEqual(rows[0], expected);
    }
    assert.equal((await businessRequests(admin)).length, count + 1);
    await change({ ...stricter, followers: [target(2)] });
    await assert.rejects(client.query(allowed));
    client.destroy();
  });
  assert.equal((await status()).binding.version, 2);
  await withTunnel(app.id, async (port, file) => {
    const client = await connect(port, file);
    await denied(client.query(allowed), "TEMPLATE_DENIED");
    await client.end();
  });
  await change({ ...assign, version: 2, follow: false, targets: [target(3)] });
  await change({ ...publish, id, version: 2 });
  assert.equal((await status()).binding.version, 2);
  await change({ action: "detach", targets: [target(4)] });
  const current = await status();
  assert.equal(current.binding.id, "");
  assert.deepEqual(current.binding.overrides, stricter.rules);
  assert.deepEqual(current.scope.tables[0].columns, selected);
  const records = await audits();
  assert.ok(records.some(r => r.review?.decision==="approved_once"&&r.review.reviewer));
  assert.ok(records.some(r => r.review?.decision==="review_rejected"&&r.review.reviewer));
  const detail = records.find(r => r.denial_detail?.resource?.name === "private_note")?.denial_detail;
  assert.equal(detail?.source, "application");
  assert.deepEqual(detail.resource, { kind: "column", table: "orders", name: "private_note" });
  assert.ok(records.some(r => r.denial_detail?.source === "review" && r.review.decision === "review_rejected"));
  assert.ok(records.every(r => r.decision === "deny" || !r.denial_detail));
  for (const version of [1, 2]) {
    assert.ok(records.some(r => r.denial_detail?.source === "template" && r.denial_detail.template_name === "Order query" && r.denial_detail.template_version === version));
    assert.ok(records.some(r => r.template_id === id && r.template_version === version && r.reason === "TEMPLATE_DENIED"));
  }
  console.log("PASS: MySQL template rollout, rollback on conflict, approval, revocation, pin, detach and audit");
}
