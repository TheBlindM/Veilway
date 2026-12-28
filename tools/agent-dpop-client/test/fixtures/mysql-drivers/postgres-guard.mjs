// VEILWAY_TEST_POSTGRES_GUARD=1. Only use an ephemeral, loopback-only TLS
// cluster under the isolated gateway fixture. Never consume an external DSN.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import pg from "pg";

const database = "guard_shop";
const user = "fixture_superuser";
const selected = ["id", "status", "amount"];
const write = "UPDATE public.orders SET status='pg-denied-private' WHERE id=1";
const allowed = "SELECT id,status,amount FROM public.orders WHERE id=1";
const expected = [{ id: 1, status: "已付款", amount: "12.34" }];

async function baseline(admin) {
  assert.equal(
    (await admin.query("SELECT rolsuper FROM pg_roles WHERE rolname=current_user")).rows[0].rolsuper,
    true,
  );
  await admin.query("SET log_statement='none'");
  await admin.query(
    "CREATE TABLE orders(id integer PRIMARY KEY,status text,amount numeric(8,2),private_note text)",
  );
  await admin.query("INSERT INTO orders VALUES(1,'已付款',12.34,'internal-only'),(2,'open',0.00,NULL)");
  await admin.query("CREATE VIEW private_view AS SELECT * FROM orders");
  await admin.query("CREATE TABLE private_table(id int)");
  await admin.query("CREATE TABLE rls_table (id int)");
  await admin.query("ALTER TABLE rls_table ENABLE ROW LEVEL SECURITY");
  await admin.query("CREATE TABLE parent_table(id int)");
  await admin.query("CREATE TABLE child_table() INHERITS (parent_table)");
  await admin.query("CREATE TABLE computed(id int, extra int GENERATED ALWAYS AS (id+2) STORED)");
  await admin.query("BEGIN");
  assert.equal((await admin.query(write)).rowCount, 1);
  await admin.query("ROLLBACK");
  assert.deepEqual((await admin.query(allowed)).rows, expected);
}

async function deny(promise, reason) {
  await assert.rejects(promise, (error) => {
    assert.equal(error.code, "42501", error.message);
    assert.equal(error.message, "VW_" + reason);
    return true;
  });
}

async function verifyClients(fixture, context) {
  const { withTunnel, child, until } = fixture;
  const { app, bin, env, server, admin, api, path, config } = context;
  const logged = () => server.output.split("\n").filter((line) => /LOG:\s+(statement:|execute )/.test(line));
  const business = () => logged().filter((line) => line.includes('FROM ONLY public."orders" AS t'));
  const audits = () => api(`/operation-audits?application_id=${app.id}&limit=100`);
  const connect = async (port, file, database = "local") => {
    const password = (await readFile(file, "utf8")).trim().split(":").at(-1);
    const client = new pg.Client({
      host: "127.0.0.1",
      port: Number(port),
      user: "veilway",
      database,
      password,
      ssl: false,
      connectionTimeoutMillis: 5000,
    });
    client.on("error", () => {}); // Expected disconnects on revocation, limits and drift.
    await client.connect();
    return client;
  };
  if (process.env.VEILWAY_TEST_TEMPLATES === "1") {
    await api("/permission-templates", {method:"POST", body:{action:"assign",id:"sql-review",version:1,follow:true,
      targets:[{id:app.id,config_version:app.config_version}]}});
    return withTunnel(app.id, async (port,file)=>{
      const client=await connect(port,file);
      try {
        const before=business().length;
        for (const decision of ["reject","once"]) {
          const result=client.query("SELECT id FROM orders WHERE id=$1", [1]);
          const pending=decision==="once"?result:assert.rejects(result,/VW_REVIEW_DENIED/);
          const review=await until(async ()=>(await api("/operation-reviews"))[0]);
          assert.equal(review.reusable,false);
          assert.equal(business().length,before);
          await api("/operation-reviews/"+review.id,{method:"POST",body:{decision}});
          const rows=await pending;
          if(rows)assert.deepEqual(rows.rows,[{id:1}]);
        }
        await assert.rejects(client.query(write),/VW_WRITE_DENIED/);
        assert.ok((await audits()).some(e=>e.template_id==="sql-review"&&e.operation==="execute"&&e.decision==="deny"));
        console.log("PASS: PostgreSQL extended SQL, fresh approvals and hard write restriction");
      } finally {await client.end()}
    });
  }
  await withTunnel(app.id, async (port, file) => {
    const psql = (sql) =>
      child(
        join(bin, "psql"),
        [
          `host=127.0.0.1 port=${port} user=veilway dbname=local sslmode=disable gssencmode=disable`,
          "-XAqt",
          "-v",
          "ON_ERROR_STOP=1",
          "-c",
          sql,
        ],
        { ...env, PGPASSFILE: file },
        12000,
      );
    const good = psql("SELECT id FROM orders ORDER BY id DESC LIMIT 1");
    assert.equal(await good.done, 0, good.output);
    assert.equal(good.output.trim(), "2");
    const blocked = psql("DELETE FROM orders WHERE id=1");
    assert.notEqual(await blocked.done, 0);
    assert.match(blocked.output, /VW_WRITE_DENIED/);
    await assert.rejects(connect(port, file, "postgres"), { code: "08006" });
    const client = await connect(port, file);
    try {
      assert.deepEqual((await client.query("SELECT * FROM orders WHERE id = 1")).rows, expected);
      assert.deepEqual((await client.query("SELECT id FROM orders WHERE status='已付款'")).rows, [{ id: 1 }]);
      assert.deepEqual((await client.query("SELECT count(*) FROM orders")).rows, [{ count: "2" }]);
      const select = (id) =>
        client.query({ name: "lookup", text: "SELECT * FROM orders WHERE id=$1", values: [id] });
      assert.deepEqual((await select(1)).rows, expected);
      assert.deepEqual((await select(2)).rows, [{ id: 2, status: "open", amount: "0.00" }]);
      assert.deepEqual((await client.query("SELECT id FROM orders WHERE status=$1", ["已付款"])).rows, [
        { id: 1 },
      ]);
      await until(() => business().length >= 7, 3000);
      const before = logged().length;
      assert.deepEqual((await client.query("SHOW TABLES")).rows, [{ table_name: "orders" }]);
      assert.deepEqual(
        (await client.query("DESCRIBE orders")).rows.map((row) => row.column_name),
        selected,
      );
      assert.deepEqual((await client.query("SELECT current_database()")).rows, [
        { current_database: database },
      ]);
      assert.deepEqual((await client.query("SELECT 1")).rows, [{ "?column?": 1 }]);
      for (const [sql, reason] of [
        [write, "WRITE_DENIED"],
        ["DROP TABLE private_table", "WRITE_DENIED"],
        ["COPY orders TO STDOUT", "WRITE_DENIED"],
        ["GRANT SELECT ON orders TO PUBLIC", "WRITE_DENIED"],
        ["SELECT private_note FROM orders", "RESOURCE_DENIED"],
        ["SELECT id FROM orders WHERE private_note IS NULL", "RESOURCE_DENIED"],
        ["SELECT id FROM orders ORDER BY private_note", "RESOURCE_DENIED"],
        ["SELECT * FROM private_view", "RESOURCE_DENIED"],
        ["SELECT * FROM pg_catalog.pg_roles", "RESOURCE_DENIED"],
        ["SELECT * FROM orders LIMIT 4", "QUERY_LIMIT"],
        ["SELECT pg_backend_pid()", "QUERY_UNSUPPORTED"],
        ["SELECT * FROM orders FOR UPDATE", "QUERY_UNSUPPORTED"],
        ["SELECT id FROM orders; SELECT 1", "QUERY_UNSUPPORTED"],
        ["WITH x AS (SELECT 1) SELECT * FROM x", "QUERY_UNSUPPORTED"],
        ["SET search_path=public", "QUERY_UNSUPPORTED"],
        ["BEGIN", "QUERY_UNSUPPORTED"],
      ])
        await deny(client.query(sql), reason);
      await deny(client.query("DELETE FROM orders WHERE id=$1", [1]), "WRITE_DENIED");
      assert.equal(logged().length, before, "local replies and denials must issue no upstream statements");
      assert.deepEqual((await client.query(allowed)).rows, expected, "extended error must recover on Sync");
      await until(() => logged().length > before);
      assert.deepEqual((await admin.query(allowed)).rows, expected);
      const events = await audits();
      const denied = events.filter((event) => event.decision === "deny");
      assert.ok(denied.length >= 18 && denied.every((event) => event.outcome === "not_sent"));
      assert.ok(
        events.some(
          (event) => event.operation === "execute" && event.outcome === "success" && event.rows === 1,
        ),
      );
      assert.doesNotMatch(JSON.stringify(events), /pg-denied-private|已付款|internal-only|UPDATE public/i);
      const ended = new Promise((resolve) => client.once("end", resolve));
      await api(path, {
        method: "PATCH",
        body: {
          expected_config_version: app.config_version,
          config: {
            ...config,
            access_policy: {
              ...config.access_policy,
              allow_catalog: false,
              tables: [{ name: "orders", columns: ["id"] }],
            },
          },
        },
      });
      await Promise.race([
        ended,
        new Promise((_, reject) => setTimeout(() => reject(new Error("no revocation")), 5000).unref()),
      ]);
    } finally {
      await client.end();
    }
  });

  await api(path + "/check", { method: "POST", body: {} });
  await withTunnel(app.id, async (port, file) => {
    const invalid = await connect(port, file);
    try {
      const before = business().length;
      await deny(invalid.query("SELECT id FROM orders WHERE id=$1", ["not-a-number"]), "PROTOCOL_INVALID");
      assert.equal(business().length, before);
    } finally {
      await invalid.end();
    }
    const client = await connect(port, file);
    try {
      await deny(client.query("SHOW TABLES"), "RESOURCE_DENIED");
      assert.deepEqual((await client.query("SELECT * FROM orders WHERE id=1")).rows, [{ id: 1 }]);
      await admin.query("INSERT INTO orders(id) VALUES(3),(4)");
      await deny(client.query("SELECT id FROM orders ORDER BY id"), "RESULT_LIMIT");
      assert.ok((await audits()).some((event) => event.outcome === "result_limit" && event.rows === 0));
    } finally {
      await client.end();
    }
    const drift = await connect(port, file);
    try {
      const before = business().length;
      await admin.query("ALTER TABLE orders ADD COLUMN added integer");
      await deny(drift.query("SELECT id FROM orders WHERE id=1"), "CATALOG_CHANGED");
      assert.equal(business().length, before);
    } finally {
      await drift.end();
    }
  });
  await until(async () => (await api(path)).connection_state.state === "draft", 5000);
}

export async function verifyPostgresGuard(fixture) {
  const { dir, child, stop, until, port, cert, certKey, caPem, request, prefix, account } = fixture;
  assert.ok(process.env.VEILWAY_POSTGRES_BASEDIR, "Provide the PostgreSQL directory containing bin/initdb");
  const bin = join(resolve(process.env.VEILWAY_POSTGRES_BASEDIR), "bin");
  const env = {
    PATH: process.env.PATH,
    LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH,
    LANG: "C",
    LC_ALL: "C",
  };
  const data = join(dir, "guard-pg");
  const pwfile = join(dir, "pg-init-password");
  const password = randomBytes(24).toString("hex");
  await writeFile(pwfile, password + "\n", { mode: 0o600 });
  execFileSync(
    join(bin, "initdb"),
    [
      "-D",
      data,
      "-U",
      user,
      `--pwfile=${pwfile}`,
      "--auth-local=trust",
      "--auth-host=scram-sha-256",
      "--no-locale",
      "--encoding=UTF8",
    ],
    { env, timeout: 35000 },
  );
  const dbPort = await port();
  const server = child(
    join(bin, "postgres"),
    [
      "-D",
      data,
      "-h",
      "127.0.0.1",
      "-p",
      String(dbPort),
      "-k",
      dir,
      "-c",
      "ssl=on",
      "-c",
      `ssl_cert_file=${cert}`,
      "-c",
      `ssl_key_file=${certKey}`,
      "-c",
      "log_statement=all",
      "-c",
      "log_parameter_max_length=0",
    ],
    env,
  );
  const api = async (path, options = {}) => (await request(prefix + path, { ...account, ...options })).body;
  let admin;
  try {
    await until(() => {
      if (server.proc.exitCode !== null) throw new Error(server.output);
      return server.output.includes("database system is ready to accept connections");
    });
    execFileSync(
      join(bin, "psql"),
      [
        "-h",
        dir,
        "-p",
        String(dbPort),
        "-U",
        user,
        "-d",
        "postgres",
        "-XAqt",
        "-c",
        `CREATE DATABASE ${database}`,
      ],
      { env, timeout: 5000 },
    );
    admin = new pg.Client({ host: "127.0.0.1", port: dbPort, database, user, password, ssl: { ca: caPem } });
    await admin.connect();
    await baseline(admin);
    const config = {
      host: "127.0.0.1",
      port: dbPort,
      database,
      tls: true,
      tls_ca_pem: caPem,
      access_policy: {
        kind: "postgres_query_only",
        database,
        allow_catalog: true,
        tables: [{ name: "orders", columns: selected }],
        limits: { rows: 3, response_bytes: 65536, timeout_ms: 5000 },
      },
    };
    const app = await api("/applications", {
      method: "POST",
      code: 201,
      body: {
        name: "PostgreSQL superuser query-only",
        type_id: "postgres-tunnel",
        config,
        inline_credentials: { primary: { type: "password", username: user, password } },
        policy: { enabled: true, max_duration_seconds: 30 },
      },
    });
    const path = `/applications/${app.id}`;
    const catalog = await api(path + "/access-policy/catalog", {
      method: "POST",
      body: { expected_config_version: app.config_version },
    });
    assert.deepEqual(catalog.tables.find((t) => t.name === "orders")?.columns, [...selected, "private_note"]);
    assert.deepEqual(catalog.tables.map((t) => t.name).sort(), ["orders", "private_table"]);
    await api(path + "/check", { method: "POST", body: {} });
    await verifyClients(fixture, { app, bin, env, server, admin, api, path, config });
    assert.deepEqual((await admin.query(allowed)).rows, expected);
    if (process.env.VEILWAY_TEST_TEMPLATES === "1") return;
    console.log(
      "PASS: PostgreSQL superuser TLS control, psql and pg, zero upstream statements on denials, audit, narrowing and drift",
    );
  } finally {
    await admin?.end();
    await stop(server);
  }
}
