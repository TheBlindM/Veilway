// Invoked only inside the disposable TLS redis-server fixture. The admin and
// guarded clients deliberately use the same unrestricted default Redis account.
import assert from "node:assert/strict";
import { connect } from "node:net";
import { connect as connectTls } from "node:tls";
import { join } from "node:path";

function frame(args) {
  return "*" + args.length + "\r\n" + args.map(value =>
    "$" + Buffer.byteLength(value) + "\r\n" + value + "\r\n").join("");
}

function wire(socket) {
  socket.setTimeout(12000, () => socket.destroy(new Error("Redis fixture timeout")));
  const chunks = socket[Symbol.asyncIterator]();
  let buffer = Buffer.alloc(0);
  async function more() {
    const { done, value } = await chunks.next();
    assert.ok(!done, "missing Redis reply");
    buffer = Buffer.concat([buffer, value]);
  }
  async function receive() {
    while (buffer.indexOf("\r\n") === -1) await more();
    const end = buffer.indexOf("\r\n");
    const header = buffer.subarray(0, end).toString("utf8");
    buffer = buffer.subarray(end + 2);
    const n = Number(header.slice(1));
    if (header[0] === "$") {
      if (n === -1) return null;
      while (buffer.length < n + 2) await more();
      const value = buffer.subarray(0, n).toString("utf8");
      assert.equal(buffer.subarray(n, n + 2).toString(), "\r\n");
      buffer = buffer.subarray(n + 2);
      return value;
    }
    if (header[0] === "*" || header[0] === "%") {
      const result = [];
      for (let i = 0; i < n; i++) {
        result.push(await receive());
        if (header[0] === "%") result.push(await receive());
      }
      if (header[0] === "*") return result;
      const map = {};
      for (let i = 0; i < result.length; i += 2) map[result[i]] = result[i + 1];
      return map;
    }
    if (header === "_") return null;
    if (header[0] === ":") return n;
    if (header[0] === "+") return header.slice(1);
    assert.equal(header[0], "-");
    return header;
  }
  return {
    async call(...args) {
      socket.write(frame(args));
      return receive();
    },
    async pipeline(commands) {
      socket.write(commands.map(frame).join(""));
      const result = [];
      for (const _ of commands) result.push(await receive());
      return result;
    },
    close() { socket.destroy(); },
  };
}

async function counts(admin) {
  const stats = await admin.call("INFO", "commandstats");
  assert.match(stats, /cmdstat_set:/);
  return Object.fromEntries(Array.from(stats.matchAll(/cmdstat_([^:]+):calls=(\d+)/g),
    ([, name, n]) => [name, Number(n)]).filter(([name]) => name !== "info"));
}

async function seed(admin, password) {
  assert.equal(await admin.call("AUTH", password), "OK");
  assert.equal(await admin.call("SET", "app:visible", "wrong-database"), "OK");
  assert.equal(await admin.call("SELECT", "2"), "OK");
  assert.equal(await admin.call("SET", "app:visible", "readable-value"), "OK");
  assert.equal(await admin.call("SET", "private:secret", "out-of-scope"), "OK");
  assert.equal(await admin.call("HSET", "app:details", "field", "hash-value"), 1);
  assert.equal(await admin.call("SET", "app:large", "Z".repeat(4096)), "OK");
  assert.equal(await admin.call("HSET", "app:many", "a", "1", "b", "2", "c", "3"), 3);
  assert.equal(await admin.call("EVAL", "return 1", "0"), 1);
}

async function exercise(admin, client) {
  assert.equal(await client.call("PING"), "PONG");
  assert.equal(await client.call("SELECT", "2"), "OK");
  assert.equal(await client.call("GET", "app:visible"), "readable-value");
  assert.equal(await client.call("TYPE", "app:details"), "hash");
  assert.deepEqual(await client.call("MGET", "app:visible", "app:absent"), ["readable-value", null]);
  assert.deepEqual(await client.call("HMGET", "app:details", "field", "missing"), ["hash-value", null]);
  assert.equal(await client.call("EXISTS", "app:visible", "app:details"), 2);
  assert.equal(await client.call("HGET", "app:details", "field"), "hash-value");
  assert.deepEqual(await client.call("HGETALL", "app:details"), ["field", "hash-value"]);
  assert.match(await client.call("HGET", "app:visible", "field"), /^-ERR VW_UPSTREAM_ERROR /);
  const denied = [
    ["SET", "app:visible", "rejected-marker"],
    ["DEL", "app:visible"],
    ["GET", "private:secret"],
    ["MGET", "app:visible", "private:secret"],
    ["EXISTS", "private:secret", "app:visible"],
    ["MGET", "app:visible", "app:visible", "app:visible"],
    ["TTL", "app:visible"],
    ["GET", "APP:visible"],
    ["EVAL", "return 1", "0"],
    ["CLIENT", "SETNAME", "rejected-marker"],
    ["SELECT", "0"],
    ["MULTI"],
    ["AUTH", "rejected-marker"],
    ["HELLO", "3", "AUTH", "default", "rejected-marker"],
    ["SCAN", "0"],
    ["KEYS", "*"],
    ["CONFIG", "GET", "maxmemory"],
    ["unknown-rejected-marker", "app:visible"],
  ];
  const before = await counts(admin);
  const answers = await client.pipeline([...denied, ["PING"]]);
  assert.equal(answers.pop(), "PONG");
  for (const answer of answers) assert.match(answer, /^-NOPERM VW_[A-Z_]+ \([0-9a-f-]+\)$/);
  assert.match(answers[0], /WRITE_DENIED/);
  assert.match(answers[3], /RESOURCE_DENIED/);
  assert.match(answers[5], /QUERY_LIMIT/);
  assert.deepEqual(await counts(admin), before, "denials and PING must generate no upstream command");
  assert.equal(await client.call("GET", "app:visible"), "readable-value");
  assert.equal(await admin.call("GET", "app:visible"), "readable-value");
  assert.equal(await admin.call("GET", "private:secret"), "out-of-scope");
  assert.match(await client.call("GET", "app:large"), /^-ERR VW_RESULT_LIMIT /);
  return answers;
}

export async function verifyRedisGuard({ redisBin, redisPort, password, caPem, request, prefix,
  account, withTunnel, redisPassword, child }) {
  const api = async (path, options = {}) => (await request(prefix + path, { ...account, ...options })).body;
  const admin = wire(connectTls({ host: "127.0.0.1", port: redisPort, ca: caPem }));
  try {
    await seed(admin, password);
    const config = {
      host: "127.0.0.1", port: redisPort, tls: true, tls_ca_pem: caPem,
      ...(process.env.VEILWAY_TEST_TEMPLATES==="1" && {permission_template:{
        id:"redis-single", version:1,follow:true,overrides:{deny:[],approve:[],ai:false},
      }}),
      access_policy: {
        kind: "redis_query_only", database: 2, key_prefixes: ["app:"],
        commands: ["GET", "MGET", "TYPE", "EXISTS", "HGET", "HMGET", "HGETALL"],
        limits: { rows: 2, response_bytes: 1024, timeout_ms: 5000 },
      },
    };
    const app = await api("/applications", { method: "POST", code: 201, body: {
      name: "Redis guard", type_id: "redis-tunnel", config,
      inline_credentials: { primary: { type: "password", username: "default", password } },
      policy: { enabled: true, max_duration_seconds: 30 },
    } });
    await api("/applications/" + app.id + "/check", { method: "POST", body: {} });
    await withTunnel(app.id, async (port, file) => {
      const temporary = await redisPassword(file);
      const local = () => wire(connect(Number(port), "127.0.0.1"));
      const client = local();
      let denied;
      try {
        assert.equal(await client.call("AUTH", temporary), "OK");
        if(process.env.VEILWAY_TEST_TEMPLATES==="1"){
          assert.equal(await client.call("GET","app:visible"),"readable-value");
          const before=await counts(admin);
          assert.match(await client.call("MGET","app:visible"),/VW_TEMPLATE_DENIED/);
          assert.match(await client.call("HGET","app:details","field"),/VW_TEMPLATE_DENIED/);
          assert.deepEqual(await counts(admin),before);
          console.log("PASS: Redis single-key template with denied multi-key and hash reads");
          return;
        }
        denied = await exercise(admin, client);
      } finally { client.close(); }
      const resp3 = local();
      try {
        const hello = await resp3.call("HELLO", "3", "AUTH", "default", temporary);
        assert.equal(hello.proto, 3);
        assert.deepEqual(await resp3.call("MGET", "app:visible", "app:missing"), ["readable-value", null]);
        assert.deepEqual(await resp3.call("HGETALL", "app:details"), { field: "hash-value" });
        assert.match(await resp3.call("HGETALL", "app:many"), /^-ERR VW_RESULT_LIMIT /);
      } finally { resp3.close(); }
      for (const mode of ["-2", "-3"]) {
        const cli = child(join(redisBin, "redis-cli"),
          [mode, "-h", "127.0.0.1", "-p", port, "-n", "2", "--raw", "GET", "app:visible"],
          { PATH: process.env.PATH, LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH, REDISCLI_AUTH: temporary }, 8000);
        assert.equal(await cli.done, 0, cli.output);
        assert.equal(cli.output.trim(), "readable-value");
      }
      const audit = await api("/operation-audits?application_id=" + app.id + "&protocol=redis");
      assert.ok(audit.every(e => e.protocol === "redis" && e.operation === "redis_command"));
      assert.ok(audit.some(e => e.statement_kind === "GET" && e.outcome === "success"));
      assert.equal(audit.filter(e => e.outcome === "result_limit").length, 2);
      for (const answer of denied) {
        const id = answer.match(/\(([\da-f-]+)\)/)[1];
        assert.ok(audit.some(e => e.id === id && e.decision === "deny" && e.outcome === "not_sent"));
      }
      for (const marker of [password, temporary, "app:visible", "private:secret", "readable-value",
        "hash-value", "out-of-scope", "rejected-marker"]) {
        assert.ok(!JSON.stringify(audit).includes(marker), "Redis audit leaked a key, command argument or result");
      }
    });
    if (process.env.VEILWAY_TEST_TEMPLATES === "1") return;
    console.log("PASS: Redis unrestricted TLS account, RESP2/3, fixed database, key and command checks, no upstream calls on denial, bounded results and redacted audits");
  } finally { admin.close(); }
}
