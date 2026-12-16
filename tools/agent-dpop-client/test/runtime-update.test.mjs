import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execute = promisify(execFile);
const launcher = fileURLToPath(new URL("../launcher.mjs", import.meta.url));
const stdio = new URL("../stdio.mjs", import.meta.url).href;
const updates = new URL("../runtime-update.mjs", import.meta.url).href;
const api = "/api/v1/agent-runtime/";

async function pack(directory, version, broken = false) {
  const source = join(directory, version);
  await mkdir(source);
  await writeFile(join(source, "package.json"), JSON.stringify({
    name: "@veilway/agent", version, type: "module", files: ["agent.mjs"],
  }));
  await writeFile(join(source, "agent.mjs"), broken ? 'throw new Error("Fixture startup failed");' : [
    "import { runDeviceStdio } from " + JSON.stringify(stdio) + ";",
    "import { managedRuntime } from " + JSON.stringify(updates) + ";",
    'if (process.argv[2] === "inspect") console.log(' + JSON.stringify(version) + ");",
    "else await runDeviceStdio({ status: async () => ({ status: 'ENROLLED', installation_id: 'fixture' }),",
    "  context: async () => undefined, close() {} },",
    "  managedRuntime(process.env.VEILWAY_URL, process.env.VEILWAY_RUNNING_AGENT_DIGEST));",
  ].join("\n"));
  const npm = process.env.npm_execpath;
  const command = npm ? process.execPath : "npm";
  const { stdout } = await execute(command, [
    ...(npm ? [npm] : []), "pack", "--ignore-scripts", "--json", "--offline",
  ], { cwd: source });
  const [{ filename }] = JSON.parse(stdout);
  const bytes = await readFile(join(source, filename));
  return { bytes, version, digest: createHash("sha256").update(bytes).digest("hex") };
}

test("terminal Agent updates are verified, activated after restart and recoverable", {
  timeout: 30000,
  skip: process.platform === "win32" && !process.env.npm_execpath,
}, async t => {
  const dir = await mkdtemp(join(tmpdir(), "veilway-runtime-"));
  let server;
  let child;
  t.after(async () => {
    child?.kill();
    server?.closeAllConnections();
    if (server?.listening) await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  });
  const first = await pack(dir, "1.0.0");
  const second = await pack(dir, "1.0.1");
  const broken = await pack(dir, "1.0.2", true);
  let latest = first, corrupt = false, downloads = 0;
  server = createServer((request, response) => {
    const packagePath = api + latest.digest + ".tgz";
    if (request.url === api + "settings") {
      response.end(JSON.stringify({
        public_origin: origin, runtime_version: latest.version, export_ready: true,
        runtime_package_url: origin + packagePath,
      }));
    } else if (request.url === packagePath) {
      downloads++;
      response.end(corrupt ? Buffer.from("corrupt package") : latest.bytes);
    } else response.writeHead(404).end();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const origin = "http://127.0.0.1:" + server.address().port;
  const env = { ...process.env, VEILWAY_URL: origin, VEILWAY_STATE_DIR: join(dir, "state"),
    npm_config_cache: join(dir, "npm"), npm_config_offline: "true" };
  const inspect = async () => (await execute(process.execPath, [launcher, "inspect"], { env })).stdout.trim();
  const maintain = async (method, ...args) => JSON.parse((await execute(process.execPath, [
    "--input-type=module", "-e",
    `import { managedRuntime } from ${JSON.stringify(updates)};
     const runtime = managedRuntime(process.env.VEILWAY_URL, ${JSON.stringify(first.digest)});
     console.log(JSON.stringify(await runtime[${JSON.stringify(method)}](...${JSON.stringify(args)})));`,
  ], { env })).stdout);
  assert.equal(await inspect(), first.version);
  latest = second;
  assert.equal(await inspect(), first.version);
  assert.equal(downloads, 1, "launch must wait for approval before downloading an update");

  child = spawn(process.execPath, [launcher, "connect"], { env, stdio: ["pipe", "pipe", "pipe"] });
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  function send(message) { child.stdin.write(JSON.stringify({ jsonrpc: "2.0", ...message }) + "\n"); }
  async function next(match) {
    for (;;) {
      const item = await lines.next();
      assert.ok(!item.done, "MCP adapter stopped early");
      const message = JSON.parse(item.value);
      if (match(message)) return message;
    }
  }
  async function call(id, name, args) {
    send({ id, method: "tools/call", params: { name, arguments: args } });
    const { result } = await next(message => message.id === id);
    return { ...result, data: JSON.parse(result.content[0].text) };
  }
  send({ id: 1, method: "initialize" });
  assert.deepEqual((await next(message => message.id === 1)).result.capabilities.logging, {});
  send({ method: "notifications/initialized" });
  const notice = await next(message => message.method === "notifications/message");
  assert.equal(notice.params.data.digest, second.digest);
  assert.equal(notice.params.data.state, "available");
  assert.equal((await call(2, "veilway_status", {})).data.update.digest, second.digest);
  assert.equal((await call(3, "veilway_update", { confirmed_digest: second.digest })).isError, true);
  await assert.rejects(execute(process.execPath, [launcher, "update", second.digest], { env }), /interactive terminal/);
  await assert.rejects(maintain("update", first.digest), /available release changed/);
  assert.equal(downloads, 1);
  corrupt = true;
  await assert.rejects(maintain("update", second.digest), /could not be verified/);
  assert.equal(await inspect(), first.version);
  corrupt = false;
  assert.equal((await maintain("update", second.digest)).state, "restart_required");
  assert.equal((await call(6, "veilway_status", {})).data.update.state, "restart_required");
  assert.equal(await inspect(), second.version);
  latest = broken;
  assert.equal((await maintain("update", broken.digest)).state, "restart_required");
  await assert.rejects(inspect(), /rollback command/);
  assert.equal((await maintain("rollback")).digest, first.digest);
  assert.equal(await inspect(), first.version);
  child.stdin.end();
  assert.equal((await once(child, "close"))[0], 0);
  child = undefined;
});

test("launcher verifies HTTPS private CA via inline npm_config_ca and rejects untrusted TLS", {
  timeout: 30000,
  skip: process.platform === "win32" && !process.env.npm_execpath,
}, async t => {
  const dir = await mkdtemp(join(tmpdir(), "veilway-https-ca-"));
  let server;
  t.after(async () => {
    server?.closeAllConnections();
    if (server?.listening) await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  });
  await execute("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-keyout", join(dir, "ca.key"), "-out", join(dir, "ca.crt"),
    "-days", "1", "-subj", "/CN=Veilway Test Root CA",
  ]);
  await execute("openssl", [
    "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-keyout", join(dir, "leaf.key"), "-out", join(dir, "leaf.csr"),
    "-subj", "/CN=127.0.0.1",
  ]);
  await writeFile(
    join(dir, "ext.cnf"),
    "subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n",
  );
  await execute("openssl", [
    "x509", "-req", "-in", join(dir, "leaf.csr"),
    "-CA", join(dir, "ca.crt"), "-CAkey", join(dir, "ca.key"), "-CAcreateserial",
    "-out", join(dir, "leaf.crt"), "-days", "1", "-extfile", join(dir, "ext.cnf"),
  ]);
  const caPem = await readFile(join(dir, "ca.crt"), "utf8");
  const release = await pack(dir, "1.2.3");
  let origin;
  server = createHttpsServer({
    key: await readFile(join(dir, "leaf.key")),
    cert: await readFile(join(dir, "leaf.crt")),
  }, (request, response) => {
    const packagePath = api + release.digest + ".tgz";
    if (request.url === api + "settings") {
      response.end(JSON.stringify({
        public_origin: origin,
        runtime_version: release.version,
        export_ready: true,
        runtime_package_url: origin + packagePath,
        ca_cert_pem: caPem,
      }));
    } else if (request.url === packagePath) {
      response.end(release.bytes);
    } else response.writeHead(404).end();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  origin = "https://127.0.0.1:" + server.address().port;
  const baseEnv = {
    ...process.env,
    VEILWAY_URL: origin,
    VEILWAY_STATE_DIR: join(dir, "state"),
    npm_config_cache: join(dir, "npm"),
    npm_config_offline: "true",
  };
  delete baseEnv.NODE_EXTRA_CA_CERTS;
  delete baseEnv.npm_config_ca;
  delete baseEnv.VEILWAY_CA_CERT;
  await assert.rejects(
    execute(process.execPath, [launcher, "inspect"], { env: baseEnv }),
    /could not start/,
  );
  const { stdout } = await execute(process.execPath, [launcher, "inspect"], {
    env: { ...baseEnv, npm_config_ca: caPem },
  });
  assert.equal(stdout.trim(), "1.2.3");
});
