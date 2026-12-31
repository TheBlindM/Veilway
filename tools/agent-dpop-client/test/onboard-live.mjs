// End-to-end live wire test: CLI `onboard scan` -> DPoP `onboard stage` ->
// Browser Console zero-echo review & commit -> CLI automatic wakeup & ADR-0027/0028 verification.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createCipheriv, randomBytes } from "node:crypto";
import { chmod, copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { runOnboardScan } from "../onboard.mjs";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const binary = process.env.VEILWAY_SERVER_BIN || join(root, "target/debug/veilway-server");
const cli = fileURLToPath(new URL("../agent.mjs", import.meta.url));
const fixture = fileURLToPath(new URL("./fixtures/", import.meta.url));
const directory = await mkdtemp(join(tmpdir(), "veilway-onboard-live-"));
const children = [],
  servers = [];

const TSHELL_AAD = Buffer.from("t-shell.local-secret.v2", "utf8");
function encryptTShell(key, plain) {
  const nonce = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, nonce);
  c.setAAD(TSHELL_AAD);
  const enc = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  const tag = c.getAuthTag();
  const b64u = (b) => b.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `tsv2.${b64u(nonce)}.${b64u(Buffer.concat([enc, tag]))}`;
}

function child(command, args, options = {}) {
  const proc = spawn(command, args, { stdio: ["pipe", "pipe", "pipe"], ...options });
  children.push(proc);
  let stdout = "",
    stderr = "";
  proc.stdout.on("data", (d) => (stdout += d));
  proc.stderr.on("data", (d) => (stderr += d));
  const complete = new Promise((done) => {
    proc.once("error", () => done({ code: -1, stdout, stderr }));
    proc.once("close", (code) => done({ code, stdout, stderr }));
  });
  return { proc, complete, getStdout: () => stdout, getStderr: () => stderr };
}

async function reservePort() {
  const s = net.createServer();
  s.listen(0, "127.0.0.1");
  await once(s, "listening");
  const p = s.address().port;
  await new Promise((r) => s.close(r));
  return p;
}

function request(url, { method = "GET", headers = {}, body, ca } = {}) {
  return new Promise((done, reject) => {
    const transport = url.startsWith("https:") ? https : http;
    if (body !== undefined) headers = { ...headers, "Content-Length": Buffer.byteLength(body) };
    const req = transport.request(
      url,
      { method, headers, ca, rejectUnauthorized: true, timeout: 15000 },
      async (res) => {
        const chunks = [];
        for await (const c of res) chunks.push(c);
        done({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) });
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

async function until(fn, ms = 20000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await fn()) return;
    await delay(100);
  }
  throw new Error("Timed out waiting for condition");
}

try {
  const cert = await readFile(join(fixture, "localhost.crt"));
  const tlsKey = await readFile(join(fixture, "localhost.key"));
  const port = await reservePort();
  const tls = https.createServer({ key: tlsKey, cert }, (req, res) => {
    const backend = http.request(
      {
        hostname: "127.0.0.1",
        port,
        method: req.method,
        path: req.url,
        headers: { ...req.headers, connection: "close" },
      },
      (back) => {
        res.writeHead(back.statusCode, back.headers);
        back.pipe(res);
      },
    );
    backend.on("error", () => {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(backend);
  });
  servers.push(tls);
  tls.listen(0, "127.0.0.1");
  await once(tls, "listening");
  const origin = `https://127.0.0.1:${tls.address().port}`;

  const signerPath = join(directory, "issuer.pem");
  const publicPath = join(directory, "issuer-public.pem");
  const keyringPath = join(directory, "keyring.json");
  await copyFile(join(root, "fixtures/agent-identity/rsa-private.pem"), signerPath);
  await chmod(signerPath, 0o600);
  await copyFile(join(root, "fixtures/agent-identity/rsa-public.pem"), publicPath);
  await writeFile(
    keyringPath,
    JSON.stringify({
      active_kid: "fixture",
      signing_private_key_file: signerPath,
      verification_keys: [{ kid: "fixture", public_key_pem_file: publicPath }],
    }),
    { mode: 0o600 },
  );

  const gateway = child(binary, [], {
    cwd: directory,
    env: {
      PATH: process.env.PATH,
      VEILWAY_LISTEN_ADDR: `127.0.0.1:${port}`,
      VEILWAY_DATABASE_URL: `sqlite://${join(directory, "gateway.db")}`,
      VEILWAY_MASTER_KEY: "3b".repeat(32),
      VEILWAY_ADMIN_AUTH_MODE: "local",
      VEILWAY_DEV_MODE: "true",
      VEILWAY_AGENT_ISSUER: "https://issuer.test",
      VEILWAY_AGENT_AUDIENCE: "https://gateway.test",
      VEILWAY_AGENT_PUBLIC_BASE_URL: origin,
      VEILWAY_AGENT_KEYRING_PATH: keyringPath,
      RUST_LOG: "error",
    },
  });

  await until(async () => {
    try {
      return (await request(`http://127.0.0.1:${port}/readyz`)).status === 200;
    } catch {
      return false;
    }
  });

  // 1. Setup human owner account.
  const setup = await request(origin + "/api/v1/auth/setup", {
    method: "POST",
    headers: { Origin: origin, "Content-Type": "application/json" },
    body: JSON.stringify({
      username: "owner",
      display_name: "Owner",
      password: "Public-owner-fixture-password-123",
    }),
    ca: cert,
  });
  assert.equal(setup.status, 201);
  const cookie = setup.headers["set-cookie"][0].split(";")[0];
  const owner = JSON.parse(setup.body).user;
  const session = JSON.parse(
    (await request(origin + "/api/v1/auth/session", { headers: { Cookie: cookie }, ca: cert })).body,
  );
  const csrf = session.csrf_token;
  const admin = async (path, method = "GET", data) => {
    const res = await request(origin + "/api/v1" + path, {
      method,
      headers: {
        Cookie: cookie,
        Origin: origin,
        "X-CSRF-Token": csrf,
        "Content-Type": "application/json",
      },
      body: data === undefined ? undefined : JSON.stringify(data),
      ca: cert,
    });
    assert.ok(res.status >= 200 && res.status < 300, `HTTP ${res.status} on ${path}: ${res.body}`);
    return res.body.length ? JSON.parse(res.body) : null;
  };

  // Pre-create one existing SSH application in Personal Scope to test Q14 incremental conflict detection!
  const personal = `/workspaces/ws-${owner.id}`;
  const closedSshPort = await reservePort();
  await admin(personal + "/applications", "POST", {
    name: "Existing Bastion",
    type_id: "ssh-tunnel",
    save_as_draft: true,
    config: { host: "127.0.0.1", port: closedSshPort, user: "ops", authentication: "password" },
  });

  // 2. Pair the device via MCP & verify `cli_entry` is returned in `veilway_status`!
  const stateDir = join(directory, "agent-state");
  const agentEnv = {
    PATH: process.env.PATH,
    VEILWAY_OPEN_BROWSER: "0",
    NODE_EXTRA_CA_CERTS: join(fixture, "localhost.crt"),
    VEILWAY_URL: origin,
    VEILWAY_USER_ID: owner.id,
    VEILWAY_CLIENT_TYPE: "antigravity",
    VEILWAY_STATE_DIR: stateDir,
  };
  const mcp = child(process.execPath, [cli, "connect"], { env: agentEnv });
  mcp.proc.stdin.write(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "agy", version: "1" } },
    }) + "\n",
  );
  await until(() => mcp.getStdout().includes('"id":1'));
  let reqId = 2;
  async function callStatus() {
    const id = reqId++;
    mcp.proc.stdin.write(
      JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "veilway_status", arguments: {} } }) +
        "\n",
    );
    await until(() => mcp.getStdout().includes(`"id":${id}`));
    const line = mcp
      .getStdout()
      .trim()
      .split("\n")
      .find((l) => l.includes(`"id":${id}`));
    return JSON.parse(JSON.parse(line).result.content[0].text);
  }
  let st;
  await until(async () => {
    st = await callStatus();
    return st.status === "ENROLLMENT_PENDING";
  });
  assert.equal(st.cli_entry, cli);
  const enrollment = await admin("/device-enrollments/lookup", "POST", { user_code: st.user_code });
  await admin(`/device-enrollments/${enrollment.id}/approve`, "POST", {
    expected_version: enrollment.version,
  });
  await until(async () => (await callStatus()).status === "ENROLLED");

  // 3. Create T-Shell fixture with 2 new servers sharing 1 password + 1 duplicate of Existing Bastion.
  const tshellDir = join(directory, "tshell");
  await mkdir(tshellDir, { recursive: true });
  const vKey = randomBytes(32);
  await writeFile(join(tshellDir, "vault.key"), vKey, { mode: 0o600 });
  const sharedSecret = "LIVE_WIRE_SHARED_SECRET_PW_8899";
  const db = new DatabaseSync(join(tshellDir, "local.db"));
  db.exec(`
    CREATE TABLE "group" (id TEXT PRIMARY KEY, name TEXT);
    CREATE TABLE session (id TEXT PRIMARY KEY, session_name TEXT, group_id TEXT);
    CREATE TABLE ssh_session (session_id TEXT PRIMARY KEY, ip TEXT, port INTEGER, username TEXT, auth_type INTEGER, pwd TEXT, proxy_type INTEGER);
  `);
  db.prepare(`INSERT INTO "group" VALUES ('g1', '运维核心')`).run();
  db.prepare(`INSERT INTO session VALUES ('s1', 'App Node 1', 'g1'), ('s2', 'App Node 2', 'g1'), ('s3', 'Dup Bastion', 'g1')`).run();
  const port1 = await reservePort();
  const port2 = await reservePort();
  db.prepare(`INSERT INTO ssh_session VALUES ('s1', '127.0.0.1', ?, 'deploy', 0, ?, 0)`).run(
    port1,
    encryptTShell(vKey, sharedSecret),
  );
  db.prepare(`INSERT INTO ssh_session VALUES ('s2', '127.0.0.1', ?, 'deploy', 0, ?, 0)`).run(
    port2,
    encryptTShell(vKey, sharedSecret),
  );
  db.prepare(`INSERT INTO ssh_session VALUES ('s3', '127.0.0.1', ?, 'ops', 0, ?, 0)`).run(
    closedSshPort,
    encryptTShell(vKey, "OTHER_DUP_SECRET_9911"),
  );
  db.close();

  process.env.VEILWAY_STATE_DIR = stateDir;
  const scanRes = await runOnboardScan(
    { origin, userId: owner.id, mode: "cli" },
    {
      tshell: { tshellDir },
      openssh: { home: directory, sshDir: join(directory, "empty-ssh") },
      tabby: { configPath: join(directory, "none.yaml") },
      finalshell: { connDirs: [] },
      windterm: { profileRoots: [] },
      termius: { dataDirs: [] },
    },
  );
  assert.equal(scanRes.candidate_count, 3);
  assert.ok(!JSON.stringify(scanRes).includes(sharedSecret));
  const sharedTag = scanRes.candidates[0].cred_tag;
  assert.equal(scanRes.candidates[1].cred_tag, sharedTag);

  // 4. Launch `veilway onboard stage` in real wait mode!
  const stagePayload = JSON.stringify({
    items: [
      { handle: "cand_01", suggested_name: "核心节点 A", suggested_group: "运维核心" },
      { handle: "cand_02", suggested_name: "核心节点 B", suggested_group: "运维核心/华东生产" },
      { handle: "cand_03", suggested_name: "重复跳板" },
    ],
    credentials: {
      [sharedTag]: { suggested_name: "核心集群通用密码" },
    },
  });
  const stageProc = child(process.execPath, [cli, "onboard", "stage", "--json", stagePayload, "--no-unlock"], {
    env: agentEnv,
  });

  await until(() => stageProc.getStderr().includes("Confirm: "));

  // 5. Browser Console checks pending list & detail (asserting ZERO secret echo!) and commits!
  const pendingList = await admin("/onboarding/batches");
  assert.equal(pendingList.length, 1);
  const batchId = pendingList[0].id;
  const detailRaw = (
    await request(`${origin}/api/v1/onboarding/batches/${batchId}`, {
      headers: { Cookie: cookie },
      ca: cert,
    })
  ).body.toString("utf8");
  assert.ok(!detailRaw.includes(sharedSecret), "Gateway detail API must NEVER echo staged secrets");
  const detail = JSON.parse(detailRaw);
  assert.ok(detail.existing_conflicts.cand_03, "Gateway must detect existing Personal Scope conflict");

  await admin(`/onboarding/batches/${batchId}/commit`, "POST", {
    items: [
      { item_id: "cand_01", decision: "import", name: "核心节点 A", group_name: "运维核心" },
      { item_id: "cand_02", decision: "import", name: "核心节点 B", group_name: "运维核心/华东生产" },
      { item_id: "cand_03", decision: "skip" },
    ],
    credentials: {
      [sharedTag]: { name: "核心集群通用密码" },
    },
  });

  // 6. Verify waiting CLI automatically receives committed outcomes & exits 0!
  const finished = await stageProc.complete;
  assert.equal(finished.code, 0, `stage stderr: ${finished.stderr}`);
  const finalJson = JSON.parse(finished.stdout);
  assert.equal(finalJson.status, "committed");
  assert.equal(finalJson.outcomes.length, 3);
  assert.equal(finalJson.outcomes[0].action, "created_draft");
  assert.equal(finalJson.outcomes[1].action, "created_draft");
  assert.equal(finalJson.outcomes[2].action, "skipped");

  // Verify ADR-0027 reusable Credential, Application Group, and ADR-0028 allow_sftp=false!
  const creds = await admin(personal + "/credentials");
  assert.equal(creds.length, 1);
  assert.equal(creds[0].name, "核心集群通用密码");
  const groups = await admin(personal + "/application-groups");
  assert.ok(groups.some((g) => g.path === "运维核心" && g.depth === 1));
  assert.ok(groups.some((g) => g.path === "运维核心/华东生产" && g.depth === 2));
  const createdApp = await admin(`${personal}/applications/${finalJson.outcomes[0].application_id}`);
  assert.equal(createdApp.config.allow_sftp, false);
  assert.equal(createdApp.config.allow_agent_forwarding, false);
  assert.equal(createdApp.policy.enabled, false);

  mcp.proc.stdin.end();
  await mcp.complete;
  console.log(JSON.stringify({ status: "passed", batch_id: batchId, reusable_credentials: 1 }));
} finally {
  for (const p of children) if (p.exitCode === null) p.kill("SIGTERM");
  await delay(100);
  for (const p of children) if (p.exitCode === null) p.kill("SIGKILL");
  for (const s of servers) {
    s.closeAllConnections?.();
    s.close();
  }
  await rm(directory, { recursive: true, force: true });
}
