import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { identityStore } from "../local-identity.mjs";

function run(args, env, input = "") {
  return new Promise((done, reject) => {
    const child = spawn(
      process.execPath,
      [resolve("tools/agent-dpop-client/agent.mjs"), ...args],
      { env: { ...process.env, ...env }, stdio: ["pipe", "pipe", "pipe"] },
    );
    let stdout = "",
      stderr = "";
    child.stdout.on("data", (b) => (stdout += b));
    child.stderr.on("data", (b) => (stderr += b));
    child.on("error", reject);
    child.on("close", (code) => done({ code, stdout, stderr }));
    child.stdin.end(input);
  });
}
test("status explains an unregistered installation without requiring a private MCP configuration", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "veilway-login-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const result = await run(["status"], {
    VEILWAY_URL: "http://127.0.0.1:9",
    VEILWAY_WORKSPACE: "ops",
    VEILWAY_STATE_DIR: root,
    VEILWAY_CONNECTION_CONFIG: "",
  });
  assert.equal(result.code, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).status, "NOT_ENROLLED");
  assert.ok(!/PRIVATE KEY|vwd_|vwk_|vwe_/.test(result.stdout + result.stderr));
});

test("an unregistered MCP host initializes and sees login tools without waiting for browser approval", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "veilway-host-login-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = [
    {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-06-18",
        capabilities: {},
        clientInfo: { name: "codex", version: "1" },
      },
    },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
  ]
    .map((v) => JSON.stringify(v) + "\n")
    .join("");
  const result = await run(
    ["connect"],
    {
      VEILWAY_URL: "http://127.0.0.1:9",
      VEILWAY_WORKSPACE: "ops",
      VEILWAY_STATE_DIR: root,
      VEILWAY_CONNECTION_CONFIG: "",
    },
    input,
  );
  assert.equal(result.code, 0, result.stderr);
  const replies = result.stdout.trim().split("\n").map(JSON.parse);
  assert.equal(
    replies.find((v) => v.id === 1).result.protocolVersion,
    "2025-06-18",
  );
  assert.deepEqual(
    replies.find((v) => v.id === 2).result.tools.map((t) => t.name),
    ["veilway.status", "veilway.login"],
  );
  assert.ok(!/PRIVATE KEY|vwd_|vwk_|vwe_/.test(result.stdout + result.stderr));
});

for (const [phase, status] of [
  ["revoked", "INSTALLATION_REVOKED"],
  ["expired", "INSTALLATION_EXPIRED"],
]) {
  test(`explicit MCP login requests a new device after the old one is ${phase}`, async (t) => {
    const root = await mkdtemp(join(tmpdir(), "veilway-repairing-"));
    t.after(() => rm(root, { recursive: true, force: true }));
    const user = randomUUID();
    const nextDevice = { id: randomUUID(), owner_user_id: user, status: "active" };
    const registrations = [];
    let approved = false;
    const server = createServer(async (request, response) => {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const body = JSON.parse(Buffer.concat(chunks));
      response.setHeader("content-type", "application/json");
      if (request.url === "/api/v1/device-enrollments") {
        registrations.push(body.registration_id);
        response.end(JSON.stringify({
          enrollment_id: "fresh-enrollment",
          verification_uri: origin + "/device",
          user_code: "ABCD-EFGH",
          device_code: body.device_code,
          expires_in: 300,
          interval: 5,
        }));
      } else {
        assert.equal(request.url, "/api/v1/device-enrollments/token");
        response.end(JSON.stringify(approved
          ? { status: "approved", installation: nextDevice }
          : { status: "pending", interval: 5 }));
      }
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    t.after(() => {
      server.closeAllConnections();
      return new Promise((done) => server.close(done));
    });
    const origin = `http://127.0.0.1:${server.address().port}`;
    const store = identityStore(origin, undefined, root, user);
    const old = { ...store.fresh(), phase, installation: { id: randomUUID(), owner_user_id: user } };
    await store.locked(({ write }) => write(old));
    const env = {
      VEILWAY_URL: origin,
      VEILWAY_USER_ID: user,
      VEILWAY_STATE_DIR: root,
      VEILWAY_CONNECTION_CONFIG: "",
      VEILWAY_OPEN_BROWSER: "0",
    };
    async function mcp(...tools) {
      const input = [
        { jsonrpc: "2.0", id: 1, method: "initialize", params: {
          protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "fixture", version: "1" },
        } },
        ...tools.map((name, index) => ({
          jsonrpc: "2.0", id: index + 2, method: "tools/call", params: { name },
        })),
      ].map((message) => JSON.stringify(message) + "\n").join("");
      const result = await run(["connect"], env, input);
      assert.equal(result.code, 0, result.stderr);
      const replies = result.stdout.trim().split("\n").map(JSON.parse);
      return tools.map((_, index) => {
        const reply = replies.find((message) => message.id === index + 2);
        assert.ok(reply);
        assert.equal(reply.error, undefined, reply.error?.message);
        return JSON.parse(reply.result.content[0].text);
      });
    }

    assert.equal((await mcp("veilway.status"))[0].status, status);
    assert.deepEqual(registrations, []);
    const [first, repeated, pending] = await mcp("veilway.login", "veilway.login", "veilway.status");
    for (const reply of [first, repeated, pending]) {
      assert.equal(reply.status, "ENROLLMENT_PENDING");
      assert.equal(reply.verification_uri_complete, origin + "/device#code=ABCD-EFGH");
    }
    assert.equal(registrations.length, 1);
    assert.notEqual(registrations[0], old.registration_id);
    assert.equal((await store.snapshot()).installation, undefined);

    approved = true;
    const login = await run(["login"], env);
    assert.equal(login.code, 0, login.stderr);
    assert.equal((await mcp("veilway.status"))[0].installation_id, nextDevice.id);
    assert.equal(registrations.length, 1);
  });
}

test(
  "Windows rejects a private identity file with an explicit foreign read ACL",
  { skip: process.platform !== "win32" },
  async (t) => {
    const { identityStore } = await import("../local-identity.mjs");
    const { readdir } = await import("node:fs/promises");
    const { promisify } = await import("node:util");
    const { execFile } = await import("node:child_process");
    const root = await mkdtemp(join(tmpdir(), "veilway-acl-"));
    t.after(() => rm(root, { recursive: true, force: true }));
    const store = identityStore("http://127.0.0.1:9", "ops", root);
    await store.locked(async ({ write }) => write(store.fresh()));
    assert.equal((await store.snapshot()).phase, "pending");
    const path = join(root, (await readdir(root))[0], "identity.json");
    await promisify(execFile)(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        `
    $ErrorActionPreference='Stop';$acl=Get-Acl -LiteralPath $env:VEILWAY_TEST_ACL_PATH;
    $sid=New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0');
    $rule=New-Object System.Security.AccessControl.FileSystemAccessRule($sid,'Read','Allow');
    $acl.AddAccessRule($rule);Set-Acl -LiteralPath $env:VEILWAY_TEST_ACL_PATH -AclObject $acl;
  `,
      ],
      {
        windowsHide: true,
        env: { ...process.env, VEILWAY_TEST_ACL_PATH: path },
      },
    );
    await assert.rejects(
      store.snapshot(),
      "the file itself must be protected, not just its parent",
    );
  },
);

test("two Veilway accounts on one OS account do not inherit each other's device profile", async (t) => {
  const { identityStore } = await import("../local-identity.mjs");
  const root = await mkdtemp(join(tmpdir(), "veilway-account-profiles-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const first = identityStore("http://127.0.0.1:9", "shared", root, "00000000-0000-4000-8000-000000000001");
  const second = identityStore("http://127.0.0.1:9", "shared", root, "00000000-0000-4000-8000-000000000002");
  await first.locked(async ({write}) => write(first.fresh()));
  assert.equal(Boolean(await second.snapshot()), false);
  assert.equal((await first.snapshot()).phase, "pending");
});
