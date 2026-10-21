import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawn } from "node:child_process";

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
