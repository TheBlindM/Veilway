import test from "node:test";
import assert from "node:assert/strict";
import https from "node:https";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import { resolveHostClient } from "../host-client.mjs";

const fixture = fileURLToPath(new URL("./fixtures/", import.meta.url));
const agentCli = fileURLToPath(new URL("../agent.mjs", import.meta.url));

test("resolveHostClient prioritizes explicit VEILWAY_CLIENT_TYPE over host environment, parent path, and MCP clientInfo", () => {
  assert.equal(
    resolveHostClient({
      env: {
        VEILWAY_CLIENT_TYPE: "custom-runner",
        __CFBundleIdentifier: "com.google.antigravity",
        ANTIGRAVITY_AGENT: "1",
      },
      parentCommand: "/Applications/WorkBuddy.app/Contents/Resources/app.asar.unpacked/cli/bin/codebuddy",
      clientInfoName: "Claude Code",
    }),
    "custom-runner",
  );
});

test("resolveHostClient distinguishes WorkBuddy, WorkBuddy AI, standalone CodeBuddy, Antigravity, Codex, Claude Code, and Cursor", () => {
  assert.equal(
    resolveHostClient({
      env: { __CFBundleIdentifier: "com.tencent.workbuddy.mac" },
      parentCommand: "/Applications/WorkBuddy.app/Contents/Resources/app.asar.unpacked/cli/bin/codebuddy",
      clientInfoName: "codebuddy",
    }),
    "workbuddy",
  );
  assert.equal(
    resolveHostClient({
      env: {},
      parentCommand: "/Applications/WorkBuddy.app/Contents/Resources/app.asar.unpacked/cli/bin/codebuddy",
      clientInfoName: "codebuddy",
    }),
    "workbuddy",
  );
  assert.equal(
    resolveHostClient({
      env: { __CFBundleIdentifier: "com.workbuddy.workbuddy-ai" },
      parentCommand: "/Applications/WorkBuddy AI.app/Contents/Resources/app.asar.unpacked/cli/bin/codebuddy",
    }),
    "workbuddy-ai",
  );
  assert.equal(
    resolveHostClient({
      env: {},
      parentCommand: "/usr/local/lib/node_modules/@tencent-ai/codebuddy-code/bin/codebuddy",
    }),
    "codebuddy",
  );
  assert.equal(
    resolveHostClient({
      env: { ANTIGRAVITY_AGENT: "1" },
    }),
    "antigravity",
  );
  assert.equal(
    resolveHostClient({
      env: { __CFBundleIdentifier: "com.openai.codex" },
    }),
    "codex",
  );
  assert.equal(
    resolveHostClient({
      env: { CLAUDECODE: "1" },
    }),
    "claude-code",
  );
  assert.equal(
    resolveHostClient({
      env: { CURSOR_TRACE_ID: "trace-1" },
    }),
    "cursor",
  );
});

test("resolveHostClient normalizes MCP initialize clientInfo.name when host environment is clean and falls back by mode", () => {
  assert.equal(
    resolveHostClient({ env: {}, parentCommand: "/usr/bin/node", clientInfoName: "codex-mcp-client" }),
    "codex",
  );
  assert.equal(
    resolveHostClient({ env: {}, parentCommand: "/usr/bin/node", clientInfoName: "Claude Code" }),
    "claude-code",
  );
  assert.equal(
    resolveHostClient({ env: {}, parentCommand: "/usr/bin/node", clientInfoName: "OpenCode CLI" }),
    "opencode-cli",
  );
  assert.equal(
    resolveHostClient({ env: {}, parentCommand: "/bin/zsh", mode: "cli" }),
    "veilway-cli",
  );
  assert.equal(
    resolveHostClient({ env: {}, parentCommand: "/usr/bin/node", mode: "mcp" }),
    "mcp",
  );
});

test("resolveHostClient handles quoted Windows executable paths, ignores non-executable project path arguments, and skips invalid VEILWAY_CLIENT_TYPE", () => {
  assert.equal(
    resolveHostClient({
      env: {},
      parentCommand: '"C:\\Program Files\\WorkBuddy AI\\WorkBuddy AI.exe" --type=utility',
    }),
    "workbuddy-ai",
  );
  assert.equal(
    resolveHostClient({
      env: {},
      parentCommand: '"C:\\Users\\Alice\\AppData\\Local\\Programs\\WorkBuddy\\resources\\app.asar.unpacked\\cli\\bin\\codebuddy.exe" mcp',
      clientInfoName: "codebuddy",
    }),
    "workbuddy",
  );
  assert.equal(
    resolveHostClient({
      env: {},
      parentCommand: '"C:\\Users\\Alice\\AppData\\Local\\Programs\\claude\\claude.exe" mcp serve',
    }),
    "claude-code",
  );
  assert.equal(
    resolveHostClient({
      env: {},
      parentCommand: "/usr/bin/node /Users/alice/projects/workbuddy/server.js --cwd /Users/alice/antigravity/demo",
      clientInfoName: "Cursor",
    }),
    "cursor",
  );
  assert.equal(
    resolveHostClient({
      env: { VEILWAY_CLIENT_TYPE: "bad\x07value" },
      parentCommand: "/usr/bin/node",
      clientInfoName: "Claude Code",
    }),
    "claude-code",
  );
});

test("two different Coding Agents on one machine share one enrolled Installation while reporting distinct client_type values", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "veilway-host-detect-"));
  const cert = await readFile(join(fixture, "localhost.crt"));
  const key = await readFile(join(fixture, "localhost.key"));
  const userId = randomUUID();
  const installationId = randomUUID();
  const enrollments = [];
  const tokenClientTypes = [];
  let origin;

  const server = https.createServer({ cert, key }, async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = raw ? JSON.parse(raw) : {};
    res.setHeader("content-type", "application/json");
    if (req.url === "/api/v1/device-enrollments") {
      enrollments.push(body);
      res.writeHead(201);
      res.end(JSON.stringify({
        enrollment_id: "enroll-1",
        verification_uri: `${origin}/device`,
        user_code: "WORK-1234",
        device_code: body.device_code,
        expires_in: 300,
        interval: 5,
      }));
      return;
    }
    if (req.url === "/api/v1/device-enrollments/token") {
      res.writeHead(200);
      res.end(JSON.stringify({
        status: "approved",
        installation: {
          id: installationId,
          owner_user_id: userId,
          status: "active",
        },
      }));
      return;
    }
    if (req.url === "/api/v1/auth/token") {
      tokenClientTypes.push(body.client_type);
      res.writeHead(201);
      res.end(JSON.stringify({
        installation_id: installationId,
        runtime_session_id: randomUUID(),
        session_id: randomUUID(),
        session_token: "test.jwt.token",
        token_type: "DPoP",
        audience: "https://test/agent",
        expires_at: new Date(Date.now() + 300000).toISOString(),
      }));
      return;
    }
    if (req.url.startsWith("/api/v1/runtime-sessions/")) {
      res.writeHead(204).end();
      return;
    }
    if (req.url === "/mcp") {
      if (body.method === "initialize") {
        res.setHeader("Mcp-Session-Id", "mcp-1");
        res.end(JSON.stringify({
          jsonrpc: "2.0",
          id: body.id,
          result: { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "veilway", version: "0.1.0" } },
        }));
        return;
      }
      if (!Object.hasOwn(body, "id")) {
        res.writeHead(202).end();
        return;
      }
      res.end(JSON.stringify({
        jsonrpc: "2.0",
        id: body.id,
        result: { tools: [] },
      }));
      return;
    }
    res.writeHead(404).end();
  });

  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  origin = `https://127.0.0.1:${server.address().port}`;
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
    await rm(directory, { recursive: true, force: true });
  });

  const runMcpHost = (extraEnv, clientInfoName, extraMessages = [], { waitForToolsChanged = false } = {}) =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [agentCli, "connect"], {
        stdio: ["pipe", "pipe", "pipe"],
        env: {
          PATH: process.env.PATH,
          HOME: directory,
          VEILWAY_STATE_DIR: join(directory, "state"),
          VEILWAY_URL: origin,
          VEILWAY_USER_ID: userId,
          VEILWAY_CA_CERT: cert.toString("utf8"),
          VEILWAY_OPEN_BROWSER: "0",
          ...extraEnv,
        },
      });
      let stdout = "", stderr = "", sentExtra = false;
      const flushExtra = () => {
        if (sentExtra) return;
        sentExtra = true;
        child.stdin.end(extraMessages.map((m) => JSON.stringify(m) + "\n").join(""));
      };
      child.stdout.on("data", (c) => {
        stdout += c;
        if (waitForToolsChanged && stdout.includes('"notifications/tools/list_changed"')) {
          flushExtra();
        }
      });
      child.stderr.on("data", (c) => { stderr += c; });
      child.on("error", reject);
      child.on("close", (code) => resolve({ code, stdout, stderr }));
      const initMsgs = [
        {
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-06-18",
            capabilities: {},
            clientInfo: { name: clientInfoName, version: "1.0" },
          },
        },
        { jsonrpc: "2.0", method: "notifications/initialized" },
      ];
      child.stdin.write(initMsgs.map((m) => JSON.stringify(m) + "\n").join(""));
      if (!waitForToolsChanged) flushExtra();
    });

  // 1. WorkBuddy starts first on an unenrolled computer, pairs automatically, and emits tools/list_changed.
  const wb = await runMcpHost(
    { __CFBundleIdentifier: "com.tencent.workbuddy.mac" },
    "codebuddy",
    [
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "veilway_status", arguments: {} } },
      { jsonrpc: "2.0", id: 4, method: "tools/list", params: {} },
    ],
    { waitForToolsChanged: true },
  );
  assert.equal(wb.code, 0, wb.stderr);
  assert.equal(enrollments.length, 1);
  assert.equal(enrollments[0].client_name, "workbuddy");
  const wbReplies = wb.stdout.trim().split("\n").map(JSON.parse).filter((m) => Object.hasOwn(m, "id"));
  const wbStatus = JSON.parse(wbReplies.find((r) => r.id === 3).result.content[0].text);
  assert.equal(wbStatus.client_type, "workbuddy");

  // 2. Antigravity starts next on the same computer (even with an invalid control-char VEILWAY_CLIENT_TYPE):
  //    reuses the approved Installation without re-enrolling, and falls through to MCP clientInfo "antigravity".
  const agy = await runMcpHost(
    { VEILWAY_CLIENT_TYPE: "invalid\x07override" },
    "Antigravity",
    [
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "veilway_status", arguments: {} } },
      { jsonrpc: "2.0", id: 3, method: "tools/list", params: {} },
    ],
  );
  assert.equal(agy.code, 0, agy.stderr);
  assert.equal(enrollments.length, 1, "second host Agent on the same machine must reuse the paired Installation");
  const agyReplies = agy.stdout.trim().split("\n").map(JSON.parse).filter((m) => Object.hasOwn(m, "id"));
  const agyStatus = JSON.parse(agyReplies.find((r) => r.id === 2).result.content[0].text);
  assert.equal(agyStatus.status, "ENROLLED");
  assert.equal(agyStatus.installation_id, installationId);
  assert.equal(agyStatus.client_type, "antigravity");
  assert.deepEqual(tokenClientTypes, ["workbuddy", "antigravity"]);
});
