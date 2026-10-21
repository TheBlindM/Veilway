// Isolated HTTP failure/cancellation boundary; real Rust SSH cancellation is
// covered by the gateway contracts. This checks the actual packaged CLI pipe.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { identityStore } from "../local-identity.mjs";

test(
  "a valid MCP operation can complete after thirty seconds without a business retry",
  { timeout: 45000 },
  async (t) => {
    const root = await mkdtemp(join(tmpdir(), "veilway-long-call-"));
    let origin,
      calls = 0,
      timer;
    const server = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const message = chunks.length ? JSON.parse(Buffer.concat(chunks)) : {};
      res.setHeader("content-type", "application/json");
      if (req.url === "/api/v1/auth/token")
        res.end(
          JSON.stringify({
            installation_id: "device",
            runtime_session_id: "runtime",
            token_type: "DPoP",
            session_token: "test.jwt.secret",
            audience: origin,
            expires_at: new Date(Date.now() + 300000).toISOString(),
          }),
        );
      else if (req.url.endsWith("/end")) res.end("{}");
      else if (message.method === "initialize") {
        res.setHeader("mcp-session-id", "protocol");
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: message.id,
            result: { protocolVersion: "2025-06-18" },
          }),
        );
      } else if (message.method === "tools/call") {
        calls++;
        timer = setTimeout(
          () =>
            res.end(
              JSON.stringify({
                jsonrpc: "2.0",
                id: message.id,
                result: {
                  content: [{ type: "text", text: "completed-long-operation" }],
                },
              }),
            ),
          31000,
        );
      } else {
        res.writeHead(202);
        res.end();
      }
    });
    await new Promise((done) => server.listen(0, "127.0.0.1", done));
    origin = `http://127.0.0.1:${server.address().port}`;
    const store = identityStore(origin, "ops", root);
    await store.locked(async ({ write }) => {
      const p = store.fresh();
      p.phase = "active";
      p.installation = {
        id: "device",
        workspace_slug: "ops",
        status: "active",
      };
      await write(p);
    });
    const child = spawn(
      process.execPath,
      [resolve("tools/agent-dpop-client/agent.mjs"), "connect"],
      {
        env: {
          ...process.env,
          VEILWAY_URL: origin,
          VEILWAY_WORKSPACE: "ops",
          VEILWAY_STATE_DIR: root,
          VEILWAY_CONNECTION_CONFIG: "",
        },
        stdio: ["pipe", "pipe", "pipe"],
      },
    );
    let stdout = "",
      stderr = "";
    child.stdout.on("data", (b) => (stdout += b));
    child.stderr.on("data", (b) => (stderr += b));
    const done = new Promise((resolve) => child.on("close", resolve));
    t.after(async () => {
      clearTimeout(timer);
      if (child.exitCode === null) child.kill();
      server.closeAllConnections();
      await done;
      await new Promise((done) => server.close(done));
      await rm(root, { recursive: true, force: true });
    });
    child.stdin.end(
      [
        {
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: { protocolVersion: "2025-06-18" },
        },
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "fixture.long", arguments: {} },
        },
      ]
        .map((m) => JSON.stringify(m) + "\n")
        .join(""),
    );
    assert.equal(await done, 0, stderr);
    const reply = stdout
      .trim()
      .split("\n")
      .map(JSON.parse)
      .find((m) => m.id === 2);
    assert.equal(reply.result?.content[0].text, "completed-long-operation");
    assert.equal(calls, 1);
    assert.ok(!/test.jwt.secret|PRIVATE KEY|vwd_/.test(stdout + stderr));
  },
);
