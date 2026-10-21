import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityStore } from "../local-identity.mjs";
import { createAuthManager } from "../auth-manager.mjs";

test("restart recovers consumed enrollment after the original display code deadline", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "veilway-recovery-"));
  let polls = 0;
  const installation = {
    id: "a8805830-389a-4018-9298-82b344849b63",
    workspace_slug: "ops",
    status: "active",
  };
  const server = http.createServer((req, res) => {
    assert.equal(req.url, "/api/v1/device-enrollments/token");
    polls++;
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ status: "approved", installation }));
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const store = identityStore(origin, "ops", root);
  await store.locked(async ({ write }) => {
    const profile = store.fresh();
    profile.enrollment = {
      id: "enrollment",
      verification_uri: origin + "/device",
      user_code: "AAAA-BBBB",
      expires_at: Date.now() - 1000,
      interval: 5,
    };
    await write(profile);
  });
  const previous = process.env.VEILWAY_STATE_DIR;
  process.env.VEILWAY_STATE_DIR = root;
  const auth = createAuthManager({
    origin,
    workspace: "ops",
    clientType: "test",
  });
  t.after(async () => {
    auth.close();
    if (previous === undefined) delete process.env.VEILWAY_STATE_DIR;
    else process.env.VEILWAY_STATE_DIR = previous;
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
    await rm(root, { recursive: true, force: true });
  });
  const before = await store.snapshot();
  await auth.login();
  assert.equal(
    (await store.snapshot()).registration_id,
    before.registration_id,
    "login must not replace the sender before checking recovery",
  );
  const status = await auth.poll();
  assert.equal(status.status, "ENROLLED");
  assert.equal(status.installation_id, installation.id);
  assert.equal(polls, 1);
  assert.equal((await store.snapshot()).private_key, before.private_key);
});

test("a server-confirmed retired enrollment permits a fresh explicit login", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "veilway-retired-"));
  let origin;
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    if (req.url.endsWith("/token")) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          error: { code: "AUTH_REQUIRED", message: "unavailable" },
        }),
      );
    } else {
      const body = JSON.parse(Buffer.concat(chunks));
      res.setHeader("content-type", "application/json");
      res.end(
        JSON.stringify({
          enrollment_id: "new",
          verification_uri: origin + "/device",
          user_code: "AAAA-BBBB",
          device_code: body.device_code,
          expires_in: 600,
          interval: 5,
        }),
      );
    }
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  origin = `http://127.0.0.1:${server.address().port}`;
  const store = identityStore(origin, "ops", root);
  await store.locked(async ({ write }) => {
    const p = store.fresh();
    p.enrollment = {
      id: "retired",
      verification_uri: origin + "/device",
      user_code: "AAAA-BBBB",
      expires_at: Date.now() - 1200000,
      interval: 5,
    };
    await write(p);
  });
  const before = await store.snapshot(),
    previous = process.env.VEILWAY_STATE_DIR;
  process.env.VEILWAY_STATE_DIR = root;
  const auth = createAuthManager({
    origin,
    workspace: "ops",
    clientType: "test",
  });
  t.after(async () => {
    auth.close();
    if (previous === undefined) delete process.env.VEILWAY_STATE_DIR;
    else process.env.VEILWAY_STATE_DIR = previous;
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
    await rm(root, { recursive: true, force: true });
  });
  assert.equal((await auth.poll()).status, "ENROLLMENT_EXPIRED");
  assert.equal((await auth.login()).status, "ENROLLMENT_PENDING");
  assert.notEqual(
    (await store.snapshot()).registration_id,
    before.registration_id,
  );
});
