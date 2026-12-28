import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawn } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { randomUUID } from "node:crypto";
import { notifySshVerification } from "../browser-login.mjs";

async function until(check) {
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    if (await check()) return;
    await delay(25);
  }
  assert.fail("the client did not open the pairing browser");
}
async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), "veilway-browser-"));
  const log = join(root, "opened");
  const script =
    '#!/bin/sh\nprintf "%s\\n" "$@" >> "$VEILWAY_TEST_BROWSER_LOG"\nprintf "opener output must not reach MCP stdout\\n"\n';
  for (const name of ["open", "xdg-open"])
    await writeFile(join(root, name), script, { mode: 0o700 });
  let origin,
    starts = 0,
    expired = false;
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    res.setHeader("content-type", "application/json");
    if (req.url === "/api/v1/device-enrollments") {
      starts++;
      const body = JSON.parse(Buffer.concat(chunks));
      res.end(
        JSON.stringify({
          enrollment_id: "test-pair",
          verification_uri: origin + "/device",
          user_code: "ABCD-1234",
          device_code: body.device_code,
          expires_in: 600,
          interval: 5,
        }),
      );
    } else
      res.end(
        JSON.stringify({
          status: expired ? "expired" : "pending",
          interval: 5,
        }),
      );
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  origin = `http://127.0.0.1:${server.address().port}`;
  const children = [];
  function start(args = ["connect"], extra = {}) {
    const p = spawn(
      process.execPath,
      [resolve("tools/agent-dpop-client/agent.mjs"), ...args],
      {
        env: {
          ...process.env,
          PATH: root + ":" + process.env.PATH,
          VEILWAY_STATE_DIR: join(root, "state"),
          VEILWAY_URL: origin,
          VEILWAY_WORKSPACE: "ops",
          VEILWAY_CONNECTION_CONFIG: "",
          VEILWAY_OPEN_BROWSER: "1",
          VEILWAY_TEST_BROWSER_LOG: log,
          ...extra,
        },
        stdio: ["pipe", "pipe", "pipe"],
      },
    );
    p.stdoutText = "";
    p.stderrText = "";
    p.stdout.on("data", (b) => (p.stdoutText += b));
    p.stderr.on("data", (b) => (p.stderrText += b));
    children.push(p);
    if (args[0] === "connect")
      p.stdin.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-06-18",
            capabilities: {},
            clientInfo: { name: "test", version: "1" },
          },
        }) + "\n",
      );
    return p;
  }
  const opened = async () =>
    (await readFile(log, "utf8").catch(() => ""))
      .trim()
      .split("\n")
      .filter(Boolean);
  t.after(async () => {
    await Promise.all(
      children.map(
        (p) =>
          new Promise((done) => {
            if (p.exitCode !== null || p.signalCode !== null) return done();
            p.once("close", done);
            p.kill("SIGTERM");
          }),
      ),
    );
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
    await rm(root, { recursive: true, force: true });
  });
  return {
    start,
    opened,
    origin,
    set expired(value) {
      expired = value;
    },
    get starts() {
      return starts;
    },
  };
}

test(
  "SSH browser launch uses only a trusted origin and valid connection UUIDs, with bounded tabs",
  { skip: process.platform !== "darwin" && process.platform !== "linux" },
  async (t) => {
    const root = await mkdtemp(join(tmpdir(), "veilway-ssh-browser-"));
    const log = join(root, "opened");
    await writeFile(join(root, process.platform === "darwin" ? "open" : "xdg-open"),
      '#!/bin/sh\nprintf "%s\\n" "$@" >> "$VEILWAY_TEST_BROWSER_LOG"\n', { mode: 0o700 });
    const env = process.env;
    process.env = { ...env, PATH: root, VEILWAY_OPEN_BROWSER: "1", VEILWAY_TEST_BROWSER_LOG: log };
    t.after(async () => {
      process.env = env;
      await rm(root, { recursive: true, force: true });
    });
    const stderr = t.mock.method(process.stderr, "write", () => true);
    const id = randomUUID();
    const origin = "https://gateway.test";
    notifySshVerification(origin, id + "&next=https://invalid.test");
    notifySshVerification("https://invalid.test@other.test", id);
    notifySshVerification("http://insecure.test", id);
    notifySshVerification("not-a-url", id);
    notifySshVerification(origin, id);
    notifySshVerification(origin, randomUUID());
    await until(async () => Boolean(await readFile(log, "utf8").catch(() => "")));
    assert.equal(await readFile(log, "utf8"), `${origin}/ssh-verification#connection=${id}\n`);
    assert.equal(stderr.mock.calls.length, 2);
  },
);

test(
  "first MCP startup opens the matching pairing page once across concurrent windows without blocking initialize",
  { skip: process.platform === "win32" },
  async (t) => {
    const f = await fixture(t),
      a = f.start(),
      b = f.start();
    await until(
      () => a.stdoutText.includes('"id":1') && b.stdoutText.includes('"id":1'),
    );
    await until(async () => (await f.opened()).length === 1);
    assert.deepEqual(await f.opened(), [f.origin + "/device#code=ABCD-1234"]);
    await delay(300);
    assert.equal(f.starts, 1);
    assert.equal((await f.opened()).length, 1);
    for (const p of [a, b]) {
      p.stdoutText.trim().split("\n").map(JSON.parse);
      assert.doesNotMatch(p.stdoutText, /opener output|PRIVATE KEY|vwd_/);
    }
  },
);

test(
  "explicit terminal login reopens the same prefilled pairing request",
  { skip: process.platform === "win32" },
  async (t) => {
    const f = await fixture(t),
      first = f.start(["login"]);
    await until(async () => (await f.opened()).length === 1);
    await until(() => first.stdoutText.includes("Browser opened."));
    assert.ok(first.stdoutText.includes(f.origin + "/device#code=ABCD-1234"));
    const second = f.start(["login"]);
    await until(async () => (await f.opened()).length === 2);
    await until(() => second.stdoutText.includes("Browser opened."));
    assert.equal(f.starts, 1);
    assert.doesNotMatch(
      first.stdoutText + second.stdoutText,
      /PRIVATE KEY|vwd_|opener output/,
    );
  },
);

test(
  "headless terminal login still supplies a usable prefilled URL and waits for approval",
  { skip: process.platform === "win32" },
  async (t) => {
    const f = await fixture(t),
      p = f.start(["login"], { VEILWAY_OPEN_BROWSER: "0" });
    await until(() => p.stdoutText.includes("Open:"));
    assert.ok(p.stdoutText.includes(f.origin + "/device#code=ABCD-1234"));
    assert.equal((await f.opened()).length, 0);
    assert.equal(p.exitCode, null);
    assert.doesNotMatch(p.stdoutText + p.stderrText, /PRIVATE KEY|vwd_|vwk_/);
  },
);

test(
  "a new MCP startup replaces a server-expired pairing request and opens the fresh request",
  { skip: process.platform === "win32" },
  async (t) => {
    const f = await fixture(t),
      previous = f.start(["login"], { VEILWAY_OPEN_BROWSER: "0" });
    await until(() => previous.stdoutText.includes("Open:"));
    f.expired = true;
    await until(() => previous.exitCode === 1);
    assert.ok(previous.stdoutText.includes("ENROLLMENT_EXPIRED"));
    f.expired = false;
    f.start();
    await until(async () => (await f.opened()).length === 1);
    assert.equal(f.starts, 2);
  },
);
