// Test against an isolated, running gateway and its configured MySQL application.
// Pair the account using the normal CLI first. The caller supplies fixture secrets
// for log assertions only. The tunnel and mysql processes never receive them.
import assert from "node:assert/strict";
import { spawn, spawnSync, execFileSync } from "node:child_process";
import { once } from "node:events";
import { connect } from "node:net";
import { fileURLToPath } from "node:url";

const id = process.env.VEILWAY_TEST_MYSQL_APP_ID;
assert.ok(id, "Set VEILWAY_TEST_MYSQL_APP_ID to the checked personal fixture application");
const agent = fileURLToPath(new URL("../agent.mjs", import.meta.url));
const { VEILWAY_TEST_MYSQL_PASSWORD: secret, ...env } = process.env;
const child = spawn(process.execPath, [agent, "tunnel", id], {
  env, stdio: ["ignore", "pipe", "pipe"],
});
const exited = once(child, "exit");
let output = "";
child.stderr.setEncoding("utf8").on("data", (chunk) => { output += chunk; });
try {
  const [port, clientConfig] = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Tunnel did not start")), 10000);
    child.stdout.setEncoding("utf8").on("data", (chunk) => {
      output += chunk;
      const result = /127\.0\.0\.1:(\d+).*client config: ([^\r\n]+)\)\r?\n/.exec(output);
      if (result) {
        clearTimeout(timer);
        resolve(result.slice(1));
      }
    });
    exited.then(([code]) => {
      clearTimeout(timer);
      reject(new Error(`Tunnel stopped: ${code}: ${output}`));
    });
  });
  const mysql = process.env.VEILWAY_TEST_MYSQL_BIN || "mysql";
  const args = [
    `--defaults-file=${clientConfig}`, "--protocol=TCP", "--host=127.0.0.1", `--port=${port}`,
    "--user=veilway", "--ssl-mode=DISABLED", "--batch", "--skip-column-names",
    "--connect-timeout=5", "-e", "SELECT 42, CONNECTION_ID()",
  ];
  const options = { env: { PATH: env.PATH }, encoding: "utf8", timeout: 15000 };
  const run = () => execFileSync(mysql, args, options).trim().split("\t");
  const first = run();
  const second = run();
  assert.equal(first[0], "42");
  assert.equal(second[0], "42");
  assert.notEqual(first[1], second[1], "each TCP client gets its own MySQL connection");
  const wrongLogin = spawnSync(mysql, [...args, "--password=invalid-local-password"], options);
  assert.equal(wrongLogin.status, 1, "an incorrect local password must be rejected");
  assert.match(wrongLogin.stderr, /Veilway MySQL connection failed/);

  const unfinished = connect(Number(port), "127.0.0.1");
  const timeout = setTimeout(() => unfinished.destroy(new Error("MySQL greeting timed out")), 6000);
  try {
    let greeting = Buffer.alloc(0);
    for await (const chunk of unfinished) {
      greeting = Buffer.concat([greeting, chunk]);
      if (greeting.length >= 4 && greeting.length >= 4 + greeting.readUIntLE(0, 3)) break;
    }
    assert.equal(greeting[4], 10);
    assert.equal(greeting[3], 0);
    const capabilities = greeting.indexOf(0, 5) + 14;
    const flags = greeting.readUInt16LE(capabilities) | (greeting.readUInt16LE(capabilities + 5) << 16);
    assert.ok(flags & 0x80000, "local client negotiates an auth plugin");
    assert.equal(flags & (0x20 | 0x800 | 0x4000000), 0, "local link advertises neither TLS nor compression");
  } finally {
    clearTimeout(timeout);
    unfinished.destroy();
  }
  if (secret) assert.ok(!output.includes(secret), "the client never displays fixture credentials");
} finally {
  child.kill("SIGTERM");
  await exited;
}
