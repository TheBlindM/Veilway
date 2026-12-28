// An isolated permissive SSH target accepts every command without executing
// anything on the host. Only the gateway decides which bytes can reach it.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { readFile } from "node:fs/promises";
import { withJump } from "./mysql-drivers/jump.mjs";

export async function verifySshGuard({ origin, dir, child, until, request, prefix, account, dbPort, open }) {
  const keyPath = join(dir, "isolated-ssh-host");
  execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", keyPath]);
  const login = "admin";
  const password = randomUUID();
  const seen = [];
  const exec = (command, accept) => {
    const channel = accept();
    const attempt = { command, input: "" };
    seen.push(attempt);
    channel.on("error", () => {});
    channel.on("data", data => { attempt.input += data; });
    channel.on("end", () => {
      if (channel.writable) {
        channel.write("diagnostic result");
        channel.exit(0);
        channel.end();
      }
    });
  };
  const shell = channel => {
    seen.push({ command: "shell" });
    channel.on("error", () => {});
    channel.exit(0);
    channel.end();
  };
  await withJump({ key: await readFile(keyPath), login, password, exec, shell, targetPort: dbPort }, async target => {
    const api = async (path, options) => (await request(prefix + path, { ...account, ...options })).body;
    const recording = await api("/execution-log-policy");
    await api("/execution-log-policy", { method: "PUT", body: { ...recording, record_terminal_output: true } });
    const application = async (name, policy) => {
      const app = await api("/applications", { method: "POST", code: 201, body: {
        name, type_id: "ssh-tunnel",
        config: { ...target.endpoint, user: login, host_key_sha256: target.host_key_sha256,
          authentication: "password", access_policy: policy,
          ...(process.env.VEILWAY_TEST_TEMPLATES === "1" && ["fixed","controlled"].includes(policy.exec) && {
            permission_template:{id:policy.exec==="fixed"?"ssh-fixed":"shell-diagnostic",version:1,follow:true,
              overrides:{ai:policy.exec==="controlled",deny:policy.exec==="controlled"?["storage"]:[],approve:[]}},
          }) },
        inline_credentials: { primary: { type: "password", username: login, password } },
        policy: { enabled: true, max_duration_seconds: 30 },
      } });
      await api("/applications/" + app.id + "/check", { method: "POST", body: {} });
      return app;
    };
    const fixed = await application("SSH diagnostics", {
      kind: "ssh_restricted", exec: "fixed", commands: ["id", "uname -a"], allow_shell: false, allow_pty: false,
    });
    const run = async (tunnel, command, options = []) => {
      const { port, parameters } = tunnel.describe();
      const ssh = child("ssh", [
        "-F", parameters.ssh_config_path, "-T", "-p", String(port), ...options, "veilway@127.0.0.1",
        ...(command ? [command] : []),
      ], { PATH: process.env.PATH }, 10000, "pipe");
      ssh.proc.stdin.on("error", () => {});
      ssh.proc.stdin.end("sensitive-fixture-input");
      return { code: await ssh.done, text: ssh.output };
    };
    const client = await open(fixed.id);
    try {
      const response = await run(client, "uname -a");
      assert.equal(response.code, 0, response.text);
      assert.match(response.text, /diagnostic result/);
      for (const [cmd, opts] of [["uname"], ["id; uname -a"], ["id "], ["id", ["-tt"]], ["sftp", ["-s"]], [null]]) {
        const denied = await run(client, cmd, opts);
        assert.notEqual(denied.code, 0, "restricted channel unexpectedly accepted " + cmd);
      }
      const again = await run(client, "id");
      assert.equal(again.code, 0, again.text);
      assert.deepEqual(seen, [{ command: "uname -a", input: "" }, { command: "id", input: "" }]);
      const records = () => api("/operation-audits?protocol=ssh&application_id=" + fixed.id);
      await until(async () => (await records()).filter(x => x.outcome === "success").length >= 2, 5000);
      const events = await records();
      for (const operation of ["ssh_exec", "ssh_shell", "ssh_pty", "ssh_subsystem"]) {
        assert.ok(events.some(e => e.operation === operation && e.decision === "deny" && e.outcome === "not_sent"), operation);
      }
      assert.ok(events.some(e => e.reason === "COMMAND_DENIED"));
      assert.doesNotMatch(JSON.stringify(events), /sensitive-fixture-input|uname -a/);
    } finally {
      await client.close();
    }
    // No model is configured in this isolated gateway. Only a human can
    // approve a command that would normally pass the diagnostic policy.
    const managed = await application("SSH controlled", {
      kind: "ssh_restricted", exec: "controlled", commands: [], allow_shell: true, allow_pty: true,
      controlled: { template: "diagnostic", services: [], deny: process.env.VEILWAY_TEST_TEMPLATES==="1"?[]:["storage"], approve: [], ai: process.env.VEILWAY_TEST_TEMPLATES!=="1" },
    });
    const controlled = await open(managed.id);
    let consoleCheck;
    try {
      const { port, parameters } = controlled.describe();
      assert.equal(parameters.tty_config_path, undefined);
      const shell = child("ssh", ["-F", parameters.ssh_config_path, "-tt", "-p", String(port),
        "veilway@127.0.0.1"], { PATH: process.env.PATH }, 30000, "pipe");
      shell.proc.stdin.on("error", () => {});
      await until(() => shell.output.includes("veilway> "), 5000);
      shell.proc.stdin.write("df -h\rid\r");
      let pending;
      await until(async () => {
        [pending] = await api("/operation-reviews");
        return !!pending;
      }, 5000);
      assert.equal(pending.command, "id");
      assert.equal(pending.ai, "unavailable");
      assert.equal(seen.length, 2);
      if (process.env.VEILWAY_TEST_SSH_WEB === "1") {
        const { sshConsole } = await import("./mysql-drivers/guard-web.mjs");
        consoleCheck = await sshConsole(origin, account.cookie);
        await consoleCheck.approve();
      } else {
        await api("/operation-reviews/" + pending.id, { method: "POST", body: { decision: "once" } });
      }
      await until(() => shell.output.includes("[exit 0]"), 5000);
      shell.proc.stdin.end("exit\r");
      assert.equal(await shell.done, 0, shell.output);
      assert.match(shell.output, /Denied by (?:policy|permission template)/);
      assert.match(shell.output, /diagnostic result/);
      assert.deepEqual(seen.slice(2), [{ command: "id", input: "" }]);
      const session = "/connection-sessions/" + pending.session;
      await until(async () => !!(await api(session)).ended_at, 5000);
      const activity = await api(session + "/activities");
      assert.equal(activity.review_summary.denied, 1);
      assert.equal(activity.review_summary.unavailable, 1);
      const recording = activity.events.find(e => e.kind === "ssh_shell").recording_id;
      const { frames } = await api(session + "/recordings/" + recording);
      const replay = frames.map(f => f.data || "").join("");
      assert.match(replay, /Denied by (?:policy|permission template)/);
      assert.match(replay, /Approved once/);
      assert.match(replay, /diagnostic result/);
      await consoleCheck?.verifyReplay();
      console.log("PASS: controlled OpenSSH, unavailable AI fallback, human approval and terminal replay");
    } finally {
      await consoleCheck?.close();
      await controlled.close();
    }
    // Same transport with different rights, as a positive control for the
    // target accepting a shell and an arbitrary exec with stdin.
    const interactive = await application("SSH maintenance", {
      kind: "ssh_restricted", exec: "any", commands: [], allow_shell: true, allow_pty: false,
    });
    const unrestricted = await open(interactive.id);
    try {
      const output = await run(unrestricted, "uname");
      assert.equal(output.code, 0, output.text);
      assert.deepEqual(seen.at(-1), { command: "uname", input: "sensitive-fixture-input" });
      await run(unrestricted, null);
      assert.equal(seen.at(-1).command, "shell");
    } finally { await unrestricted.close(); }
    console.log("PASS: native OpenSSH fixed commands, stdin excluded, shell/PTY/SFTP blocked, explicit channel grants, audit");
  });
}
