import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { EventEmitter, once } from "node:events";
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { setTimeout as delay } from "node:timers/promises";
import {
  TtySessionError,
  createSshTtyBroker,
  createSshTtyPool,
  encodePosixPrintfOctal,
  runTtyAttach,
  runTtyExec,
  runTtyRevoke,
  safeFlushOffset,
} from "../ssh-tty.mjs";
import { openTerminalWindow } from "../terminal-launch.mjs";
import { manageTunnels } from "../tunnel.mjs";

const execute = promisify(execFile);
const agentEntry = fileURLToPath(new URL("../agent.mjs", import.meta.url));
const VALID_HOST_KEY =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";

async function hasPythonPty() {
  if (process.platform === "win32") return false;
  try {
    await execute("python3", ["-c", "import pty, termios, tty"]);
    return true;
  } catch {
    return false;
  }
}

const PYTHON_PTY_AVAILABLE = await hasPythonPty();

// Creates a real kernel-PTY-backed fake `ssh` + `sudo` harness so tests verify
// genuine termios ECHO suppression, ICANON/ISIG Ctrl+C delivery, per-TTY sudo
// ticket isolation, reprompts, and `sudo -k` revocation without root privileges.
async function createPtySshHarness(t, { password = "CanarySudoPassword!42", mode = "normal" } = {}) {
  const root = await mkdtemp(join(tmpdir(), "veilway-tty-test-"));
  const binDir = join(root, "bin");
  const stateDir = join(root, "state");
  const fakeSsh = join(root, "fake-ssh.py");
  const fakeSudo = join(binDir, "sudo");
  const attemptsLog = join(stateDir, "attempts.log");
  const rootRunsLog = join(stateDir, "root-runs.log");

  await writeFile(join(root, "ssh_config"), "# fixture\n", { mode: 0o600 });
  await execute("mkdir", ["-p", binDir, stateDir]);

  await writeFile(
    fakeSudo,
    `#!/usr/bin/env python3
import signal, sys
signal.signal(signal.SIGINT, lambda *_: sys.exit(130))
import hashlib, os, subprocess, termios

state_dir = ${JSON.stringify(stateDir)}
expected_pw = ${JSON.stringify(password)}
mode = ${JSON.stringify(mode)}
attempts_log = ${JSON.stringify(attemptsLog)}
runs_log = ${JSON.stringify(rootRunsLog)}

args = sys.argv[1:]
non_interactive = False
validate_only = False
revoke_only = False
cmd = []
i = 0
while i < len(args):
    a = args[i]
    if a == "--":
        cmd = args[i + 1:]
        break
    elif a == "-n":
        non_interactive = True
    elif a == "-v":
        validate_only = True
    elif a == "-k":
        revoke_only = True
    elif a == "-p" and i + 1 < len(args):
        i += 1
    elif a.startswith("-"):
        pass
    else:
        cmd = args[i:]
        break
    i += 1

if mode == "no_new_privs":
    sys.stderr.write('sudo: The "no new privileges" flag is set, which prevents sudo from running as root.\\n')
    sys.exit(1)
if mode == "not_allowed":
    sys.stderr.write("theblind is not in the sudoers file.\\n")
    sys.exit(1)

try:
    tty_name = os.ttyname(0)
except Exception:
    tty_name = "no-tty"
sid = os.getsid(0)
ticket_key = hashlib.sha256(f"{tty_name}:{sid}".encode()).hexdigest()[:16]
ticket_path = os.path.join(state_dir, f"ticket-{ticket_key}")

if revoke_only:
    try:
        os.unlink(ticket_path)
    except FileNotFoundError:
        pass
    sys.exit(0)

if mode == "nopasswd":
    authed = True
else:
    authed = os.path.exists(ticket_path)

if not authed:
    if non_interactive:
        sys.stderr.write("sudo: a password is required\\n")
        sys.exit(1)
    if tty_name == "no-tty":
        sys.stderr.write("sudo: a terminal is required to read the password\\n")
        sys.exit(1)
    tty_fd = os.open("/dev/tty", os.O_RDWR)
    try:
        for attempt in range(3):
            os.write(tty_fd, b"[sudo] password for theblind: ")
            old = termios.tcgetattr(tty_fd)
            new = termios.tcgetattr(tty_fd)
            new[3] = new[3] & ~termios.ECHO
            termios.tcsetattr(tty_fd, termios.TCSADRAIN, new)
            buf = bytearray()
            try:
                while True:
                    ch = os.read(tty_fd, 1)
                    if not ch or ch in (b"\\n", b"\\r"):
                        break
                    buf.extend(ch)
            except KeyboardInterrupt:
                os.write(tty_fd, b"\\n")
                sys.exit(130)
            finally:
                termios.tcsetattr(tty_fd, termios.TCSADRAIN, old)
            os.write(tty_fd, b"\\n")
            entered = buf.decode("utf-8", "replace")
            with open(attempts_log, "a", encoding="utf-8") as fp:
                fp.write("ok\\n" if entered == expected_pw else "fail\\n")
            if entered == expected_pw:
                with open(ticket_path, "w", encoding="utf-8") as fp:
                    fp.write("valid\\n")
                authed = True
                break
            os.write(tty_fd, b"Sorry, try again.\\n")
    finally:
        os.close(tty_fd)

if not authed:
    sys.stderr.write("sudo: 3 incorrect password attempts\\n")
    sys.exit(1)

if validate_only:
    sys.exit(0)

if not cmd:
    sys.exit(0)

with open(runs_log, "a", encoding="utf-8") as fp:
    fp.write(" ".join(cmd) + "\\n")

env = dict(os.environ)
env["VEILWAY_FAKE_UID"] = "0"
try:
    res = subprocess.run(cmd, env=env)
    sys.exit(res.returncode)
except KeyboardInterrupt:
    sys.exit(130)
`,
    { mode: 0o700 },
  );

  await writeFile(
    fakeSsh,
    `#!/usr/bin/env python3
import errno, os, pty, select, signal, sys

pid, master_fd = pty.fork()
if pid == 0:
    env = dict(os.environ)
    env["PATH"] = ${JSON.stringify(binDir)} + ":" + env.get("PATH", "")
    env["PS1"] = "theblind@tshell:~$ "
    os.execve("/bin/sh", ["/bin/sh"], env)

os.write(master_fd, b"Welcome to Debian 12 (bookworm)\\r\\n")

stdin_open = True
try:
    while True:
        watch = [master_fd] + ([0] if stdin_open else [])
        rlist, _, _ = select.select(watch, [], [], 0.2)
        if master_fd in rlist:
            try:
                data = os.read(master_fd, 16384)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                raise
            if not data:
                break
            os.write(1, data)
        if 0 in rlist:
            chunk = os.read(0, 16384)
            if not chunk:
                stdin_open = False
                try:
                    os.close(master_fd)
                except OSError:
                    pass
                break
            os.write(master_fd, chunk)
        done_pid, status = os.waitpid(pid, os.WNOHANG)
        if done_pid == pid:
            while True:
                r, _, _ = select.select([master_fd], [], [], 0.02)
                if not r:
                    break
                try:
                    tail = os.read(master_fd, 16384)
                    if not tail:
                        break
                    os.write(1, tail)
                except OSError:
                    break
            sys.exit(os.waitstatus_to_exitcode(status))
finally:
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
`,
    { mode: 0o700 },
  );

  t.after(async () => {
    await rm(root, { recursive: true, force: true });
  });

  const readLines = async (file) =>
    (await readFile(file, "utf8").catch(() => "")).trim().split("\n").filter(Boolean);

  return {
    root,
    sshConfigPath: join(root, "ssh_config"),
    fakeSsh,
    password,
    attempts: () => readLines(attemptsLog),
    rootRuns: () => readLines(rootRunsLog),
    tickets: async () => {
      const { stdout } = await execute("ls", ["-1", stateDir]).catch(() => ({ stdout: "" }));
      return stdout
        .split("\n")
        .filter((name) => name.startsWith("ticket-"));
    },
  };
}

function createFakeViewerStreams() {
  const stdin = new PassThrough();
  stdin.isTTY = true;
  stdin.isRaw = false;
  const rawTransitions = [];
  stdin.setRawMode = (flag) => {
    stdin.isRaw = Boolean(flag);
    rawTransitions.push(stdin.isRaw);
  };
  const stdout = new EventEmitter();
  stdout.isTTY = true;
  stdout.columns = 100;
  stdout.rows = 30;
  let text = "";
  stdout.write = (chunk) => {
    text += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
    return true;
  };
  const stderr = new PassThrough();
  return {
    streams: { stdin, stdout, stderr },
    rawTransitions,
    get output() {
      return text;
    },
    type(input) {
      stdin.write(input);
    },
    closeWindow() {
      stdin.end();
      socketCloseTrigger?.();
    },
    bindClose(fn) {
      socketCloseTrigger = fn;
    },
  };
  var socketCloseTrigger;
}

async function waitForOutput(getter, pattern, timeoutMs = 6000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pattern.test(getter())) return;
    await delay(20);
  }
  assert.fail(`Timed out waiting for terminal output matching ${pattern}; got:\n${getter()}`);
}

test("octal encoder and split-chunk safeFlushOffset preserve prompts and strip markers cleanly", () => {
  const cmd = "sudo sh -c 'printf \"你好 %s\\n\" \"$HOME\"' && echo 42";
  const encoded = encodePosixPrintfOctal(cmd);
  assert.doesNotMatch(encoded, /[\s'"$`;&|()<>]/);

  // A trailing password prompt without newline must flush immediately (0 bytes held back).
  const promptBuf = Buffer.from("[sudo] password for theblind: ", "utf8");
  assert.equal(safeFlushOffset(promptBuf, "__VW_UNL_a1b2c3d4"), promptBuf.length);

  // A partial marker split across chunks must be held back cleanly.
  const partial = Buffer.from("normal output\r\n__VW_END_a1b2", "utf8");
  assert.equal(
    partial.subarray(0, safeFlushOffset(partial, "__VW_END_a1b2c3d4")).toString("utf8"),
    "normal output",
  );
});

test(
  "single password unlock in visible terminal reuses persistent TTY across multiple sudo steps without leaking secret",
  { skip: !PYTHON_PTY_AVAILABLE, timeout: 20000 },
  async (t) => {
    const harness = await createPtySshHarness(t);
    let openCount = 0;
    const viewer = createFakeViewerStreams();
    let attachPromise;

    const broker = await createSshTtyBroker({
      directory: harness.root,
      sshConfigPath: harness.sshConfigPath,
      port: 2222,
      applicationId: randomUUID(),
      cliEntryPath: agentEntry,
      sshBinary: harness.fakeSsh,
      openTerminal: async ({ ttyConfigPath }) => {
        openCount++;
        attachPromise = runTtyAttach(ttyConfigPath, viewer.streams);
        return true;
      },
    });
    t.after(async () => {
      await broker.close();
      await attachPromise?.catch(() => {});
    });

    if (process.platform !== "win32") {
      assert.equal((await stat(broker.configPath)).mode & 0o777, 0o600);
    }

    // Step 1: requires password -> opens terminal once -> user types password -> runs command.
    let out1 = "";
    let err1 = "";
    const exec1 = runTtyExec(broker.configPath, "sudo sh -c 'printf \"step1:你好:%s\\n\" \"$VEILWAY_FAKE_UID\"'", {
      stdout: { write: (b) => ((out1 += b.toString("utf8")), true) },
      stderr: { write: (b) => ((err1 += b.toString("utf8")), true) },
    });

    await waitForOutput(() => viewer.output, /\[sudo\] password for theblind: $/);
    assert.equal(openCount, 1);
    assert.deepEqual(viewer.rawTransitions, [true]);

    viewer.type(harness.password + "\r");
    const res1 = await exec1;
    assert.equal(res1.exitCode, 0);
    assert.match(out1.trim(), /^step1:你好:0$/);
    assert.equal(err1, "");

    // Step 2: invoked via real `agent.mjs tty exec` CLI WITHOUT VEILWAY_URL in env!
    // Must reuse the same unlocked PTY ticket without prompting or opening another terminal.
    const cleanEnv = { PATH: process.env.PATH, HOME: process.env.HOME };
    const step2 = await execute(
      process.execPath,
      [
        agentEntry,
        "tty",
        "exec",
        "--tty-config",
        broker.configPath,
        "--",
        "sudo sh -c 'cd / && printf \"step2:uid=%s\\n\" \"$VEILWAY_FAKE_UID\"'",
      ],
      { env: cleanEnv },
    );
    assert.equal(step2.stdout.trim(), "step2:uid=0");
    assert.equal(openCount, 1, "subsequent sudo steps must reuse the open persistent TTY without re-prompting");
    assert.deepEqual(await harness.attempts(), ["ok"]);

    // Step 3: non-zero exit code propagates accurately without killing the persistent shell.
    let status3 = 0;
    try {
      await execute(
        process.execPath,
        [agentEntry, "tty", "exec", "--tty-config", broker.configPath, "--", "sudo sh -c 'exit 7'"],
        { env: cleanEnv },
      );
    } catch (error) {
      status3 = error.code;
    }
    assert.equal(status3, 7);

    // Step 4: session still healthy and unlocked right after non-zero exit.
    const step4 = await execute(
      process.execPath,
      [agentEntry, "tty", "exec", "--tty-config", broker.configPath, "--", "sudo", "echo", "step4-ok"],
      { env: cleanEnv },
    );
    assert.equal(step4.stdout.trim(), "step4-ok");
    assert.equal(openCount, 1);

    // Secret non-leak check across all captured outputs.
    assert.ok(!out1.includes(harness.password));
    assert.ok(!step2.stdout.includes(harness.password));
    assert.ok(!step4.stdout.includes(harness.password));
    assert.ok(!viewer.output.includes(harness.password), "password must never echo to visible terminal");

    // Explicit `tty revoke` clears the remote sudo ticket, closes viewer, and restores raw mode.
    const revoked = await execute(
      process.execPath,
      [agentEntry, "tty", "revoke", "--tty-config", broker.configPath],
      { env: cleanEnv },
    );
    assert.deepEqual(JSON.parse(revoked.stdout), { revoked: true });
    await attachPromise;
    assert.deepEqual(viewer.rawTransitions, [true, false], "termios raw mode must be restored before exit");
    assert.deepEqual(await harness.tickets(), [], "sudo -k must remove the cached TTY ticket");
  },
);

test(
  "idle eviction is paused while waiting for human password entry and active once idle",
  { skip: !PYTHON_PTY_AVAILABLE, timeout: 15000 },
  async (t) => {
    const harness = await createPtySshHarness(t);
    const viewer = createFakeViewerStreams();
    let attachPromise;

    const broker = await createSshTtyBroker({
      directory: harness.root,
      sshConfigPath: harness.sshConfigPath,
      port: 2222,
      applicationId: randomUUID(),
      cliEntryPath: agentEntry,
      sshBinary: harness.fakeSsh,
      idleTimeoutMs: 250,
      openTerminal: async ({ ttyConfigPath }) => {
        attachPromise = runTtyAttach(ttyConfigPath, viewer.streams);
        return true;
      },
    });
    t.after(async () => {
      await broker.close();
      await attachPromise?.catch(() => {});
    });

    let out = "";
    const execPromise = runTtyExec(broker.configPath, "sudo echo quiet-unlock-ok", {
      stdout: { write: (b) => ((out += b.toString("utf8")), true) },
      stderr: { write: () => true },
    });

    await waitForOutput(() => viewer.output, /\[sudo\] password for theblind: $/);
    // Wait > 2x idleTimeoutMs before typing password (guards against Cline #2308 30s eviction trap).
    await delay(600);
    viewer.type(harness.password + "\r");

    const res = await execPromise;
    assert.equal(res.exitCode, 0);
    assert.equal(out.trim(), "quiet-unlock-ok");

    // Once back in IDLE, exceeding idleTimeoutMs automatically revokes the ticket and closes viewer.
    await attachPromise;
    assert.deepEqual(await harness.tickets(), []);
  },
);

test(
  "wrong password triggers zero automated retries and Ctrl+C cancels without running target command",
  { skip: !PYTHON_PTY_AVAILABLE, timeout: 15000 },
  async (t) => {
    const harness = await createPtySshHarness(t);
    const viewer = createFakeViewerStreams();
    let attachPromise;

    const broker = await createSshTtyBroker({
      directory: harness.root,
      sshConfigPath: harness.sshConfigPath,
      port: 2222,
      applicationId: randomUUID(),
      cliEntryPath: agentEntry,
      sshBinary: harness.fakeSsh,
      openTerminal: async ({ ttyConfigPath }) => {
        attachPromise = runTtyAttach(ttyConfigPath, viewer.streams);
        return true;
      },
    });
    t.after(async () => {
      await broker.close();
      await attachPromise?.catch(() => {});
    });

    const execPromise = runTtyExec(broker.configPath, "sudo echo MUST_NOT_RUN", {
      stdout: { write: () => true },
      stderr: { write: () => true },
    });

    await waitForOutput(() => viewer.output, /\[sudo\] password for theblind: $/);
    viewer.type("wrong-secret-once\r");
    await waitForOutput(() => viewer.output, /Sorry, try again\./);
    await delay(150);
    // Broker must NEVER auto-retry on behalf of user (Codex #64424 pam_faillock guard).
    assert.deepEqual(await harness.attempts(), ["fail"]);

    // User presses Ctrl+C to abort unlock.
    viewer.type("\x03");
    await assert.rejects(execPromise, (err) => {
      assert.ok(err instanceof TtySessionError);
      assert.equal(err.code, "UNLOCK_CANCELLED");
      return true;
    });
    assert.deepEqual(await harness.rootRuns(), [], "protected command must never run after cancelled unlock");
  },
);

test(
  "closing the visible terminal window immediately revokes sudo privileges (window-open = session-alive)",
  { skip: !PYTHON_PTY_AVAILABLE, timeout: 15000 },
  async (t) => {
    const harness = await createPtySshHarness(t);
    let openCount = 0;
    let currentViewer;
    let attachDone;

    const broker = await createSshTtyBroker({
      directory: harness.root,
      sshConfigPath: harness.sshConfigPath,
      port: 2222,
      applicationId: randomUUID(),
      cliEntryPath: agentEntry,
      sshBinary: harness.fakeSsh,
      openTerminal: async ({ ttyConfigPath }) => {
        openCount++;
        const v = createFakeViewerStreams();
        currentViewer = v;
        // Simulate terminal window closing when `closeNow()` destroys the attach process/stream.
        const controller = new AbortController();
        v.closeNow = () => {
          controller.abort();
          v.streams.stdin.emit("end");
        };
        attachDone = (async () => {
          const race = new Promise((resolve) => controller.signal.addEventListener("abort", resolve, { once: true }));
          await Promise.race([runTtyAttach(ttyConfigPath, v.streams), race]);
        })();
        return true;
      },
    });
    t.after(async () => {
      await broker.close();
      await attachDone?.catch(() => {});
    });

    // Spawn a real child process for attach so closing the window kills the socket cleanly.
    let attachChild;
    const brokerWithChildAttach = await createSshTtyBroker({
      directory: await mkdtemp(join(harness.root, "sub-")),
      sshConfigPath: harness.sshConfigPath,
      port: 2222,
      applicationId: randomUUID(),
      cliEntryPath: agentEntry,
      sshBinary: harness.fakeSsh,
      openTerminal: async ({ ttyConfigPath }) => {
        openCount++;
        // Use python pty so `agent.mjs tty attach` sees a real TTY and exits cleanly when killed.
        attachChild = spawn(
          "python3",
          [
            "-c",
            `
import os, pty, select, signal, sys
pid, fd = pty.fork()
if pid == 0:
    os.execv(${JSON.stringify(process.execPath)}, [${JSON.stringify(process.execPath)}, ${JSON.stringify(agentEntry)}, "tty", "attach", "--tty-config", ${JSON.stringify(ttyConfigPath)}])
while True:
    r, _, _ = select.select([fd, 0], [], [], 0.1)
    if fd in r:
        try:
            d = os.read(fd, 4096)
            if not d: break
            os.write(1, d)
        except OSError:
            break
    if 0 in r:
        d = os.read(0, 4096)
        if not d:
            os.kill(pid, signal.SIGHUP)
            break
        os.write(fd, d)
    done, _ = os.waitpid(pid, os.WNOHANG)
    if done == pid: break
`,
          ],
          { stdio: ["pipe", "pipe", "pipe"] },
        );
        attachChild.output = "";
        attachChild.stdout.on("data", (c) => (attachChild.output += c.toString("utf8")));
        return true;
      },
    });
    t.after(async () => {
      attachChild?.kill("SIGTERM");
      await brokerWithChildAttach.close();
    });

    const firstExec = runTtyExec(brokerWithChildAttach.configPath, "sudo echo first-ok", {
      stdout: { write: () => true },
      stderr: { write: () => true },
    });
    await waitForOutput(() => attachChild?.output || "", /\[sudo\] password for theblind:/);
    attachChild.stdin.write(harness.password + "\r");
    assert.equal((await firstExec).exitCode, 0);
    assert.equal((await harness.tickets()).length, 1);

    // User closes the visible terminal window -> EOF -> SIGHUP -> attach socket disconnects.
    const closed = once(attachChild, "close");
    attachChild.stdin.end();
    await closed;

    // Wait briefly for broker's window-close revocation handler to run `sudo -k`.
    const deadline = Date.now() + 3000;
    while (Date.now() < deadline && (await harness.tickets()).length > 0) {
      await delay(30);
    }
    assert.deepEqual(await harness.tickets(), [], "closing the visible terminal window must immediately revoke sudo");
    void currentViewer;
  },
);

test(
  "fast-fails on kernel no-new-privileges and provides manual attach fallback when VEILWAY_OPEN_TERMINAL=0",
  { skip: !PYTHON_PTY_AVAILABLE, timeout: 15000 },
  async (t) => {
    const restricted = await createPtySshHarness(t, { mode: "no_new_privs" });
    let terminalOpened = false;
    const broker1 = await createSshTtyBroker({
      directory: restricted.root,
      sshConfigPath: restricted.sshConfigPath,
      port: 2222,
      applicationId: randomUUID(),
      cliEntryPath: agentEntry,
      sshBinary: restricted.fakeSsh,
      openTerminal: async () => {
        terminalOpened = true;
        return true;
      },
    });
    t.after(() => broker1.close());

    await assert.rejects(
      runTtyExec(broker1.configPath, "sudo id -u", {
        stdout: { write: () => true },
        stderr: { write: () => true },
      }),
      (err) => {
        assert.equal(err.code, "NO_NEW_PRIVILEGES");
        return true;
      },
    );
    assert.equal(terminalOpened, false, "must not prompt for password when no_new_privileges blocks sudo");

    // Headless fallback test (VEILWAY_OPEN_TERMINAL=0) + manual pre-attach recovery.
    const normal = await createPtySshHarness(t);
    const prevEnv = process.env.VEILWAY_OPEN_TERMINAL;
    process.env.VEILWAY_OPEN_TERMINAL = "0";
    t.after(() => {
      if (prevEnv === undefined) delete process.env.VEILWAY_OPEN_TERMINAL;
      else process.env.VEILWAY_OPEN_TERMINAL = prevEnv;
    });

    const broker2 = await createSshTtyBroker({
      directory: normal.root,
      sshConfigPath: normal.sshConfigPath,
      port: 2222,
      applicationId: randomUUID(),
      cliEntryPath: agentEntry,
      sshBinary: normal.fakeSsh,
    });
    t.after(() => broker2.close());

    await assert.rejects(
      runTtyExec(broker2.configPath, "sudo echo headless", {
        stdout: { write: () => true },
        stderr: { write: () => true },
      }),
      (err) => {
        assert.equal(err.code, "TERMINAL_UNAVAILABLE");
        assert.match(err.message, /tty attach --tty-config/);
        return true;
      },
    );

    // Operator runs the manual attach command first; retry succeeds even with VEILWAY_OPEN_TERMINAL=0!
    const viewer = createFakeViewerStreams();
    const attached = runTtyAttach(broker2.configPath, viewer.streams);
    await waitForOutput(() => viewer.output, /Veilway 提权会话/);

    let out = "";
    const retry = runTtyExec(broker2.configPath, "sudo echo manual-attach-ok", {
      stdout: { write: (b) => ((out += b.toString("utf8")), true) },
      stderr: { write: () => true },
    });
    await waitForOutput(() => viewer.output, /\[sudo\] password for theblind: $/);
    viewer.type(normal.password + "\r");
    assert.equal((await retry).exitCode, 0);
    assert.equal(out.trim(), "manual-attach-ok");

    // Pressing Ctrl+D in IDLE state revokes and exits cleanly.
    viewer.type("\x04");
    await attached;
    assert.deepEqual(await normal.tickets(), []);
  },
);

test("SSH tunnel exposes protected tty_config_path without leaking tokens and cleans up on close", async (t) => {
  const id = randomUUID();
  const installationId = randomUUID();
  const sessionId = randomUUID();
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });

  const server = createServer((req, res) => {
    req.resume();
    res.setHeader("content-type", "application/json");
    if (req.url === "/api/v1/auth/token") {
      res.end(
        JSON.stringify({
          installation_id: installationId,
          runtime_session_id: sessionId,
          token_type: "DPoP",
          session_token: "fixture.session.token",
          audience: "fixture",
        }),
      );
    } else if (req.url.endsWith("/connection")) {
      res.end(
        JSON.stringify({
          application_id: id,
          protocol: "ssh",
          source: { kind: "personal" },
          parameters: { username: "veilway", host_key: VALID_HOST_KEY },
        }),
      );
    } else {
      res.end("{}");
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");

  const tunnels = manageTunnels({
    context: async () => ({
      config: {
        publicOrigin: `http://127.0.0.1:${server.address().port}`,
        installationId,
        privateKey,
      },
    }),
  });
  t.after(async () => {
    await tunnels.closeAll();
    await new Promise((resolve) => server.close(resolve));
  });

  const opened = await tunnels.open(id);
  assert.equal(opened.protocol, "ssh");
  assert.ok(opened.parameters.ssh_config_path);
  assert.ok(opened.parameters.tty_config_path);
  assert.equal(opened.parameters.tty_cli_entry, agentEntry);

  const ttyCfgRaw = await readFile(opened.parameters.tty_config_path, "utf8");
  const ttyCfg = JSON.parse(ttyCfgRaw);
  if (process.platform !== "win32") {
    assert.equal((await stat(opened.parameters.tty_config_path)).mode & 0o777, 0o600);
    assert.equal((await stat(ttyCfg.socket)).mode & 0o777, 0o600);
    await chmod(opened.parameters.tty_config_path, 0o600);
  }
  assert.ok(!JSON.stringify(opened).includes(ttyCfg.token), "capability token must never appear in tunnel metadata");

  await tunnels.close(opened.handle);
  await assert.rejects(readFile(opened.parameters.tty_config_path), { code: "ENOENT" });
});

test("session pool evicts oldest idle session when capacity is reached and blocks if all are busy", async () => {
  const pool = createSshTtyPool(2);
  const evicted = [];
  await pool.acquire("s1", { isIdle: () => true, revoke: async () => evicted.push("s1") });
  await pool.acquire("s2", { isIdle: () => true, revoke: async () => evicted.push("s2") });
  // Touch s1 so s2 becomes the oldest idle entry.
  pool.touch("s1");
  await pool.acquire("s3", { isIdle: () => false, revoke: async () => evicted.push("s3") });
  assert.deepEqual(evicted, ["s2"]);
  assert.equal(pool.size, 2);

  // Mark s1 busy as well -> both s1 and s3 busy -> next acquire must throw SESSION_LIMIT.
  pool.release("s1");
  await pool.acquire("s1", { isIdle: () => false, revoke: async () => {} });
  await assert.rejects(
    pool.acquire("s4", { isIdle: () => true, revoke: async () => {} }),
    (err) => err.code === "SESSION_LIMIT",
  );
});

test(
  "in-flight Ctrl+C interrupts running command while keeping ticket alive, and caller cancel blocks late password echo",
  { skip: !PYTHON_PTY_AVAILABLE, timeout: 15000 },
  async (t) => {
    const harness = await createPtySshHarness(t);
    const viewer = createFakeViewerStreams();
    let attachPromise;

    const broker = await createSshTtyBroker({
      directory: harness.root,
      sshConfigPath: harness.sshConfigPath,
      port: 2222,
      applicationId: randomUUID(),
      cliEntryPath: agentEntry,
      sshBinary: harness.fakeSsh,
      openTerminal: async ({ ttyConfigPath }) => {
        attachPromise = runTtyAttach(ttyConfigPath, viewer.streams);
        return true;
      },
    });
    t.after(async () => {
      await broker.close();
      await attachPromise?.catch(() => {});
    });

    // Test A: Caller aborts `tty exec` mid-unlock, then user accidentally types password late.
    const abortedExec = spawn(
      process.execPath,
      [agentEntry, "tty", "exec", "--tty-config", broker.configPath, "--", "sudo echo aborted-run"],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    await waitForOutput(() => viewer.output, /\[sudo\] password for theblind: $/);
    const abortedExit = once(abortedExec, "close");
    abortedExec.kill("SIGTERM");
    await abortedExit;
    await delay(150);

    // Late password keystrokes sent when broker has returned to IDLE must NEVER echo or run as shell commands.
    viewer.type("LateTypedSecret!88\r");
    await delay(150);
    assert.ok(!viewer.output.includes("LateTypedSecret!88"));

    // Test B: Unlock normally, start a slow command, press Ctrl+C in viewer, then run next sudo step without re-auth.
    const offsetBeforeUnlock = viewer.output.length;
    const unlockRun = runTtyExec(broker.configPath, "sudo echo unlocked-now", {
      stdout: { write: () => true },
      stderr: { write: () => true },
    });
    await waitForOutput(() => viewer.output.slice(offsetBeforeUnlock), /\[sudo\] password for theblind: $/);
    viewer.type(harness.password + "\r");
    assert.equal((await unlockRun).exitCode, 0);

    const slowRun = runTtyExec(
      broker.configPath,
      "sudo sh -c 'printf \"STARTED_SLOW\\n\"; sleep 10'",
      {
        stdout: { write: () => true },
        stderr: { write: () => true },
      },
    );
    await waitForOutput(() => viewer.output, /STARTED_SLOW/);
    viewer.type("\x03");
    const slowRes = await slowRun;
    assert.notEqual(slowRes.exitCode, 0);
    await delay(120);

    // Next sudo command immediately succeeds on the same unlocked PTY!
    let nextOut = "";
    const nextRes = await runTtyExec(broker.configPath, "sudo echo recovered-after-sigint", {
      stdout: { write: (b) => ((nextOut += b.toString("utf8")), true) },
      stderr: { write: () => true },
    });
    assert.equal(nextRes.exitCode, 0);
    assert.equal(nextOut.trim(), "recovered-after-sigint");
  },
);

test(
  "openTerminalWindow writes a 0700 wrapper script and invokes desktop launcher without leaking output",
  { skip: process.platform === "win32" },
  async (t) => {
    const root = await mkdtemp(join(tmpdir(), "veilway-term-launch-"));
    const logPath = join(root, "launched.log");
    const fakeOpener =
      '#!/bin/sh\nprintf "%s\\n" "$@" >> "$VEILWAY_TEST_TERM_LOG"\n';
    for (const bin of ["open", "x-terminal-emulator"]) {
      await writeFile(join(root, bin), fakeOpener, { mode: 0o700 });
    }
    const prevPath = process.env.PATH;
    const prevDisplay = process.env.DISPLAY;
    const prevOpen = process.env.VEILWAY_OPEN_TERMINAL;
    const prevLog = process.env.VEILWAY_TEST_TERM_LOG;
    process.env.PATH = `${root}:${prevPath}`;
    process.env.DISPLAY = ":99";
    process.env.VEILWAY_TEST_TERM_LOG = logPath;
    delete process.env.VEILWAY_OPEN_TERMINAL;
    t.after(async () => {
      process.env.PATH = prevPath;
      if (prevDisplay === undefined) delete process.env.DISPLAY;
      else process.env.DISPLAY = prevDisplay;
      if (prevOpen === undefined) delete process.env.VEILWAY_OPEN_TERMINAL;
      else process.env.VEILWAY_OPEN_TERMINAL = prevOpen;
      if (prevLog === undefined) delete process.env.VEILWAY_TEST_TERM_LOG;
      else process.env.VEILWAY_TEST_TERM_LOG = prevLog;
      await rm(root, { recursive: true, force: true });
    });

    const cfgPath = join(root, "tty.json");
    await writeFile(cfgPath, "{}", { mode: 0o600 });
    const ok = await openTerminalWindow({
      directory: root,
      cliEntryPath: agentEntry,
      ttyConfigPath: cfgPath,
    });
    assert.equal(ok, true);
    let logged = "";
    for (let i = 0; i < 40; i++) {
      try {
        logged = (await readFile(logPath, "utf8")).trim();
        if (logged) break;
      } catch {
        // Detached Linux launcher script may still be flushing launched.log.
      }
      await delay(50);
    }
    const wrapperName = process.platform === "darwin" ? "attach.command" : "attach.sh";
    const wrapperPath = join(root, wrapperName);
    assert.ok(logged.includes(wrapperPath));
    assert.equal((await stat(wrapperPath)).mode & 0o777, 0o700);
    const wrapperBody = await readFile(wrapperPath, "utf8");
    assert.match(wrapperBody, /tty attach --tty-config/);
  },
);
