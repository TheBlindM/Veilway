import { spawn } from "node:child_process";
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { chmod, lstat, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import net from "node:net";
import { tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { formatManualAttachCommand, openTerminalWindow } from "./terminal-launch.mjs";

const MAX_COMMAND_ENCODED_BYTES = 2400;
const MAX_CAPTURE_BYTES = 256 * 1024;
const MAX_IPC_LINE_BYTES = 64 * 1024;
const UNIX_SOCKET_SAFE_BYTES = 96;

export class TtySessionError extends Error {
  constructor(code, message, exitCode = 1) {
    super(message);
    this.code = code;
    this.exitCode = exitCode;
  }
}

export function createSshTtyPool(maxSessions = 8) {
  const sessions = new Map();
  return {
    get size() {
      return sessions.size;
    },
    async acquire(id, handle) {
      if (sessions.has(id)) {
        sessions.delete(id);
        sessions.set(id, handle);
        return;
      }
      while (sessions.size >= maxSessions) {
        let evicted = false;
        for (const [candidateId, candidate] of sessions) {
          if (candidate.isIdle()) {
            sessions.delete(candidateId);
            await candidate.revoke("Evicted idle elevated SSH session to stay within local session limit.");
            evicted = true;
            break;
          }
        }
        if (!evicted) {
          throw new TtySessionError(
            "SESSION_LIMIT",
            "Too many active elevated SSH TTY sessions on this device. Close or revoke an existing session first.",
          );
        }
      }
      sessions.set(id, handle);
    },
    touch(id) {
      const existing = sessions.get(id);
      if (existing) {
        sessions.delete(id);
        sessions.set(id, existing);
      }
    },
    release(id) {
      sessions.delete(id);
    },
  };
}

const defaultPool = createSshTtyPool(8);

export function encodePosixPrintfOctal(command) {
  const bytes = Buffer.from(command, "utf8");
  let out = "";
  for (const b of bytes) {
    if (
      (b >= 0x30 && b <= 0x39) ||
      (b >= 0x41 && b <= 0x5a) ||
      (b >= 0x61 && b <= 0x7a) ||
      b === 0x5f ||
      b === 0x2e ||
      b === 0x2f ||
      b === 0x3a ||
      b === 0x40 ||
      b === 0x3d ||
      b === 0x2b ||
      b === 0x2d
    ) {
      out += String.fromCharCode(b);
    } else {
      out += "\\0" + b.toString(8).padStart(3, "0");
    }
  }
  return out;
}

export function safeFlushOffset(buf, markerPrefix) {
  if (!buf.length) return 0;
  const windowSize = markerPrefix.length + 24;
  const start = Math.max(0, buf.length - windowSize);
  const tail = buf.subarray(start).toString("latin1");
  const idx = tail.indexOf(markerPrefix);
  if (idx !== -1) {
    let cut = start + idx;
    if (cut > 0 && buf[cut - 1] === 0x0a) cut--;
    if (cut > 0 && buf[cut - 1] === 0x0d) cut--;
    return cut;
  }
  const candidates = [`\r\n${markerPrefix}`, `\n${markerPrefix}`, markerPrefix];
  const maxPrefix = Math.min(tail.length, markerPrefix.length + 2);
  for (let len = maxPrefix; len >= 1; len--) {
    const suffix = tail.slice(tail.length - len);
    if (candidates.some((pattern) => pattern.startsWith(suffix))) {
      return buf.length - len;
    }
  }
  return buf.length;
}

function verifyToken(expected, provided) {
  if (typeof provided !== "string") return false;
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(provided, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

function sendJson(socket, payload) {
  if (!socket.destroyed && socket.writable) {
    socket.write(JSON.stringify(payload) + "\n");
  }
}

export async function readTtyConfig(ttyConfigPath) {
  if (typeof ttyConfigPath !== "string" || !isAbsolute(ttyConfigPath) || ttyConfigPath.includes("\0")) {
    throw new TtySessionError("INVALID_CONFIG", "Pass an absolute --tty-config path from veilway_tunnel_open.");
  }
  const info = await lstat(ttyConfigPath).catch(() => undefined);
  if (!info || !info.isFile() || info.isSymbolicLink()) {
    throw new TtySessionError("INVALID_CONFIG", "Elevated SSH TTY configuration is unavailable or tunnel was closed.");
  }
  if (process.platform !== "win32") {
    if (info.mode & 0o077 || (process.getuid && info.uid !== process.getuid())) {
      throw new TtySessionError("INVALID_CONFIG", "Refusing to read an unprotected SSH TTY configuration file.");
    }
  }
  let parsed;
  try {
    parsed = JSON.parse(await readFile(ttyConfigPath, "utf8"));
  } catch {
    throw new TtySessionError("INVALID_CONFIG", "Invalid SSH TTY configuration file.");
  }
  if (
    !parsed ||
    parsed.version !== 1 ||
    typeof parsed.socket !== "string" ||
    !parsed.socket ||
    typeof parsed.token !== "string" ||
    parsed.token.length < 32
  ) {
    throw new TtySessionError("INVALID_CONFIG", "Malformed SSH TTY configuration file.");
  }
  return parsed;
}

export async function createSshTtyBroker({
  directory,
  sshConfigPath,
  port,
  applicationId,
  cliEntryPath,
  nodePath = process.execPath,
  sshBinary = process.env.VEILWAY_SSH_BIN || "ssh",
  sshExtraArgs = [],
  idleTimeoutMs = 15 * 60 * 1000,
  attachWaitTimeoutMs = 15_000,
  unlockTimeoutMs = 5 * 60 * 1000,
  bootTimeoutMs = 15_000,
  probeTimeoutMs = 10_000,
  openTerminal = openTerminalWindow,
  pool = defaultPool,
}) {
  const brokerId = randomUUID();
  const token = randomBytes(32).toString("base64url");
  let shortSocketDir;
  let socketPath;
  if (process.platform === "win32") {
    socketPath = `\\\\.\\pipe\\veilway-tty-${brokerId}`;
  } else {
    const candidate = join(directory, "tty.sock");
    if (Buffer.byteLength(candidate) <= UNIX_SOCKET_SAFE_BYTES) {
      socketPath = candidate;
    } else {
      const shortRoot = process.platform === "darwin" || process.platform === "linux" ? "/tmp" : tmpdir();
      shortSocketDir = await mkdtemp(join(shortRoot, "vw-tty-"));
      socketPath = join(shortSocketDir, "t.sock");
    }
  }
  const configPath = join(directory, "tty.json");
  const manualAttach = formatManualAttachCommand({
    nodePath,
    cliEntryPath,
    ttyConfigPath: configPath,
  });

  let closed = false;
  let phase = "IDLE"; // IDLE | BOOTING | PROBING | AWAITING_HUMAN | RUNNING_CMD | REVOKING
  let sshChild = null;
  let rawStdout = Buffer.alloc(0);
  let activeStep = null;
  let idleTimer = null;
  let viewer = null;
  const viewerWaiters = new Set();
  const ipcSockets = new Set();
  let serialQueue = Promise.resolve();

  function clearIdleTimer() {
    if (idleTimer) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
  }

  function scheduleIdleTimer() {
    clearIdleTimer();
    if (closed || !sshChild || phase !== "IDLE" || idleTimeoutMs <= 0) return;
    idleTimer = setTimeout(() => {
      void revokeSession("Elevated SSH TTY session idle timeout reached.", { closeViewer: true });
    }, idleTimeoutMs);
    idleTimer.unref?.();
  }

  function writeToViewer(textOrBuf) {
    if (!viewer) return;
    const buf = Buffer.isBuffer(textOrBuf) ? textOrBuf : Buffer.from(textOrBuf, "utf8");
    if (!buf.length) return;
    sendJson(viewer.socket, { type: "output", data: buf.toString("base64") });
  }

  function pumpStdout() {
    while (activeStep) {
      const step = activeStep;
      const view = rawStdout.toString("latin1");
      const match = step.regex.exec(view);
      if (match) {
        const before = rawStdout.subarray(0, match.index);
        rawStdout = rawStdout.subarray(match.index + match[0].length);
        if (before.length) {
          if (step.streamToViewer) writeToViewer(before);
          step.onOutput?.(before);
        }
        const exitCode = step.hasExitCode ? Number.parseInt(match[1], 10) : 0;
        activeStep = null;
        step.resolve(exitCode);
        return;
      }
      const cut = safeFlushOffset(rawStdout, step.markerPrefix);
      if (cut > 0) {
        const chunk = rawStdout.subarray(0, cut);
        rawStdout = rawStdout.subarray(cut);
        if (step.streamToViewer) writeToViewer(chunk);
        step.onOutput?.(chunk);
      }
      return;
    }
    // Outside an active framed step, discard stray shell bytes without echoing secrets.
    if (rawStdout.length > 4096) rawStdout = rawStdout.subarray(rawStdout.length - 1024);
  }

  function terminateChildNow(child) {
    if (!child) return;
    try {
      child.kill("SIGTERM");
    } catch {}
    const force = setTimeout(() => {
      try {
        if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
      } catch {}
    }, 500);
    force.unref?.();
  }

  async function revokeSession(reason, { closeViewer = false } = {}) {
    clearIdleTimer();
    pool.release(brokerId);
    const step = activeStep;
    activeStep = null;
    rawStdout = Buffer.alloc(0);
    const child = sshChild;
    sshChild = null;
    const prevPhase = phase;
    phase = "REVOKING";

    if (step) {
      step.reject(new TtySessionError("SESSION_REVOKED", reason));
    }

    if (child && child.exitCode === null && child.signalCode === null) {
      try {
        if (child.stdin.writable) {
          child.stdin.write("\x03\nsudo -k >/dev/null 2>&1\nexit\n");
        }
      } catch {}
      await Promise.race([
        new Promise((resolve) => child.once("close", resolve)),
        delay(250),
      ]);
      if (child.exitCode === null && child.signalCode === null) {
        terminateChildNow(child);
      }
    }

    if (viewer) {
      writeToViewer(`\r\n\x1b[33m[Veilway] ${reason}\x1b[0m\r\n`);
      if (closeViewer) {
        const current = viewer;
        viewer = null;
        current.closingByBroker = true;
        sendJson(current.socket, { type: "close", reason });
        current.socket.end();
      }
    }

    if (prevPhase !== "REVOKING" || !closed) {
      phase = "IDLE";
    }
  }

  function runStep({
    kind,
    writeLine,
    hasExitCode = true,
    timeoutMs,
    streamToViewer = false,
    captureOutput = false,
    onChunk,
    signal,
  }) {
    if (!sshChild || sshChild.exitCode !== null || !sshChild.stdin.writable) {
      return Promise.reject(new TtySessionError("SSH_CLOSED", "Persistent SSH TTY session is not connected."));
    }
    const nonce = randomBytes(8).toString("hex");
    const markerPrefix = `__VW_${kind}_${nonce}`;
    const regex = hasExitCode
      ? new RegExp(`(?:\\r?\\n|^)${markerPrefix}:(\\d+)__\\r?\\n`)
      : new RegExp(`(?:\\r?\\n|^)${markerPrefix}__\\r?\\n`);

    return new Promise((resolve, reject) => {
      const chunks = [];
      let capturedBytes = 0;
      let timer;
      const cleanup = () => {
        if (timer) clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
      };
      const finishResolve = (exitCode) => {
        cleanup();
        const output = captureOutput ? Buffer.concat(chunks).toString("utf8") : "";
        resolve({ exitCode, output });
      };
      const finishReject = (err) => {
        cleanup();
        if (activeStep === step) activeStep = null;
        reject(err);
      };
      const onAbort = () => {
        finishReject(new TtySessionError("CANCELLED", "Command cancelled by caller.", 130));
      };
      if (signal?.aborted) {
        onAbort();
        return;
      }
      signal?.addEventListener("abort", onAbort, { once: true });
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          finishReject(new TtySessionError("TIMEOUT", `Timed out waiting for SSH TTY step (${kind}).`));
        }, timeoutMs);
        timer.unref?.();
      }
      const step = {
        markerPrefix,
        hasExitCode,
        regex,
        streamToViewer,
        onOutput(buf) {
          if (captureOutput && capturedBytes < MAX_CAPTURE_BYTES) {
            const take = buf.subarray(0, MAX_CAPTURE_BYTES - capturedBytes);
            chunks.push(Buffer.from(take));
            capturedBytes += take.length;
          }
          onChunk?.(buf);
        },
        resolve: finishResolve,
        reject: finishReject,
      };
      activeStep = step;
      try {
        sshChild.stdin.write(writeLine(nonce));
      } catch {
        finishReject(new TtySessionError("SSH_WRITE_FAILED", "Failed to write to persistent SSH TTY session."));
        return;
      }
      pumpStdout();
    });
  }

  async function ensureRemoteShell(signal) {
    if (sshChild && sshChild.exitCode === null && sshChild.signalCode === null) {
      pool.touch(brokerId);
      return;
    }
    await pool.acquire(brokerId, {
      isIdle: () => phase === "IDLE",
      revoke: (reason) => revokeSession(reason, { closeViewer: true }),
    });
    phase = "BOOTING";
    rawStdout = Buffer.alloc(0);
    const args = [
      "-F",
      sshConfigPath,
      "-tt",
      "-o",
      "LogLevel=ERROR",
      "-o",
      "ServerAliveInterval=15",
      "-o",
      "ServerAliveCountMax=3",
      ...sshExtraArgs,
      "-p",
      String(port),
      "veilway@127.0.0.1",
    ];
    let stderrTail = "";
    const child = spawn(sshBinary, args, { stdio: ["pipe", "pipe", "pipe"] });
    sshChild = child;
    child.stdout.on("data", (chunk) => {
      if (sshChild !== child) return;
      rawStdout = Buffer.concat([rawStdout, chunk]);
      pumpStdout();
    });
    child.stderr.on("data", (chunk) => {
      if (sshChild !== child) return;
      stderrTail = (stderrTail + chunk.toString("utf8")).slice(-1024);
    });
    const onUnexpectedExit = () => {
      if (sshChild !== child) return;
      sshChild = null;
      pool.release(brokerId);
      clearIdleTimer();
      const step = activeStep;
      activeStep = null;
      if (step) {
        const detail = stderrTail.trim() ? " Check veilway_tunnel_list for gateway diagnostics." : "";
        step.reject(new TtySessionError("SSH_CLOSED", `Remote SSH TTY session ended unexpectedly.${detail}`));
      }
    };
    child.once("error", onUnexpectedExit);
    child.once("close", onUnexpectedExit);

    try {
      await runStep({
        kind: "BOOT",
        hasExitCode: false,
        timeoutMs: bootTimeoutMs,
        streamToViewer: false,
        captureOutput: false,
        signal,
        writeLine: (nonce) =>
          "stty -echo 2>/dev/null; exec env HISTFILE=/dev/null PS1='' PROMPT_COMMAND='' PAGER=cat GIT_PAGER=cat SYSTEMD_PAGER=cat DEBIAN_FRONTEND=noninteractive TERM=xterm-256color /bin/sh\n" +
          `stty -echo 2>/dev/null; trap ':' INT; PS1=''; unset HISTFILE; export PAGER=cat GIT_PAGER=cat SYSTEMD_PAGER=cat DEBIAN_FRONTEND=noninteractive; printf '\\n__VW_BOOT_%s__\\n' '${nonce}'\n`,
      });
    } catch (error) {
      await revokeSession("Failed to initialize remote SSH TTY shell.");
      throw error;
    }
  }

  async function waitForViewer(signal) {
    if (viewer) return viewer;
    const launched = await openTerminal({
      directory,
      nodePath,
      cliEntryPath,
      ttyConfigPath: configPath,
    });
    if (!launched && !viewer) {
      throw new TtySessionError(
        "TERMINAL_UNAVAILABLE",
        `Interactive sudo requires a local terminal window, which could not be opened automatically. Run this command in a local terminal to attach, then retry:\n${manualAttach}`,
      );
    }
    if (viewer) return viewer;
    return new Promise((resolve, reject) => {
      let timer;
      const cleanup = () => {
        clearTimeout(timer);
        viewerWaiters.delete(onAttached);
        signal?.removeEventListener("abort", onAbort);
      };
      const onAttached = (attached) => {
        cleanup();
        resolve(attached);
      };
      const onAbort = () => {
        cleanup();
        reject(new TtySessionError("CANCELLED", "Cancelled while waiting for local terminal window.", 130));
      };
      if (signal?.aborted) {
        onAbort();
        return;
      }
      signal?.addEventListener("abort", onAbort, { once: true });
      timer = setTimeout(() => {
        cleanup();
        reject(
          new TtySessionError(
            "TERMINAL_UNAVAILABLE",
            `Timed out waiting for the local terminal window to attach. Run this command manually in a terminal, then retry:\n${manualAttach}`,
          ),
        );
      }, attachWaitTimeoutMs);
      timer.unref?.();
      viewerWaiters.add(onAttached);
    });
  }

  async function interruptOrRecycleAfterCancel() {
    if (!sshChild || sshChild.exitCode !== null || !sshChild.stdin.writable) return;
    try {
      const drainNonce = randomBytes(8).toString("hex");
      const markerPrefix = `__VW_DRN_${drainNonce}`;
      const regex = new RegExp(`(?:\\r?\\n|^)${markerPrefix}__\\r?\\n`);
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("drain timeout")), 1500);
        timer.unref?.();
        activeStep = {
          markerPrefix,
          hasExitCode: false,
          regex,
          streamToViewer: false,
          resolve: () => {
            clearTimeout(timer);
            resolve();
          },
          reject: (err) => {
            clearTimeout(timer);
            reject(err);
          },
        };
        sshChild.stdin.write(`\x03\nstty -echo 2>/dev/null; printf '\\n__VW_DRN_%s__\\n' '${drainNonce}'\n`);
        pumpStdout();
      });
    } catch {
      await revokeSession("Recycled interrupted SSH TTY session.");
    }
  }

  function classifySudoRestriction(output) {
    if (/no new privileges/i.test(output)) {
      return new TtySessionError(
        "NO_NEW_PRIVILEGES",
        'Remote host or container enforces the kernel "no new privileges" flag; sudo cannot elevate privileges even with a password.',
      );
    }
    if (/not in the sudoers|may not run sudo/i.test(output)) {
      return new TtySessionError(
        "SUDO_NOT_ALLOWED",
        "Remote SSH account is not permitted to use sudo according to the host's sudoers policy.",
      );
    }
    return null;
  }

  async function executeInSession(command, onStdoutChunk, signal) {
    if (closed) {
      throw new TtySessionError("SESSION_CLOSED", "Tunnel SSH TTY broker is closed.");
    }
    if (typeof command !== "string" || !command.trim() || command.includes("\0")) {
      throw new TtySessionError("INVALID_COMMAND", "Provide a non-empty command without NUL bytes.");
    }
    const encoded = encodePosixPrintfOctal(command);
    if (encoded.length > MAX_COMMAND_ENCODED_BYTES) {
      throw new TtySessionError(
        "COMMAND_TOO_LONG",
        "Command is too long for a single PTY line. Write multi-line scripts to ~/.veilway-staging/<task>.sh via standard ssh first, then execute 'sudo /bin/bash ~/.veilway-staging/<task>.sh' via tty exec.",
      );
    }

    clearIdleTimer();
    try {
      await ensureRemoteShell(signal);

      // 1. Fast non-interactive ticket probe inside the persistent PTY.
      phase = "PROBING";
      const probe = await runStep({
        kind: "PRB",
        hasExitCode: true,
        timeoutMs: probeTimeoutMs,
        streamToViewer: false,
        captureOutput: true,
        signal,
        writeLine: (nonce) =>
          `stty -echo 2>/dev/null; LC_ALL=C sudo -n -v 2>&1; printf '\\n__VW_PRB_%s:%d__\\n' '${nonce}' "$?"\n`,
      });

      if (probe.exitCode !== 0) {
        const restriction = classifySudoRestriction(probe.output);
        if (restriction) throw restriction;

        // 2. Human unlock phase: pause idle eviction, attach visible terminal, run sudo -v once.
        phase = "AWAITING_HUMAN";
        await waitForViewer(signal);
        writeToViewer(
          `\r\n\x1b[1;36m[Veilway 提权确认]\x1b[0m 应用 ID: ${applicationId}\r\n` +
            `\x1b[33m待执行命令:\x1b[0m ${command}\r\n` +
            "请在下方输入远端账号的 sudo 密码解锁当前会话（按 Ctrl+C 取消，关闭本窗口将即刻收回权限）：\r\n",
        );

        let unlock;
        try {
          unlock = await runStep({
            kind: "UNL",
            hasExitCode: true,
            timeoutMs: unlockTimeoutMs,
            streamToViewer: true,
            captureOutput: true,
            signal,
            writeLine: (nonce) =>
              `stty -echo 2>/dev/null; trap ':' INT; ( trap - INT; sudo -v ); __vw_u=$?; stty -echo 2>/dev/null; printf '\\n__VW_UNL_%s:%d__\\n' '${nonce}' "$__vw_u"\n`,
          });
        } catch (error) {
          if (error?.code === "CANCELLED" || error?.code === "TIMEOUT") {
            phase = "REVOKING";
            await interruptOrRecycleAfterCancel();
          }
          throw error;
        }

        const unlockRestriction = classifySudoRestriction(unlock.output);
        if (unlockRestriction) throw unlockRestriction;
        if (unlock.exitCode !== 0) {
          writeToViewer(
            `\r\n\x1b[31m[Veilway] sudo 解锁未通过或已取消 (exit=${unlock.exitCode})，目标命令未执行。\x1b[0m\r\n`,
          );
          throw new TtySessionError(
            "UNLOCK_CANCELLED",
            `Sudo authentication failed or was cancelled by user (exit ${unlock.exitCode}). Do not retry automatically.`,
            unlock.exitCode || 1,
          );
        }
        writeToViewer("\r\n\x1b[32m[Veilway] sudo 会话已解锁，正在执行命令...\x1b[0m\r\n");
      }

      // 3. Execute the single-step command inside the unlocked persistent PTY.
      phase = "RUNNING_CMD";
      writeToViewer(`\x1b[1;34m$ ${command}\x1b[0m\r\n`);
      let result;
      try {
        result = await runStep({
          kind: "END",
          hasExitCode: true,
          timeoutMs: 0,
          streamToViewer: true,
          captureOutput: false,
          onChunk: onStdoutChunk,
          signal,
          writeLine: (nonce) =>
            `stty -echo 2>/dev/null; trap ':' INT; __vw_c=$(printf '%b' '${encoded}'); ( trap - INT; eval "$__vw_c" ); __vw_rc=$?; stty -echo 2>/dev/null; printf '\\n__VW_END_%s:%d__\\n' '${nonce}' "$__vw_rc"\n`,
        });
      } catch (error) {
        if (error?.code === "CANCELLED") {
          phase = "REVOKING";
          await interruptOrRecycleAfterCancel();
        }
        throw error;
      }

      writeToViewer(
        result.exitCode === 0
          ? "\x1b[90m[完成 exit=0]\x1b[0m\r\n"
          : `\x1b[31m[退出 exit=${result.exitCode}]\x1b[0m\r\n`,
      );
      return result.exitCode;
    } finally {
      if (!closed) {
        phase = "IDLE";
        scheduleIdleTimer();
      }
    }
  }

  function enqueueExclusive(fn) {
    const run = serialQueue.then(fn, fn);
    serialQueue = run.catch(() => {});
    return run;
  }

  function handleAttachConnection(socket) {
    if (viewer && viewer.socket !== socket) {
      const previous = viewer;
      viewer = null;
      previous.replaced = true;
      sendJson(previous.socket, { type: "close", reason: "Replaced by a newer terminal window." });
      previous.socket.end();
    }
    const attached = { socket, replaced: false, closingByBroker: false };
    viewer = attached;
    writeToViewer(
      `\x1b[1;36m╭─ Veilway 提权会话 · 应用 ${applicationId}\x1b[0m\r\n` +
        "\x1b[1;36m│\x1b[0m 保持本窗口开启以维持提权会话并实时查看后续特权操作。\r\n" +
        "\x1b[1;36m│\x1b[0m 运行中按 Ctrl+C 中断当前命令；空闲时按 Ctrl+D 或关闭窗口即刻收回 sudo 权限。\r\n" +
        "\x1b[1;36m╰────────────────────────────────────────────────────────────\x1b[0m\r\n",
    );
    for (const waiter of viewerWaiters) waiter(attached);
    viewerWaiters.clear();

    socket.once("close", () => {
      if (viewer === attached) {
        viewer = null;
        if (!closed && !attached.replaced && !attached.closingByBroker) {
          void revokeSession("Elevated terminal window was closed by user; sudo session revoked.");
        }
      }
    });

    return async (msg) => {
      if (!msg || typeof msg !== "object" || viewer !== attached) return;
      if (msg.type === "input" && typeof msg.data === "string" && msg.data.length <= 8192) {
        const bytes = Buffer.from(msg.data, "base64");
        try {
          if (phase === "AWAITING_HUMAN") {
            if (sshChild?.stdin?.writable) {
              sshChild.stdin.write(Buffer.from(bytes));
            }
          } else if (phase === "RUNNING_CMD") {
            if (bytes.includes(0x03) && sshChild?.stdin?.writable) {
              sshChild.stdin.write("\x03");
            }
          } else if (phase === "IDLE") {
            if (bytes.includes(0x04)) {
              await revokeSession("Sudo session closed by user (Ctrl+D).", { closeViewer: true });
            }
          }
        } finally {
          bytes.fill(0);
        }
      }
    };
  }

  function handleClientSocket(socket) {
    ipcSockets.add(socket);
    socket.once("close", () => ipcSockets.delete(socket));
    socket.on("error", () => socket.destroy());

    let pending = Buffer.alloc(0);
    let authenticatedRole = null;
    let onMessage = null;
    const execAbort = new AbortController();
    socket.once("close", () => execAbort.abort());

    async function processLine(line) {
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        socket.destroy();
        return;
      }
      if (!authenticatedRole) {
        if (!msg || typeof msg !== "object" || !verifyToken(token, msg.token)) {
          sendJson(socket, { type: "error", code: "UNAUTHORIZED", message: "Unauthorized local TTY client." });
          socket.end();
          return;
        }
        if (msg.role === "attach") {
          authenticatedRole = "attach";
          onMessage = handleAttachConnection(socket);
          return;
        }
        if (msg.role === "revoke") {
          authenticatedRole = "revoke";
          await enqueueExclusive(async () => {
            await revokeSession("Sudo session explicitly revoked.", { closeViewer: true });
          });
          sendJson(socket, { type: "revoked", ok: true });
          socket.end();
          return;
        }
        if (msg.role === "exec") {
          authenticatedRole = "exec";
          const command = msg.command;
          try {
            const exitCode = await enqueueExclusive(() => {
              if (execAbort.signal.aborted) {
                throw new TtySessionError("CANCELLED", "Command cancelled before execution.", 130);
              }
              return executeInSession(
                command,
                (chunk) => sendJson(socket, { type: "stdout", data: chunk.toString("base64") }),
                execAbort.signal,
              );
            });
            sendJson(socket, { type: "exit", code: exitCode });
          } catch (error) {
            const code = error instanceof TtySessionError ? error.code : "TTY_EXEC_FAILED";
            const exitCode = error instanceof TtySessionError ? error.exitCode : 1;
            const message =
              error instanceof TtySessionError
                ? error.message
                : "Elevated SSH TTY command could not be completed.";
            sendJson(socket, { type: "error", code, exitCode, message });
          } finally {
            socket.end();
          }
          return;
        }
        socket.destroy();
        return;
      }
      if (onMessage) await onMessage(msg);
    }

    let chain = Promise.resolve();
    socket.on("data", (chunk) => {
      pending = Buffer.concat([pending, chunk]);
      let nl;
      while ((nl = pending.indexOf(10)) !== -1) {
        if (nl > MAX_IPC_LINE_BYTES) {
          socket.destroy();
          return;
        }
        const line = pending.subarray(0, nl).toString("utf8").trim();
        pending = pending.subarray(nl + 1);
        if (line) {
          chain = chain.then(() => processLine(line)).catch(() => socket.destroy());
        }
      }
      if (pending.length > MAX_IPC_LINE_BYTES) socket.destroy();
    });
  }

  const server = net.createServer(handleClientSocket);
  try {
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(socketPath, () => {
        server.off("error", reject);
        resolve();
      });
    });
    if (process.platform !== "win32") {
      await chmod(socketPath, 0o600);
    }
    await writeFile(
      configPath,
      JSON.stringify({
        version: 1,
        socket: socketPath,
        token,
        application_id: applicationId,
      }),
      { mode: 0o600, flag: "wx" },
    );
  } catch (error) {
    server.close();
    if (shortSocketDir) await rm(shortSocketDir, { recursive: true, force: true }).catch(() => {});
    throw error;
  }

  async function close() {
    if (closed) return;
    closed = true;
    clearIdleTimer();
    await revokeSession("Tunnel closed; elevated SSH TTY session terminated.", { closeViewer: true });
    for (const sock of ipcSockets) sock.destroy();
    ipcSockets.clear();
    await new Promise((resolve) => server.close(resolve));
    if (shortSocketDir) {
      await rm(shortSocketDir, { recursive: true, force: true }).catch(() => {});
    }
  }

  return {
    configPath,
    manualAttachCommand: manualAttach,
    close,
  };
}

function connectIpc(socketPath) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(socketPath);
    socket.once("error", reject);
    socket.once("connect", () => {
      socket.off("error", reject);
      resolve(socket);
    });
  });
}

export async function runTtyAttach(
  ttyConfigPath,
  streams = { stdin: process.stdin, stdout: process.stdout, stderr: process.stderr },
) {
  if (!streams.stdin?.isTTY || typeof streams.stdin.setRawMode !== "function") {
    throw new TtySessionError("NOT_A_TTY", "Run veilway tty attach inside an interactive terminal.");
  }
  const config = await readTtyConfig(ttyConfigPath);
  const socket = await connectIpc(config.socket).catch(() => {
    throw new TtySessionError("CONNECT_FAILED", "Could not connect to the Veilway SSH TTY session. The tunnel may have closed.");
  });

  const wasRaw = Boolean(streams.stdin.isRaw);
  let restored = false;
  const restoreTerminal = () => {
    if (restored) return;
    restored = true;
    try {
      if (streams.stdin?.isTTY) streams.stdin.setRawMode(wasRaw);
    } catch {}
    try {
      streams.stdin?.pause?.();
    } catch {}
  };

  const onSignal = () => {
    restoreTerminal();
    socket.destroy();
  };
  process.once("SIGTERM", onSignal);
  process.once("SIGHUP", onSignal);

  const onData = (chunk) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    sendJson(socket, { type: "input", data: buf.toString("base64") });
  };
  const onResize = () => {
    if (streams.stdout?.columns && streams.stdout?.rows) {
      sendJson(socket, {
        type: "resize",
        cols: streams.stdout.columns,
        rows: streams.stdout.rows,
      });
    }
  };

  try {
    streams.stdin.setRawMode(true);
    streams.stdin.resume();
    if (streams.stdout?.isTTY) {
      streams.stdout.write(`\x1b]0;Veilway 提权会话 (${config.application_id})\x07`);
    }
    sendJson(socket, {
      token: config.token,
      role: "attach",
      cols: streams.stdout?.columns || 80,
      rows: streams.stdout?.rows || 24,
    });
    streams.stdin.on("data", onData);
    streams.stdout?.on?.("resize", onResize);

    const rl = createInterface({ input: socket, crlfDelay: Infinity });
    for await (const line of rl) {
      if (!line.trim()) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        break;
      }
      if (msg.type === "output" && typeof msg.data === "string") {
        streams.stdout.write(Buffer.from(msg.data, "base64"));
      } else if (msg.type === "error") {
        throw new TtySessionError(msg.code || "ATTACH_ERROR", msg.message || "Attach rejected.");
      } else if (msg.type === "close") {
        break;
      }
    }
  } finally {
    // Always restore termios BEFORE closing descriptors (avoiding broken terminal echo).
    streams.stdin.off?.("data", onData);
    streams.stdout?.off?.("resize", onResize);
    process.off("SIGTERM", onSignal);
    process.off("SIGHUP", onSignal);
    restoreTerminal();
    socket.destroy();
  }
}

export async function runTtyExec(
  ttyConfigPath,
  command,
  streams = { stdout: process.stdout, stderr: process.stderr },
) {
  const config = await readTtyConfig(ttyConfigPath);
  const socket = await connectIpc(config.socket).catch(() => {
    throw new TtySessionError("CONNECT_FAILED", "Could not connect to the Veilway SSH TTY session. Verify the tunnel is still open.");
  });
  try {
    sendJson(socket, { token: config.token, role: "exec", command });
    const rl = createInterface({ input: socket, crlfDelay: Infinity });
    for await (const line of rl) {
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      if (msg.type === "stdout" && typeof msg.data === "string") {
        streams.stdout.write(Buffer.from(msg.data, "base64"));
      } else if (msg.type === "stderr" && typeof msg.data === "string") {
        streams.stderr.write(Buffer.from(msg.data, "base64"));
      } else if (msg.type === "exit" && Number.isInteger(msg.code)) {
        return { exitCode: msg.code };
      } else if (msg.type === "error") {
        throw new TtySessionError(
          msg.code || "TTY_EXEC_FAILED",
          msg.message || "Elevated SSH TTY command failed.",
          Number.isInteger(msg.exitCode) ? msg.exitCode : 1,
        );
      }
    }
    throw new TtySessionError("CONNECTION_LOST", "SSH TTY broker closed before returning command status.");
  } finally {
    socket.destroy();
  }
}

export async function runTtyRevoke(ttyConfigPath) {
  const config = await readTtyConfig(ttyConfigPath);
  const socket = await connectIpc(config.socket).catch(() => {
    throw new TtySessionError("CONNECT_FAILED", "Could not connect to the Veilway SSH TTY session. The tunnel may already be closed.");
  });
  try {
    sendJson(socket, { token: config.token, role: "revoke" });
    const rl = createInterface({ input: socket, crlfDelay: Infinity });
    for await (const line of rl) {
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      if (msg.type === "revoked") return { revoked: true };
      if (msg.type === "error") {
        throw new TtySessionError(msg.code || "REVOKE_FAILED", msg.message || "Could not revoke SSH TTY session.");
      }
    }
    return { revoked: true };
  } finally {
    socket.destroy();
  }
}
