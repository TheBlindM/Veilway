import { execFile, spawn } from "node:child_process";
import { constants } from "node:fs";
import { access, writeFile } from "node:fs/promises";
import { isAbsolute, join, delimiter } from "node:path";
import { promisify } from "node:util";

const execute = promisify(execFile);

function isSafePath(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    isAbsolute(value) &&
    !/[\u0000\r\n]/.test(value)
  );
}

export function quotePosix(value) {
  return "'" + String(value).replaceAll("'", "'\\''") + "'";
}

function quotePowerShell(value) {
  return "'" + String(value).replaceAll("'", "''") + "'";
}

export function formatManualAttachCommand({
  nodePath = process.execPath,
  cliEntryPath,
  ttyConfigPath,
}) {
  if (!isSafePath(nodePath) || !isSafePath(cliEntryPath) || !isSafePath(ttyConfigPath)) {
    return "veilway tty attach --tty-config <tty_config_path>";
  }
  if (process.platform === "win32") {
    return `& ${quotePowerShell(nodePath)} ${quotePowerShell(cliEntryPath)} tty attach --tty-config ${quotePowerShell(ttyConfigPath)}`;
  }
  return `${quotePosix(nodePath)} ${quotePosix(cliEntryPath)} tty attach --tty-config ${quotePosix(ttyConfigPath)}`;
}

async function writePosixAttachWrapper(
  directory,
  name,
  nodePath,
  cliEntryPath,
  subcommandTokens,
  targetConfigPath,
) {
  const scriptPath = join(directory, name);
  const body = [
    "#!/bin/sh",
    `exec ${quotePosix(nodePath)} ${quotePosix(cliEntryPath)} ${subcommandTokens.join(" ")} ${quotePosix(targetConfigPath)}`,
    "",
  ].join("\n");
  await writeFile(scriptPath, body, { mode: 0o700 });
  return scriptPath;
}

async function resolveExecutable(name, pathValue) {
  if (!pathValue) return undefined;
  for (const dir of pathValue.split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, name);
    try {
      await access(candidate, constants.X_OK);
      return candidate;
    } catch {
      // Try next directory on PATH.
    }
  }
  return undefined;
}

async function linuxDesktopEnvironment() {
  const env = { ...process.env };
  if (env.DISPLAY || env.WAYLAND_DISPLAY) return env;
  try {
    const { stdout } = await execute("systemctl", ["--user", "show-environment"], {
      timeout: 1500,
      maxBuffer: 32768,
    });
    const allowed = new Set([
      "DISPLAY",
      "WAYLAND_DISPLAY",
      "XAUTHORITY",
      "DBUS_SESSION_BUS_ADDRESS",
      "XDG_RUNTIME_DIR",
    ]);
    for (const line of stdout.split("\n")) {
      const eq = line.indexOf("=");
      if (eq <= 0) continue;
      const key = line.slice(0, eq);
      if (allowed.has(key) && !env[key]) env[key] = line.slice(eq + 1);
    }
  } catch {
    // Headless or non-systemd session.
  }
  return env;
}

function spawnDetached(binary, args, env) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (ok) => {
      if (!settled) {
        settled = true;
        resolve(ok);
      }
    };
    try {
      const child = spawn(binary, args, {
        detached: true,
        stdio: "ignore",
        env,
      });
      child.once("error", () => finish(false));
      child.once("spawn", () => {
        child.unref();
        finish(true);
      });
    } catch {
      finish(false);
    }
  });
}

// Launch a visible local OS terminal attached to the private TTY broker socket.
// Never invokes a shell with untrusted text; paths are validated and single-quoted
// or passed through environment variables.
export async function openTerminalWindow({
  directory,
  nodePath = process.execPath,
  cliEntryPath,
  ttyConfigPath,
  subcommand = ["tty", "attach", "--tty-config"],
  configPath,
}) {
  const targetConfigPath = configPath ?? ttyConfigPath;
  if (process.env.VEILWAY_OPEN_TERMINAL === "0") return false;
  if (
    !isSafePath(directory) ||
    !isSafePath(nodePath) ||
    !isSafePath(cliEntryPath) ||
    !isSafePath(targetConfigPath) ||
    !Array.isArray(subcommand) ||
    subcommand.length === 0 ||
    subcommand.some((s) => typeof s !== "string" || !/^[a-z0-9-]+$/i.test(s))
  ) {
    return false;
  }
  try {
    if (process.platform === "darwin") {
      // LaunchServices file association opens Terminal.app / iTerm2 without
      // triggering AppleEvents Automation TCC prompts on the MCP host app.
      const scriptPath = await writePosixAttachWrapper(
        directory,
        "attach.command",
        nodePath,
        cliEntryPath,
        subcommand,
        targetConfigPath,
      );
      await execute("open", [scriptPath], {
        timeout: 4000,
        maxBuffer: 4096,
      });
      return true;
    }
    if (process.platform === "linux") {
      const env = await linuxDesktopEnvironment();
      if (!env.DISPLAY && !env.WAYLAND_DISPLAY) return false;
      const scriptPath = await writePosixAttachWrapper(
        directory,
        "attach.sh",
        nodePath,
        cliEntryPath,
        subcommand,
        targetConfigPath,
      );
      const candidates = [
        ["x-terminal-emulator", ["-e", scriptPath]],
        ["gnome-terminal", ["--", scriptPath]],
        ["konsole", ["-e", scriptPath]],
        ["xfce4-terminal", ["-x", scriptPath]],
        ["mate-terminal", ["-x", scriptPath]],
        ["kitty", [scriptPath]],
        ["alacritty", ["-e", scriptPath]],
        ["wezterm", ["start", "--", scriptPath]],
        ["xterm", ["-e", scriptPath]],
      ];
      for (const [name, args] of candidates) {
        const binary = await resolveExecutable(name, env.PATH);
        if (binary && (await spawnDetached(binary, args, env))) return true;
      }
      return false;
    }
    if (process.platform === "win32") {
      await execute(
        "powershell.exe",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          "$ErrorActionPreference='Stop'; $argsList = @($env:VEILWAY_TTY_ENTRY) + ($env:VEILWAY_TTY_SUBCMD -split ' ') + @($env:VEILWAY_TTY_CONFIG); Start-Process -FilePath $env:VEILWAY_TTY_NODE -ArgumentList $argsList",
        ],
        {
          windowsHide: true,
          timeout: 4000,
          maxBuffer: 4096,
          env: {
            ...process.env,
            VEILWAY_TTY_NODE: nodePath,
            VEILWAY_TTY_ENTRY: cliEntryPath,
            VEILWAY_TTY_SUBCMD: subcommand.join(" "),
            VEILWAY_TTY_CONFIG: targetConfigPath,
          },
        },
      );
      return true;
    }
    return false;
  } catch {
    return false;
  }
}
