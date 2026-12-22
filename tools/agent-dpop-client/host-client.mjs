import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execute = promisify(execFile);
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const GENERIC_CLIENT_NAMES = new Set(["mcp", "mcp-client", "client", "unknown", "stdio"]);
const JS_RUNTIME_BASENAMES = new Set(["node", "node.exe", "bun", "bun.exe", "deno", "deno.exe"]);
const NODE_VALUE_FLAGS = new Set(["-r", "--require", "--import", "--loader", "--experimental-loader", "-c", "--conditions"]);
const NODE_INLINE_FLAGS = new Set(["-e", "--eval", "-p", "--print"]);
const WRAPPER_EXEC_BASENAMES = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "cmd",
  "cmd.exe",
  "npx",
  "npx.cmd",
  "npm",
  "npm.cmd",
  "veilway-launcher",
  "veilway-launcher.cmd",
  "veilway-launcher.exe",
]);
const WRAPPER_SCRIPT_BASENAMES = new Set(["npx", "npx-cli.js", "npm", "npm-cli.js"]);

const HOST_DESCRIPTORS = [
  {
    slug: "workbuddy-ai",
    matchBundle: (id) => id === "com.workbuddy.workbuddy-ai",
    envKeys: ["WORKBUDDY_AI_CONFIG_DIR"],
    pathSubstrings: ["/workbuddy ai.app/", "/workbuddy ai/resources/", "/workbuddy-ai/resources/"],
    basenames: new Set(["workbuddy ai", "workbuddy ai.exe", "workbuddy-ai", "workbuddy-ai.exe"]),
    clientNames: new Set(["workbuddy ai", "workbuddy-ai", "workbuddyai"]),
  },
  {
    slug: "workbuddy",
    matchBundle: (id) => id === "com.tencent.workbuddy" || id.startsWith("com.tencent.workbuddy."),
    envKeys: ["WORKBUDDY_CONFIG_DIR", "WORKBUDDY_VERSION"],
    pathSubstrings: ["/workbuddy.app/", "/workbuddy/resources/"],
    basenames: new Set(["workbuddy", "workbuddy.exe"]),
    clientNames: new Set(["workbuddy", "work-buddy"]),
  },
  {
    slug: "codebuddy",
    matchBundle: (id) =>
      id === "com.tencent.codebuddy" || id === "com.tencent.codebuddycn" || id.startsWith("com.tencent.codebuddy."),
    envKeys: ["CODEBUDDY_CONFIG_DIR", "CODEBUDDY_INTERNET_ENVIRONMENT"],
    pathSubstrings: ["/codebuddy.app/", "/codebuddy cn.app/", "@tencent-ai/codebuddy-code"],
    basenames: new Set(["codebuddy", "codebuddy.exe", "codebuddy.cmd", "codebuddy.js", "codebuddy-code", "codebuddy-code.cmd"]),
    clientNames: new Set(["codebuddy", "codebuddy-code", "codebuddy code", "cbc"]),
  },
  {
    slug: "antigravity",
    matchBundle: (id) => id === "com.google.antigravity" || id.startsWith("com.google.antigravity."),
    envKeys: ["ANTIGRAVITY_AGENT", "ANTIGRAVITY_AGENTAPI_EXE", "ANTIGRAVITY_APP_DATA_DIR"],
    pathSubstrings: ["/antigravity.app/", "/antigravity/resources/"],
    basenames: new Set(["antigravity", "antigravity.exe", "agy", "agy.exe", "agy.cmd"]),
    clientNames: new Set(["antigravity", "google antigravity", "agy"]),
  },
  {
    slug: "codex",
    matchBundle: (id) => id === "com.openai.codex",
    envKeys: ["CODEX_CI", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED", "CODEX_THREAD_ID"],
    pathSubstrings: ["/codex.app/", "@openai/codex"],
    basenames: new Set(["codex", "codex.exe", "codex.cmd", "codex.js"]),
    clientNames: new Set(["codex", "codex-mcp-client", "openai-codex", "codex cli"]),
  },
  {
    slug: "claude-desktop",
    matchBundle: (id) => id === "com.anthropic.claudefordesktop",
    envKeys: [],
    pathSubstrings: ["/claude.app/"],
    basenames: new Set(),
    clientNames: new Set(["claude desktop", "claude-desktop"]),
  },
  {
    slug: "claude-code",
    envKeys: ["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_SSE_PORT"],
    pathSubstrings: ["@anthropic-ai/claude-code", "/.claude/local/"],
    basenames: new Set(["claude", "claude.exe", "claude.cmd", "claude-code", "claude-code.cmd"]),
    clientNames: new Set(["claude code", "claude-code", "claude"]),
  },
  {
    slug: "cursor",
    matchBundle: (id) => id === "com.todesktop.230313mzl4w4u92" || id.startsWith("com.cursor."),
    envKeys: ["CURSOR_TRACE_ID", "CURSOR_AGENT"],
    pathSubstrings: ["/cursor.app/", "/cursor/resources/"],
    basenames: new Set(["cursor", "cursor.exe", "cursor.cmd", "cursor-agent", "cursor-agent.exe", "cursor-agent.cmd"]),
    clientNames: new Set(["cursor", "cursor-vscode", "cursor-agent"]),
  },
  {
    slug: "windsurf",
    matchBundle: (id) => id === "com.exafunction.windsurf" || id === "com.codeium.windsurf",
    envKeys: [],
    pathSubstrings: ["/windsurf.app/", "/windsurf/resources/"],
    basenames: new Set(["windsurf", "windsurf.exe", "windsurf.cmd"]),
    clientNames: new Set(["windsurf"]),
  },
];

function validExplicitClientType(raw) {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 128 || CONTROL_CHAR_RE.test(trimmed)) return undefined;
  return trimmed;
}

function hasEnv(env, key) {
  const value = env?.[key];
  return typeof value === "string" && value.trim().length > 0;
}

function matchHostEnvironment(env) {
  if (!env || typeof env !== "object") return undefined;
  const rawBundle = typeof env.__CFBundleIdentifier === "string" ? env.__CFBundleIdentifier.trim().toLowerCase() : "";
  if (rawBundle) {
    for (const host of HOST_DESCRIPTORS) {
      if (host.matchBundle?.(rawBundle)) return host.slug;
    }
  }
  for (const host of HOST_DESCRIPTORS) {
    if (host.envKeys.some((key) => hasEnv(env, key))) return host.slug;
  }
  return undefined;
}

function splitQuotedTokens(input) {
  const tokens = [];
  const re = /"([^"]*)"|'([^']*)'|([^\s"']+)/g;
  let match;
  while ((match = re.exec(input)) !== null) {
    const token = match[1] ?? match[2] ?? match[3];
    if (token) tokens.push(token);
  }
  return tokens;
}

function extractCommandTargets(rawCommand) {
  if (typeof rawCommand !== "string") return [];
  const trimmed = rawCommand.trim();
  if (!trimmed) return [];

  let tokens;
  if (!trimmed.startsWith('"') && !trimmed.startsWith("'")) {
    const appBundleExec = /^([^\r\n]*?\.app\/[^\s"']+)(?:\s+([\s\S]*))?$/i.exec(trimmed);
    tokens = appBundleExec
      ? [appBundleExec[1], ...splitQuotedTokens(appBundleExec[2] ?? "")]
      : splitQuotedTokens(trimmed);
  } else {
    tokens = splitQuotedTokens(trimmed);
  }
  if (tokens.length === 0) return [];

  const normalizePath = (p) => p.replaceAll("\\", "/").toLowerCase();
  const basenameOf = (normalized) => {
    const idx = normalized.lastIndexOf("/");
    return idx >= 0 ? normalized.slice(idx + 1) : normalized;
  };

  const execPath = normalizePath(tokens[0]);
  const execBase = basenameOf(execPath);
  const targets = [{ path: execPath, base: execBase }];

  if (JS_RUNTIME_BASENAMES.has(execBase)) {
    for (let i = 1; i < tokens.length; i++) {
      const lowerFlag = tokens[i].toLowerCase();
      if (NODE_INLINE_FLAGS.has(lowerFlag)) break;
      if (NODE_VALUE_FLAGS.has(lowerFlag)) {
        i += 1;
        continue;
      }
      if (tokens[i].startsWith("-")) continue;
      const scriptPath = normalizePath(tokens[i]);
      targets.push({ path: scriptPath, base: basenameOf(scriptPath) });
      break;
    }
  }
  return targets;
}

function matchHostCommandPath(rawCommand) {
  const targets = extractCommandTargets(rawCommand);
  if (targets.length === 0) return undefined;
  for (const host of HOST_DESCRIPTORS) {
    for (const target of targets) {
      if (host.pathSubstrings.some((part) => target.path.includes(part)) || host.basenames.has(target.base)) {
        return host.slug;
      }
    }
  }
  return undefined;
}

function normalizeClientInfoName(rawName) {
  if (typeof rawName !== "string") return undefined;
  const trimmed = rawName.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) return undefined;
  const lower = trimmed.toLowerCase();
  for (const host of HOST_DESCRIPTORS) {
    if (host.clientNames.has(lower)) return host.slug;
  }
  const slug = lower
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  if (!slug || GENERIC_CLIENT_NAMES.has(slug)) return undefined;
  return slug;
}

export function resolveImmediateHostClient(env = process.env) {
  return validExplicitClientType(env?.VEILWAY_CLIENT_TYPE) ?? matchHostEnvironment(env);
}

export function resolveHostClient({
  env = process.env,
  parentCommand,
  clientInfoName,
  mode = "mcp",
} = {}) {
  return (
    resolveImmediateHostClient(env) ??
    matchHostCommandPath(parentCommand) ??
    normalizeClientInfoName(clientInfoName) ??
    (mode === "cli" ? "veilway-cli" : "mcp")
  );
}

function isLauncherWrapperCommand(commandLine) {
  const targets = extractCommandTargets(commandLine);
  if (targets.length === 0) return false;
  if (WRAPPER_EXEC_BASENAMES.has(targets[0].base) || targets[0].path.includes("veilway-launcher")) {
    return true;
  }
  if (targets.length > 1) {
    return WRAPPER_SCRIPT_BASENAMES.has(targets[1].base) || targets[1].path.includes("veilway-launcher");
  }
  return false;
}

async function readProcessStep(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 1) return undefined;
  try {
    if (process.platform === "win32") {
      const { stdout } = await execute(
        "powershell.exe",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          `$p = Get-CimInstance Win32_Process -Filter "ProcessId = ${pid}" -ErrorAction SilentlyContinue; if ($p) { "$($p.ParentProcessId)|$($p.CommandLine)" }`,
        ],
        { windowsHide: true, timeout: 1500, maxBuffer: 16384 },
      );
      const line = stdout.trim();
      const sep = line.indexOf("|");
      if (sep <= 0) return undefined;
      return {
        ppid: Number.parseInt(line.slice(0, sep), 10),
        command: line.slice(sep + 1).trim(),
      };
    }
    const { stdout } = await execute("ps", ["-o", "ppid=,command=", "-p", String(pid)], {
      timeout: 1000,
      maxBuffer: 16384,
    });
    const match = /^\s*(\d+)\s+(.+)$/.exec(stdout.trim());
    if (!match) return undefined;
    return {
      ppid: Number.parseInt(match[1], 10),
      command: match[2].trim(),
    };
  } catch {
    return undefined;
  }
}

export async function inspectHostParentCommand() {
  let pid = process.ppid;
  for (let depth = 0; depth < 4; depth++) {
    const step = await readProcessStep(pid);
    if (!step?.command) return undefined;
    if (matchHostCommandPath(step.command)) return step.command;
    if (!isLauncherWrapperCommand(step.command)) return step.command;
    pid = step.ppid;
  }
  return undefined;
}
