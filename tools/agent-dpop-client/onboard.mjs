// Zero-leakage SSH onboarding workflow (`veilway onboard scan|stage`) — ADR-0030.
import { execFile } from "node:child_process";
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { constants } from "node:fs";
import { chmod, mkdtemp, open, readFile, rename, rm, unlink, writeFile } from "node:fs/promises";
import net from "node:net";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { openOnboardingBrowser } from "./browser-login.mjs";
import { createSessionClient } from "./client.mjs";
import { identityStore } from "./local-identity.mjs";
import {
  computeSaltedCredTag,
  decryptFinalShellPassword,
  decryptTabbyVault,
  extractTShellLocatorSecret,
  extractTermiusLocatorSecret,
  inspectPrivateKeyText,
  matchKnownHosts,
  parseSimpleYaml,
  safeReadText,
  scanAllLocalSshSources,
  verifyPrivateKeyPassphrase,
} from "./ssh-scanners.mjs";
import { openTerminalWindow } from "./terminal-launch.mjs";

const execute = promisify(execFile);
const SCAN_SNAPSHOT_TTL_MS = 30 * 60 * 1000;
const FORBIDDEN_ENDPOINT_KEYS = [
  "host",
  "port",
  "user",
  "username",
  "route",
  "jump_hosts",
  "jumpHosts",
  "proxy",
  "proxy_url",
  "authentication",
];

export class OnboardError extends Error {
  constructor(code, message, exitCode = 1) {
    super(message);
    this.code = code;
    this.exitCode = exitCode;
  }
}

function lockedLocatorTag(saltBuf, locator) {
  const digest = createHmac("sha256", saltBuf)
    .update(`locked:${JSON.stringify(locator || {})}`)
    .digest("hex")
    .slice(0, 20);
  return `cred_${digest}`;
}

async function writeProtectedJson(directory, filename, value) {
  const target = join(directory, filename);
  const temp = join(directory, `.${filename}.${randomUUID()}.tmp`);
  const handle = await open(temp, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600);
  try {
    await handle.writeFile(JSON.stringify(value, null, 2) + "\n", "utf8");
    await handle.sync();
  } finally {
    await handle.close();
  }
  await rename(temp, target);
  if (process.platform !== "win32") {
    await chmod(target, 0o600).catch(() => {});
  }
  return target;
}

async function readProtectedJson(directory, filename) {
  const target = join(directory, filename);
  try {
    const raw = await readFile(target, "utf8");
    return JSON.parse(raw);
  } catch (err) {
    if (err.code === "ENOENT") return null;
    throw new OnboardError("SCAN_STATE_INVALID", "Local onboarding scan state is unreadable. Run `veilway onboard scan` again.");
  }
}

function redactCandidateForOutput(handle, item, saltBuf, allKnownHosts) {
  const knownPins = matchKnownHosts(allKnownHosts, item.host, item.port);
  let credTag = null;
  let credentialState = "missing";
  if (item.secretDescriptor) {
    credTag = computeSaltedCredTag(saltBuf, item.secretDescriptor);
    credentialState = item.secretDescriptor.needsPassphrase ? "locked" : "ready";
  } else if (item.lockedBy && item.locator) {
    credTag = lockedLocatorTag(saltBuf, item.locator);
    credentialState = "locked";
  }

  const jumpHosts = (item.jumpHosts || []).map((hop) => {
    const hopPins = matchKnownHosts(allKnownHosts, hop.host, hop.port);
    let hopTag = null;
    let hopState = "missing";
    if (hop.secretDescriptor) {
      hopTag = computeSaltedCredTag(saltBuf, hop.secretDescriptor);
      hopState = hop.secretDescriptor.needsPassphrase ? "locked" : "ready";
    } else if (hop.lockedBy && hop.locator) {
      hopTag = lockedLocatorTag(saltBuf, hop.locator);
      hopState = "locked";
    }
    return {
      public: {
        host: hop.host,
        port: hop.port,
        user: hop.user,
        authentication: hop.authentication,
        ...(hopTag ? { cred_tag: hopTag } : {}),
        credential_state: hopState,
        ...(hop.lockedBy ? { locked_by: basenameLockLabel(hop.lockedBy) } : {}),
        known_hosts_matched: hopPins.length > 0,
      },
      stored: {
        host: hop.host,
        port: hop.port,
        user: hop.user,
        authentication: hop.authentication,
        cred_tag: hopTag,
        cred_label: hop.credLabel || null,
        source_named: Boolean(hop.sourceNamed),
        locked_by: hop.lockedBy || null,
        locator: hop.locator || null,
        known_host_fingerprints: hopPins,
      },
    };
  });

  let proxyStored = null;
  if (item.proxy?.url) {
    const pTag = item.proxy.secretDescriptor
      ? computeSaltedCredTag(saltBuf, item.proxy.secretDescriptor)
      : null;
    proxyStored = {
      url: item.proxy.url,
      cred_tag: pTag,
      locator: item.proxy.locator || null,
    };
  }

  return {
    public: {
      handle,
      source: item.source,
      source_name: item.sourceName,
      ...(item.sourceGroup ? { source_group: item.sourceGroup } : {}),
      host: item.host,
      port: item.port,
      user: item.user,
      authentication: item.authentication,
      ...(item.authInferred ? { auth_inferred: item.authInferred } : {}),
      ...(credTag ? { cred_tag: credTag } : {}),
      credential_state: credentialState,
      ...(item.lockedBy ? { locked_by: basenameLockLabel(item.lockedBy) } : {}),
      known_hosts_matched: knownPins.length > 0,
      ...(jumpHosts.length ? { jump_hosts: jumpHosts.map((j) => j.public) } : {}),
      ...(proxyStored ? { proxy_url: proxyStored.url } : {}),
      ...(item.routeWarnings?.length ? { route_warnings: item.routeWarnings } : {}),
      ...(item.proxyCommandHint ? { proxy_command_hint: item.proxyCommandHint } : {}),
    },
    // Stored locally in 0600 file: ZERO plaintext passwords or private key PEMs!
    stored: {
      handle,
      source: item.source,
      source_name: item.sourceName,
      source_group: item.sourceGroup || null,
      host: item.host,
      port: item.port,
      user: item.user,
      authentication: item.authentication,
      auth_inferred: item.authInferred || null,
      cred_tag: credTag,
      cred_label: item.credLabel || null,
      source_named: Boolean(item.sourceNamed),
      locked_by: item.lockedBy || null,
      locator: item.locator || null,
      known_host_fingerprints: knownPins,
      jump_hosts: jumpHosts.map((j) => j.stored),
      proxy: proxyStored,
      route_warnings: item.routeWarnings || [],
      proxy_command_hint: item.proxyCommandHint || null,
    },
  };
}

function basenameLockLabel(lockedBy) {
  if (typeof lockedBy !== "string") return undefined;
  if (lockedBy.startsWith("ssh-key-passphrase:")) {
    return `ssh-key-passphrase:${basename(lockedBy.slice("ssh-key-passphrase:".length))}`;
  }
  return lockedBy;
}

export async function runOnboardScan(settings, scanOptions = {}) {
  const store = identityStore(settings.origin, settings.workspace, undefined, settings.userId);
  const { rawItems, defaultKeys, allKnownHosts } = await scanAllLocalSshSources(scanOptions);
  const saltBuf = randomBytes(32);
  const scanId = randomUUID();
  const now = Date.now();
  const expiresAt = now + SCAN_SNAPSHOT_TTL_MS;

  const publicCandidates = [];
  const storedCandidates = {};
  rawItems.forEach((item, index) => {
    const handle = `cand_${String(index + 1).padStart(2, "0")}`;
    const built = redactCandidateForOutput(handle, item, saltBuf, allKnownHosts);
    publicCandidates.push(built.public);
    storedCandidates[handle] = built.stored;
  });

  const publicDefaultKeys = [];
  const storedDefaultKeys = [];
  for (const dk of defaultKeys) {
    const tag = computeSaltedCredTag(saltBuf, dk.secretDescriptor);
    publicDefaultKeys.push({
      cred_tag: tag,
      label: `~/.ssh/${dk.filename}`,
      needs_passphrase: dk.inspected.encrypted,
    });
    storedDefaultKeys.push({
      cred_tag: tag,
      filename: dk.filename,
      label: `~/.ssh/${dk.filename}`,
      needs_passphrase: dk.inspected.encrypted,
      locked_by: dk.inspected.encrypted ? `ssh-key-passphrase:${dk.keyPath}` : null,
      locator: dk.locator,
    });
  }

  const snapshot = {
    version: 1,
    scan_id: scanId,
    created_at: now,
    expires_at: expiresAt,
    salt_hex: saltBuf.toString("hex"),
    candidates: storedCandidates,
    default_keys: storedDefaultKeys,
  };

  await store.inspect((dir) => writeProtectedJson(dir, "onboard-scan.json", snapshot));

  return {
    scan_id: scanId,
    expires_at: new Date(expiresAt).toISOString(),
    candidate_count: publicCandidates.length,
    default_ssh_keys: publicDefaultKeys,
    candidates: publicCandidates,
  };
}

// ---------------------------------------------------------------------------
// Secret Extraction & Local Single-Prompt Unlock (Tier 1 + Tier 2)
// ---------------------------------------------------------------------------

async function extractImmediateSecret(locator, termiusOptions, termiusStageCache) {
  if (!locator) return null;
  if (locator.type === "tshell-db" || locator.type === "tshell-proxy") {
    return await extractTShellLocatorSecret(locator);
  }
  if (locator.type === "termius-credential" || locator.type === "termius-proxy") {
    return await extractTermiusLocatorSecret(locator, termiusOptions, termiusStageCache);
  }
  if (locator.type === "ssh-key-file") {
    const pem = safeReadText(locator.keyPath, 128 * 1024);
    if (!pem) return null;
    const pub = safeReadText(`${locator.keyPath}.pub`, 16 * 1024);
    const inspected = inspectPrivateKeyText(pem, pub);
    if (!inspected) return null;
    return {
      data: {
        type: "keypair",
        private_key: inspected.normalizedPem,
        ...(inspected.publicKeyLine ? { public_key: inspected.publicKeyLine } : {}),
      },
      inspected,
    };
  }
  if (locator.type === "finalshell-json") {
    try {
      const cfg = JSON.parse(safeReadText(locator.filePath) || "{}");
      const pwd = cfg.password ? decryptFinalShellPassword(String(cfg.password)) : null;
      if (!pwd) return null;
      return {
        type: "password",
        ...(cfg.user_name ? { username: String(cfg.user_name) } : {}),
        password: pwd,
      };
    } catch {
      return null;
    }
  }
  if (locator.type === "tabby-inline-password") {
    try {
      const parsed = parseSimpleYaml(safeReadText(locator.configPath) || "");
      const prof = (parsed?.profiles || []).find(
        (p) =>
          (locator.profileId && String(p.id) === String(locator.profileId)) ||
          (p.options?.host === locator.host && String(p.options?.user || "") === locator.user),
      );
      const pw = prof?.options?.password;
      if (typeof pw === "string" && pw.length > 0) {
        return { type: "password", username: locator.user, password: pw };
      }
    } catch {
      return null;
    }
  }
  return null;
}

async function readMacOsKeychainPassword(host, port, user) {
  if (process.platform !== "darwin") return null;
  const services = port && port !== 22 ? [`ssh@${host}:${port}`, `ssh@${host}`] : [`ssh@${host}`, `ssh@${host}:22`];
  for (const svc of services) {
    try {
      const { stdout } = await execute(
        "security",
        ["find-generic-password", "-s", svc, "-a", user, "-w"],
        { timeout: 15000, maxBuffer: 16384 },
      );
      const pw = stdout.replace(/\r?\n$/, "");
      if (pw) return pw;
    } catch {
      // Try next service name.
    }
  }
  return null;
}

function promptHiddenLine(promptText) {
  return new Promise((resolve) => {
    process.stderr.write(promptText);
    const stdin = process.stdin;
    const wasRaw = stdin.isRaw;
    if (stdin.isTTY && typeof stdin.setRawMode === "function") {
      stdin.setRawMode(true);
    }
    stdin.resume();
    let buf = "";
    function onData(chunk) {
      const str = chunk.toString("utf8");
      for (const ch of str) {
        if (ch === "\r" || ch === "\n") {
          cleanup();
          process.stderr.write("\n");
          resolve(buf);
          return;
        }
        if (ch === "\u0003" || ch === "\u0004") {
          cleanup();
          process.stderr.write("\n");
          resolve("");
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          buf = buf.slice(0, -1);
        } else if (ch >= " ") {
          buf += ch;
        }
      }
    }
    function cleanup() {
      stdin.removeListener("data", onData);
      if (stdin.isTTY && typeof stdin.setRawMode === "function") {
        stdin.setRawMode(Boolean(wasRaw));
      }
      stdin.pause();
    }
    stdin.on("data", onData);
  });
}

async function collectAnswersInCurrentTty(prompts) {
  const answers = {};
  process.stderr.write(
    "\nVeilway local SSH credential unlock (press Enter to skip any item and fill in browser instead):\n",
  );
  for (const p of prompts) {
    const val = await promptHiddenLine(`  • ${p.label}: `);
    if (val) answers[p.id] = val;
  }
  return answers;
}

async function collectAnswersViaSpawnedTerminal(prompts) {
  const tempDir = await mkdtemp(join(tmpdir(), "vw-unlock-"));
  await chmod(tempDir, 0o700).catch(() => {});
  const token = randomBytes(32).toString("hex");
  const socketPath =
    process.platform === "win32"
      ? `\\\\.\\pipe\\veilway-unlock-${randomUUID()}`
      : join(tempDir, "unlock.sock");
  const configPath = join(tempDir, "unlock.json");
  await writeFile(
    configPath,
    JSON.stringify({ socket_path: socketPath, token, prompts }),
    { mode: 0o600 },
  );

  return await new Promise((resolve) => {
    let settled = false;
    const finish = (answers) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        server.close();
      } catch {}
      rm(tempDir, { recursive: true, force: true }).catch(() => {});
      resolve(answers || {});
    };

    const server = net.createServer((socket) => {
      const rl = createInterface({ input: socket, crlfDelay: Infinity });
      rl.once("line", (line) => {
        try {
          const msg = JSON.parse(line);
          const a = Buffer.from(token, "utf8");
          const b = Buffer.from(String(msg?.token || ""), "utf8");
          if (a.length === b.length && timingSafeEqual(a, b) && typeof msg.answers === "object") {
            socket.end(JSON.stringify({ ok: true }) + "\n");
            finish(msg.answers);
            return;
          }
        } catch {}
        socket.destroy();
      });
    });

    const timer = setTimeout(() => finish({}), 90_000);
    timer.unref?.();

    server.on("error", () => finish({}));
    server.listen(socketPath, async () => {
      if (process.platform !== "win32") {
        await chmod(socketPath, 0o600).catch(() => {});
      }
      const cliEntryPath = fileURLToPath(new URL("./agent.mjs", import.meta.url));
      const opened = await openTerminalWindow({
        directory: tempDir,
        cliEntryPath,
        subcommand: ["onboard", "attach-unlock", "--unlock-config"],
        configPath,
      });
      if (!opened) finish({});
    });
  });
}

export async function runOnboardUnlockAttach(configPath) {
  const raw = await readFile(configPath, "utf8");
  const cfg = JSON.parse(raw);
  const answers = await collectAnswersInCurrentTty(cfg.prompts || []);
  await new Promise((resolve, reject) => {
    const sock = net.createConnection(cfg.socket_path, () => {
      sock.write(JSON.stringify({ token: cfg.token, answers }) + "\n");
    });
    sock.on("data", () => {
      sock.end();
      resolve();
    });
    sock.on("error", reject);
    sock.on("close", resolve);
  });
}

// ---------------------------------------------------------------------------
// Stage Selection Parsing, Immutable Endpoint Enforcement & DPoP Submission
// ---------------------------------------------------------------------------

function normalizeSelectionInput(rawInput, snapshotCandidates) {
  let itemsList;
  let credOverrides = {};
  if (Array.isArray(rawInput)) {
    itemsList = rawInput.map((entry) => (typeof entry === "string" ? { handle: entry } : entry));
  } else if (rawInput && typeof rawInput === "object" && Array.isArray(rawInput.items)) {
    itemsList = rawInput.items.map((entry) =>
      typeof entry === "string" ? { handle: entry } : entry,
    );
    if (rawInput.credentials && typeof rawInput.credentials === "object") {
      credOverrides = rawInput.credentials;
    }
  } else {
    throw new OnboardError(
      "INVALID_STAGE_INPUT",
      'Stage input must be an array of handles or an object `{ "items": [{ "handle": "cand_01", "suggested_name": "..." }] }`.',
    );
  }

  if (itemsList.length === 0) {
    throw new OnboardError("EMPTY_STAGE_SELECTION", "Select at least one scanned SSH candidate handle to stage.");
  }

  const normalized = [];
  const seen = new Set();
  for (const entry of itemsList) {
    if (!entry || typeof entry !== "object") {
      throw new OnboardError("INVALID_STAGE_ITEM", "Each staged item must be a handle string or object.");
    }
    for (const forbidden of FORBIDDEN_ENDPOINT_KEYS) {
      if (Object.hasOwn(entry, forbidden)) {
        throw new OnboardError(
          "ENDPOINT_IMMUTABLE",
          `Agent stage input cannot modify connection field "${forbidden}"; endpoint and route edits are restricted to the browser confirmation page.`,
        );
      }
    }
    const handle = String(entry.handle || entry.item_id || "").trim();
    if (!handle || !Object.hasOwn(snapshotCandidates, handle)) {
      throw new OnboardError(
        "UNKNOWN_HANDLE",
        `Unknown or expired candidate handle "${handle}". Run \`veilway onboard scan\` first.`,
      );
    }
    if (seen.has(handle)) continue;
    seen.add(handle);
    normalized.push({
      handle,
      suggested_name:
        typeof entry.suggested_name === "string" && entry.suggested_name.trim()
          ? entry.suggested_name.trim().slice(0, 80)
          : undefined,
      suggested_group:
        typeof entry.suggested_group === "string" && entry.suggested_group.trim()
          ? entry.suggested_group.trim().slice(0, 256)
          : undefined,
      description:
        typeof entry.description === "string" && entry.description.trim()
          ? entry.description.trim().slice(0, 512)
          : undefined,
      suggested_credential_name:
        typeof entry.suggested_credential_name === "string" && entry.suggested_credential_name.trim()
          ? entry.suggested_credential_name.trim().slice(0, 80)
          : undefined,
    });
  }
  return { selections: normalized, credOverrides };
}

export async function runOnboardStage(auth, settings, options = {}) {
  const context = await auth.context();
  if (!context) {
    throw new OnboardError(
      "NOT_ENROLLED",
      "This device is not enrolled with Veilway yet. Run `veilway login` first.",
    );
  }

  const store = identityStore(settings.origin, settings.workspace, undefined, settings.userId);
  let snapshot = await store.inspect((dir) => readProtectedJson(dir, "onboard-scan.json"));
  if ((!snapshot || snapshot.expires_at <= Date.now()) && options.all) {
    await runOnboardScan(settings, options.scanOptions);
    snapshot = await store.inspect((dir) => readProtectedJson(dir, "onboard-scan.json"));
  }
  if (!snapshot || snapshot.expires_at <= Date.now()) {
    throw new OnboardError(
      "SCAN_EXPIRED",
      "No active local SSH scan snapshot found (or snapshot expired after 30 minutes). Run `veilway onboard scan` first.",
    );
  }

  const rawSelection = options.all
    ? Object.keys(snapshot.candidates)
    : options.selectionInput;
  const { selections, credOverrides } = normalizeSelectionInput(rawSelection, snapshot.candidates);
  const saltBuf = Buffer.from(snapshot.salt_hex, "hex");

  // Gather required unlock prompts ONLY for selected handles + their jump hosts.
  const neededPrompts = new Map();
  let needsKeychain = false;
  let tabbyConfigPathForVault = null;

  function collectLockNeeds(slot) {
    if (!slot?.locked_by) return;
    if (slot.locked_by === "tabby-vault") {
      tabbyConfigPathForVault = slot.locator?.configPath || tabbyConfigPathForVault;
      neededPrompts.set("tabby-vault", {
        id: "tabby-vault",
        label: "Tabby Vault master passphrase",
      });
    } else if (slot.locked_by.startsWith("ssh-key-passphrase:")) {
      const keyPath = slot.locked_by.slice("ssh-key-passphrase:".length);
      neededPrompts.set(slot.locked_by, {
        id: slot.locked_by,
        label: `Passphrase for SSH private key (${basename(keyPath)})`,
      });
    } else if (slot.locked_by === "os-keychain" && process.platform === "darwin") {
      needsKeychain = true;
    }
  }

  for (const sel of selections) {
    const cand = snapshot.candidates[sel.handle];
    collectLockNeeds(cand);
    for (const hop of cand.jump_hosts || []) collectLockNeeds(hop);
  }

  let unlockAnswers = {};
  if (!options.noUnlock && neededPrompts.size > 0) {
    const promptList = [...neededPrompts.values()];
    if (process.stdin.isTTY && process.stderr.isTTY) {
      unlockAnswers = await collectAnswersInCurrentTty(promptList);
    } else {
      unlockAnswers = await collectAnswersViaSpawnedTerminal(promptList);
    }
  }

  let unlockedTabbyVault = null;
  if (unlockAnswers["tabby-vault"] && tabbyConfigPathForVault) {
    try {
      const parsed = parseSimpleYaml(safeReadText(tabbyConfigPathForVault) || "");
      unlockedTabbyVault = decryptTabbyVault(parsed?.vault, unlockAnswers["tabby-vault"]);
    } catch {
      process.stderr.write("Tabby Vault passphrase could not decrypt vault; falling back to browser entry.\n");
    }
  }

  // Resolve and deduplicate credentials in memory.
  const credentialsByTag = new Map();
  const termiusStageCache = new Map();

  function upsertCredential(tag, entry) {
    const existing = credentialsByTag.get(tag);
    if (!existing) {
      credentialsByTag.set(tag, entry);
      return;
    }
    if (!existing.data && entry.data) existing.data = entry.data;
    if (existing.needs_passphrase && !entry.needs_passphrase) existing.needs_passphrase = false;
    if (!existing.suggested_name && entry.suggested_name) existing.suggested_name = entry.suggested_name;
    if (entry.source_named) existing.source_named = true;
    if (entry.is_default_ssh_key) existing.is_default_ssh_key = true;
  }

  async function resolveSlotSecret(slot, suggestedCredName) {
    if (!slot?.locator) {
      return { credTag: null, authentication: slot?.authentication || "password" };
    }
    const loc = slot.locator;
    const ovName =
      suggestedCredName ||
      (slot.cred_tag && credOverrides[slot.cred_tag]?.suggested_name) ||
      slot.cred_label ||
      undefined;

    // 1. SSH key file on disk (encrypted or unencrypted).
    if (loc.type === "ssh-key-file") {
      const extracted = await extractImmediateSecret(loc);
      if (!extracted) return { credTag: null, authentication: "private_key" };
      const { data, inspected } = extracted;
      let needsPassphrase = inspected.encrypted;
      const lockId = `ssh-key-passphrase:${loc.keyPath}`;
      const providedPw = unlockAnswers[lockId];
      if (needsPassphrase && providedPw && verifyPrivateKeyPassphrase(inspected.normalizedPem, providedPw)) {
        data.passphrase = providedPw;
        needsPassphrase = false;
      }
      const tag = computeSaltedCredTag(saltBuf, {
        kind: "keypair",
        publicFingerprint: inspected.publicFingerprint,
        normalizedPem: inspected.normalizedPem,
      });
      upsertCredential(tag, {
        cred_tag: tag,
        kind: "keypair",
        ...(ovName ? { suggested_name: String(ovName).slice(0, 80) } : {}),
        source_named: Boolean(slot.source_named),
        is_default_ssh_key: false,
        ...(slot.cred_label ? { label: slot.cred_label } : {}),
        needs_passphrase: needsPassphrase,
        data,
      });
      return { credTag: tag, authentication: "private_key" };
    }

    // 2. Tabby Vault secrets (unlocked in memory or deferred).
    if (loc.type === "tabby-vault-password" || loc.type === "tabby-vault-key") {
      if (unlockedTabbyVault && Array.isArray(unlockedTabbyVault.secrets)) {
        if (loc.type === "tabby-vault-password") {
          const hit = unlockedTabbyVault.secrets.find(
            (s) =>
              s.type === "ssh:password" &&
              s.key?.host === loc.host &&
              s.key?.user === loc.user &&
              (Number(s.key?.port) || 22) === (Number(loc.port) || 22),
          );
          if (hit?.value) {
            const pw = String(hit.value);
            const tag = computeSaltedCredTag(saltBuf, { kind: "password", password: pw });
            upsertCredential(tag, {
              cred_tag: tag,
              kind: "password",
              ...(ovName ? { suggested_name: String(ovName).slice(0, 80) } : {}),
              source_named: false,
              is_default_ssh_key: false,
              needs_passphrase: false,
              data: { type: "password", username: loc.user, password: pw },
            });
            return { credTag: tag, authentication: "password" };
          }
        } else if (loc.type === "tabby-vault-key") {
          const hit = unlockedTabbyVault.secrets.find(
            (s) => s.type === "file" && s.key?.id === loc.vaultKeyId,
          );
          if (hit?.value) {
            const pemText = Buffer.isBuffer(hit.value)
              ? hit.value.toString("utf8")
              : typeof hit.value === "string"
                ? hit.value
                : "";
            const inspected = inspectPrivateKeyText(pemText);
            if (inspected) {
              const tag = computeSaltedCredTag(saltBuf, {
                kind: "keypair",
                publicFingerprint: inspected.publicFingerprint,
                normalizedPem: inspected.normalizedPem,
              });
              upsertCredential(tag, {
                cred_tag: tag,
                kind: "keypair",
                ...(ovName ? { suggested_name: String(ovName).slice(0, 80) } : {}),
                source_named: false,
                is_default_ssh_key: false,
                needs_passphrase: inspected.encrypted,
                data: { type: "keypair", private_key: inspected.normalizedPem },
              });
              return { credTag: tag, authentication: "private_key" };
            }
          }
        }
      }
      return { credTag: null, authentication: slot.authentication || "password" };
    }

    // 3. macOS Keychain (`keytar` Tabby passwords).
    if (loc.type === "tabby-keychain") {
      if (!options.noUnlock && needsKeychain) {
        const pw = await readMacOsKeychainPassword(loc.host, loc.port, loc.user);
        if (pw) {
          const tag = computeSaltedCredTag(saltBuf, { kind: "password", password: pw });
          upsertCredential(tag, {
            cred_tag: tag,
            kind: "password",
            ...(ovName ? { suggested_name: String(ovName).slice(0, 80) } : {}),
            source_named: false,
            is_default_ssh_key: false,
            needs_passphrase: false,
            data: { type: "password", username: loc.user, password: pw },
          });
          return { credTag: tag, authentication: "password" };
        }
      }
      return { credTag: null, authentication: "password" };
    }

    // 4. Tier-1 direct silent extraction (T-Shell, Termius, FinalShell, Tabby inline).
    const data = await extractImmediateSecret(loc, options.scanOptions?.termius, termiusStageCache);
    if (!data) return { credTag: null, authentication: slot.authentication || "password" };
    const isKey = data.type === "keypair";
    const inspected = isKey ? inspectPrivateKeyText(data.private_key) : null;
    const tag = computeSaltedCredTag(
      saltBuf,
      isKey
        ? {
            kind: "keypair",
            publicFingerprint: inspected?.publicFingerprint,
            normalizedPem: inspected?.normalizedPem || data.private_key,
          }
        : { kind: "password", password: data.password },
    );
    upsertCredential(tag, {
      cred_tag: tag,
      kind: isKey ? "keypair" : "password",
      ...(ovName ? { suggested_name: String(ovName).slice(0, 80) } : {}),
      source_named: Boolean(slot.source_named),
      is_default_ssh_key: false,
      ...(slot.cred_label ? { label: slot.cred_label } : {}),
      needs_passphrase: Boolean(isKey && inspected?.encrypted && !data.passphrase),
      data,
    });
    return { credTag: tag, authentication: isKey ? "private_key" : "password" };
  }

  // Also stage discovered `~/.ssh/id_*` default keys if any OpenSSH item was selected so human can switch keys in 1 click (Q17).
  const hasOpenSshItem = selections.some((s) => snapshot.candidates[s.handle]?.source === "openssh");
  if (hasOpenSshItem && Array.isArray(snapshot.default_keys)) {
    for (const dk of snapshot.default_keys) {
      const res = await resolveSlotSecret(
        {
          locator: dk.locator,
          cred_tag: dk.cred_tag,
          cred_label: dk.label,
          source_named: true,
          authentication: "private_key",
        },
        `OpenSSH · ${dk.filename}`,
      );
      if (res.credTag && credentialsByTag.has(res.credTag)) {
        credentialsByTag.get(res.credTag).is_default_ssh_key = true;
      }
    }
  }

  const stagedItems = [];
  for (const sel of selections) {
    const cand = snapshot.candidates[sel.handle];
    const primaryResolved = await resolveSlotSecret(cand, sel.suggested_credential_name);

    const stagedJumps = [];
    for (const hop of cand.jump_hosts || []) {
      const hopResolved = await resolveSlotSecret(hop);
      stagedJumps.push({
        host: hop.host,
        port: hop.port,
        user: hop.user,
        authentication: hopResolved.authentication,
        ...(hopResolved.credTag ? { cred_tag: hopResolved.credTag } : {}),
        ...(hop.known_host_fingerprints?.length
          ? { known_host_fingerprints: hop.known_host_fingerprints }
          : {}),
      });
    }

    let stagedProxy;
    if (cand.proxy?.url) {
      const proxyResolved = cand.proxy.locator
        ? await resolveSlotSecret({ locator: cand.proxy.locator, authentication: "password" })
        : { credTag: null };
      stagedProxy = {
        url: cand.proxy.url,
        ...(proxyResolved.credTag ? { cred_tag: proxyResolved.credTag } : {}),
      };
    }

    stagedItems.push({
      item_id: cand.handle,
      source: cand.source,
      source_name: cand.source_name,
      ...(cand.source_group ? { source_group: cand.source_group } : {}),
      suggested_name: sel.suggested_name || cand.source_name || cand.host,
      ...(sel.suggested_group || cand.source_group
        ? { suggested_group: sel.suggested_group || cand.source_group }
        : {}),
      ...(sel.description ? { description: sel.description } : {}),
      host: cand.host,
      port: cand.port,
      user: cand.user,
      authentication: primaryResolved.authentication,
      ...(primaryResolved.credTag ? { cred_tag: primaryResolved.credTag } : {}),
      ...(cand.auth_inferred ? { auth_inferred: cand.auth_inferred } : {}),
      ...(cand.known_host_fingerprints?.length
        ? { known_host_fingerprints: cand.known_host_fingerprints }
        : {}),
      ...(stagedProxy ? { proxy: stagedProxy } : {}),
      ...(stagedJumps.length ? { jump_hosts: stagedJumps } : {}),
      ...(cand.route_warnings?.length ? { route_warnings: cand.route_warnings } : {}),
      ...(cand.proxy_command_hint ? { proxy_command_hint: cand.proxy_command_hint } : {}),
    });
  }

  // Submit encrypted staging batch via DPoP session.
  const remote = createSessionClient(context.config);
  let tokenExpiresAt = 0;
  async function ensureSession() {
    if (Date.now() + 20_000 < tokenExpiresAt) return;
    const session = await remote.exchangeSession(context.grant);
    tokenExpiresAt = Date.parse(session.expires_at);
  }

  try {
    await ensureSession();
    const createResp = await remote.resourceRequest({
      method: "POST",
      path: "/api/v1/device-onboarding/batches",
      body: JSON.stringify({
        client_type: context.config.clientType,
        items: stagedItems,
        credentials: [...credentialsByTag.values()],
      }),
    });
    const created = JSON.parse(createResp.body.toString("utf8"));
    const browserOpened = await openOnboardingBrowser(created.confirmation_url, settings.origin);

    process.stderr.write(
      `Veilway SSH onboarding batch staged (${created.item_count} hosts).\n${
        browserOpened
          ? "Browser opened for confirmation."
          : "Open the confirmation page in your signed-in browser:"
      }\nConfirm: ${created.confirmation_url}\n`,
    );

    if (options.noWait) {
      return {
        batch_id: created.batch_id,
        status: created.status,
        confirmation_url: created.confirmation_url,
        browser_opened: browserOpened,
        item_count: created.item_count,
        expires_at: created.expires_at,
      };
    }

    process.stderr.write("Waiting for browser confirmation…\n");
    while (true) {
      await delay(2000);
      await ensureSession();
      const pollResp = await remote.resourceRequest({
        method: "GET",
        path: `/api/v1/device-onboarding/batches/${created.batch_id}`,
      });
      const state = JSON.parse(pollResp.body.toString("utf8"));
      if (["committed", "discarded", "expired"].includes(state.status)) {
        return {
          batch_id: created.batch_id,
          status: state.status,
          confirmation_url: created.confirmation_url,
          browser_opened: browserOpened,
          decided_at: state.decided_at,
          outcomes: state.outcomes || [],
        };
      }
    }
  } finally {
    await remote.close().catch(() => {});
  }
}
