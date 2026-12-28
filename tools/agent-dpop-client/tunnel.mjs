import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { once } from "node:events";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { createServer } from "node:net";
import WebSocket from "ws";
import { createProof, diagnosticId, gatewayError, gatewayFailure, requestSession, requestWithDpop } from "./client.mjs";
import { notifySshVerification } from "./browser-login.mjs";
import { windowsAcl } from "./local-identity.mjs";
import { createSshTtyBroker } from "./ssh-tty.mjs";
import { quotePosix } from "./terminal-launch.mjs";

const CLI_ENTRY_PATH = fileURLToPath(new URL("./agent.mjs", import.meta.url));

const MAX_DATA = 16 * 1024;
const MAX_CLIENTS = 64;
const MAX_REJECTION_BYTES = 8 * 1024;
// The bridge can drain for one second, and SSH can take three more to clean up.
const GATEWAY_CLOSE_GRACE_MS = 1500;
const SSH_CLOSE_GRACE_MS = 4500;

async function upgradeRejection(response) {
  const deadline = setTimeout(() => response.destroy(), 1000);
  let envelope;
  try {
    if (/^application\/json(?:;|$)/i.test(response.headers["content-type"] ?? "")) {
      const chunks = [];
      let size = 0;
      for await (const chunk of response) {
        size += chunk.length;
        if (size > MAX_REJECTION_BYTES) break;
        chunks.push(chunk);
      }
      if (response.complete && size <= MAX_REJECTION_BYTES) {
        envelope = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      }
    }
  } catch {
    // An invalid, truncated or stalled error body still has an HTTP status.
  } finally {
    clearTimeout(deadline);
    response.destroy();
  }
  const error = gatewayError(response.statusCode, envelope);
  error.requestId ??= diagnosticId(response.headers["x-request-id"]);
  return error;
}

function upgrade(url, config, token, nonce, signal, identity) {
  // DPoP binds the HTTP GET that performs the WebSocket upgrade.
  const proof = createProof(config.privateKey, {
    method: "GET", url: url.href, nonce, accessToken: token,
  });
  const wsUrl = new URL(url);
  wsUrl.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return new Promise((resolve, reject) => {
    const socket = new WebSocket(wsUrl, {
      headers: {
        Authorization: `DPoP ${token}`, DPoP: proof,
        ...(identity.publicKey
          ? { "Veilway-SSH-Public-Key": identity.publicKey }
          : { "Veilway-Tunnel-Verifier": identity.verifier }),
      },
      ca: config.ca, followRedirects: false, perMessageDeflate: false,
      maxPayload: MAX_DATA + 1, handshakeTimeout: 10000, signal,
    });
    socket.on("error", reject);
    let connectionId;
    let sshRenewal;
    let sshInteractive;
    socket.once("upgrade", (response) => {
      connectionId = diagnosticId(response.headers["veilway-connection-id"]);
      sshRenewal = response.headers["veilway-ssh-renewal"] === "1";
      sshInteractive = response.headers["veilway-ssh-interactive"] === "1";
      socket.pause();
    });
    socket.once("open", () => {
      socket.pause();
      resolve({ socket, connectionId, sshRenewal, sshInteractive });
    });
    socket.once("unexpected-response", (_request, response) => {
      const challenge = response.headers["dpop-nonce"];
      if (!nonce && response.statusCode === 401 && typeof challenge === "string" &&
          /\bDPoP\b.*\berror="use_dpop_nonce"/.test(response.headers["www-authenticate"] ?? "") &&
          /^[\x21-\x7e]{16,256}$/.test(challenge)) {
        response.destroy();
        resolve({ nonce: challenge });
      } else {
        upgradeRejection(response).then(reject, reject);
      }
    });
  });
}

const MAX_LISTENERS = 16;
export const isTunnelId = (value) => typeof value === "string" && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value);

function applicationUrl(config, id, endpoint, query) {
  const url = new URL(`/api/v1/applications/${id}/${endpoint}`, config.publicOrigin);
  url.search = new URLSearchParams(query).toString();
  return url;
}

function closeRuntime(config, session) {
  return requestWithDpop({ ...config, signal: AbortSignal.timeout(2000) }, {
    method: "POST",
    path: `/api/v1/runtime-sessions/${encodeURIComponent(session.runtime_session_id)}/end`,
    accessToken: session.session_token,
  }).catch(() => {});
}

const CLOSE_FAILURES = Object.freeze({
  access_revoked: "Application access revoked",
  access_recheck_failed: "Gateway could not revalidate application access",
  access_recheck_timeout: "Application access recheck timed out",
  application_changed: "Application configuration changed",
  application_disabled: "Application disabled",
  application_removed: "Application removed",
  audit_write_failed: "Gateway could not record the connection",
  connection_budget_reached: "Connection limit reached",
  output_limit: "Connection output limit reached",
  credentials_changed: "Application credentials changed",
  credentials_unavailable: "Application credentials unavailable",
  device_expired: "Device access expired",
  device_revoked: "Device access revoked",
  idle_timeout: "Connection idle timeout",
  session_expired: "Gateway session expired",
  session_lifetime_reached: "Connection lifetime limit reached",
  session_revoked: "Gateway session revoked",
  heartbeat_timeout: "Gateway connection heartbeat timed out",
  gateway_shutdown: "Gateway shut down",
  authentication_failed: "Native connection setup failed",
  authentication_timeout: "Native connection setup timed out",
  ssh_handshake_failed: "SSH handshake with the gateway failed",
  ssh_authentication_failed: "SSH authentication with the gateway failed",
  ssh_interaction_cancelled: "SSH verification cancelled or the browser session ended",
  ssh_interaction_timeout: "SSH verification timed out",
  ssh_interaction_required: "SSH sign-in required a human response",
  ssh_interaction_rejected: "The SSH server rejected verification",
  ssh_interaction_limit: "SSH verification exceeded the challenge limits",
  ssh_interaction_invalid: "Invalid SSH verification response",
  ssh_interaction_unsupported: "Unsupported SSH authentication sequence",
  ssh_interaction_disconnected: "The SSH server disconnected during verification",
  ssh_exec_only: "This SSH application allows non-PTY commands only",
  ssh_upstream_failed: "SSH connection to the upstream failed",
  ssh_channel_open_failed: "Upstream SSH channel could not be opened",
  ssh_exec_timeout: "SSH command execution time limit reached",
  upstream_resolution_failed: "Upstream address could not be resolved",
  upstream_connect_failed: "Upstream connection failed",
  upstream_proxy_failed: "Outbound proxy connection failed",
  upstream_host_key_failed: "Upstream SSH host key verification failed",
  upstream_handshake_failed: "Upstream protocol handshake failed",
  upstream_authentication_failed: "Upstream authentication failed",
  upstream_channel_failed: "Upstream channel could not be opened",
  upstream_timeout: "Upstream connection timed out",
  upstream_reset: "Upstream connection reset",
  upstream_transport_error: "Upstream SSH transport ended unexpectedly",
  ssh_exit_unknown: "Upstream SSH channel closed without an exit status",
  upstream_tls_eof: "Upstream connection ended unexpectedly",
  relay_error: "Gateway could not relay the connection",
  http_transport_error: "HTTP connection to the gateway ended unexpectedly",
});

function closeFailure(status, reason, connectionId, downstreamEof) {
  if (status === 1000 || (status === 1006 && downstreamEof)) return undefined;
  const code = status === 1011 && Object.hasOwn(CLOSE_FAILURES, reason) ? reason : "connection_interrupted";
  return {
    code,
    message: CLOSE_FAILURES[code] ?? "Gateway connection interrupted",
    ...(connectionId && { connection_id: connectionId }),
  };
}

async function issueTunnelSession(config) {
  const started = performance.now();
  const session = await requestSession(config, {});
  const seconds = session.expires_in;
  const expiresAt = Number.isSafeInteger(seconds) && seconds > 0
    ? started + seconds * 1000 : undefined;
  return { session, expiresAt };
}

function renewSshAuthorization(config, result, url, expiresAt, onIssued) {
  const ws = result.socket;
  const path = `${url.pathname}/${result.connectionId}/renew`;
  const stopping = new AbortController();
  let timer;
  let candidate;
  const schedule = (delay) => {
    if (!stopping.signal.aborted) {
      timer = setTimeout(renew, delay);
      timer.unref();
    }
  };
  const scheduleBeforeExpiry = () => {
    const remaining = expiresAt - performance.now();
    if (remaining > 0) schedule(Math.max(1000, remaining - Math.min(30000, remaining / 2)));
  };
  async function renew() {
    if (stopping.signal.aborted || performance.now() >= (candidate?.expiresAt ?? expiresAt)) return;
    const signal = AbortSignal.any([stopping.signal, AbortSignal.timeout(10000)]);
    const attempt = { ...config, signal };
    try {
      if (!candidate) {
        const next = await issueTunnelSession(attempt);
        if (!next.expiresAt || next.session.runtime_session_id !== config.runtimeSessionId)
          throw new Error("Invalid SSH session renewal");
        candidate = next;
        onIssued(candidate.session);
      }
      await requestWithDpop(attempt, {
        method: "POST", path, accessToken: candidate.session.session_token,
      });
      expiresAt = candidate.expiresAt;
      candidate = undefined;
      scheduleBeforeExpiry();
    } catch {
      // The gateway may have accepted this grant even when the response was lost.
      if ((candidate?.expiresAt ?? expiresAt) - performance.now() > 3000) schedule(3000);
    }
  }
  ws.once("close", () => {
    stopping.abort();
    clearTimeout(timer);
  });
  scheduleBeforeExpiry();
}

async function relay(client, config, id, target, signal, identity, reportFailure) {
  const sshPublicKey = identity.publicKey;
  const sessionConfig = { ...config, runtimeSessionId: undefined, signal, nonceCache: {} };
  const issued = await issueTunnelSession(sessionConfig);
  let session = issued.session;
  if (client.destroyed) {
    await closeRuntime(config, session);
    return;
  }
  const endSession = () => closeRuntime(config, session);
  client.once("close", endSession);
  const url = applicationUrl(config, id, "tunnel", target);
  let result = await upgrade(url, config, session.session_token, undefined, signal, identity);
  if (result.nonce) result = await upgrade(url, config, session.session_token, result.nonce, signal, identity);
  const ws = result.socket;
  if (signal.aborted) {
    ws.terminate();
    return;
  }

  let downstreamEof = false;
  let waitingForDrain = false;
  let closeGrace;
  client.off("close", endSession);
  if (sshPublicKey && result.sshInteractive && result.connectionId) {
    notifySshVerification(config.publicOrigin, result.connectionId);
  }
  if (sshPublicKey && result.connectionId && result.sshRenewal && issued.expiresAt) {
    renewSshAuthorization(sessionConfig, result, url, issued.expiresAt, (updated) => { session = updated; });
  }
  const kill = () => { ws.terminate(); client.destroy(); };
  client.once("close", () => {
    if (client.readableEnded && client.writableFinished) {
      pending.then(() => {
        if (ws.readyState !== WebSocket.OPEN) return;
        if (downstreamEof && result.connectionId) {
          // A native client may finish immediately after EOF. Leave enough time
          // for the gateway's control close to arrive before ending the session.
          closeGrace = setTimeout(
            () => ws.terminate(), sshPublicKey ? SSH_CLOSE_GRACE_MS : GATEWAY_CLOSE_GRACE_MS,
          );
          closeGrace.unref();
        } else {
          ws.close();
        }
      }, kill);
    } else {
      ws.terminate();
    }
  });
  const heartbeat = setTimeout(kill, 50000);
  heartbeat.unref();
  ws.on("ping", () => heartbeat.refresh());
  ws.once("close", () => {
    clearTimeout(heartbeat);
    clearTimeout(closeGrace);
  });
  ws.on("error", () => ws.terminate());
  ws.once("close", (status, reason) => {
    // Start local teardown before signing a runtime-end request or writing
    // diagnostics. Preserve native EOF for a stream that already drained.
    if (downstreamEof) client.end();
    else client.destroy();
    if (!signal.aborted) {
      const failure = closeFailure(status, reason.toString("utf8"), result.connectionId, downstreamEof);
      if (failure) reportFailure(failure);
    }
  });
  ws.once("close", endSession);
  ws.on("message", (message, binary) => {
    if (!binary || downstreamEof) return kill();
    if (message.length === 1 && message[0] === 1) {
      downstreamEof = true;
      client.end();
    } else if (message.length > 1 && message[0] === 0) {
      if (client.writableLength > 128 * 1024) return kill();
      if (!client.write(message.subarray(1)) && !waitingForDrain) {
        waitingForDrain = true;
        ws.pause();
        client.once("drain", () => {
          waitingForDrain = false;
          ws.resume();
        });
      }
    } else {
      kill();
    }
  });
  let pending = Promise.resolve();
  client.once("end", () => {
    pending.then(() => {
      if (ws.readyState === WebSocket.OPEN) webSend(ws, Buffer.from([1]), kill);
    }, kill);
  });
  client.on("data", (bytes) => {
    client.pause();
    pending = pending.then(async () => {
      for (let offset = 0; offset < bytes.length; offset += MAX_DATA) {
        const data = bytes.subarray(offset, offset + MAX_DATA);
        await new Promise((resolve, reject) => {
          ws.send(Buffer.concat([Buffer.from([0]), data]), (error) => error ? reject(error) : resolve());
        });
      }
    });
    pending.then(() => client.resume(), kill);
  });
  ws.resume();
  client.resume();
}

function webSend(ws, frame, onError) {
  ws.send(frame, (error) => { if (error) onError(); });
}

const run = promisify(execFile);
const SSH_PUBLIC_KEY = /^ssh-ed25519 [A-Za-z0-9+/]{68}(?:=[=]?)?$/;

function sshOptions(parameters) {
  const {
    exec_only: execOnly = false, ssh_reuse: reuse = false,
    interactive_auth: policy = "off", interactive_timeout_seconds: timeout = 120,
  } = parameters ?? {};
  if (typeof execOnly !== "boolean" || typeof reuse !== "boolean" ||
      !["off", "if_requested", "require_input"].includes(policy) ||
      !Number.isInteger(timeout) || timeout < 15 || timeout > 300) {
    throw new Error("Unexpected SSH settings from the gateway.");
  }
  const access = parameters?.access_summary;
  if (access && (access.kind !== "ssh_restricted" || !["fixed", "controlled", "any", "disabled"].includes(access.exec)
      || typeof access.allow_shell !== "boolean" || typeof access.allow_pty !== "boolean"
      || !Array.isArray(access.commands) || !access.commands.every(command => typeof command === "string"))) {
    throw new Error("Unexpected SSH access policy from the gateway.");
  }
  return { execOnly: execOnly || access?.exec === "fixed", reuse, policy, timeout, access };
}

// Probe only local OpenSSH configuration parsing, never dial a host. %C binds
// the control socket to the SSH user, host and port within this private directory.
async function controlOptions(directory) {
  if (process.platform === "win32" || /[%$"\\\x00-\x1f\x7f]/.test(directory)) return;
  const path = join(directory, "cm-%C");
  // Allow for the expanded 40-character hash, OpenSSH's temporary suffix and NUL.
  if (Buffer.byteLength(path) + 38 + 18 > 104) return;
  const options = ["ControlMaster auto", "ControlPersist 30", `ControlPath "${path}"`];
  try {
    const { stdout } = await run("ssh", [
      "-G", "-T", "-F", "/dev/null", ...options.flatMap(option => ["-o", option]),
      "veilway@127.0.0.1",
    ], { timeout: 3000, maxBuffer: 65536 });
    if (/^controlmaster auto$/m.test(stdout) && /^controlpersist 30$/m.test(stdout) &&
        stdout.includes(`controlpath ${directory}/cm-`)) return options;
  } catch {
    // Old clients may not support -G or connection sharing.
  }
}

async function sshIdentity(hostKey, reuse) {
  if (typeof hostKey !== "string" || !SSH_PUBLIC_KEY.test(hostKey)) {
    throw new Error("Invalid SSH host key from the gateway.");
  }
  const directory = await mkdtemp(resolve(tmpdir(), "veilway-ssh-"));
  const dispose = () => rm(directory, { recursive: true, force: true });
  try {
    if (process.platform === "win32") await windowsAcl(directory, true);
    const identity = join(directory, "identity");
    const config = join(directory, "ssh_config");
    const knownHosts = join(directory, "known_hosts");
    await run("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", identity], {
      timeout: 10000,
    });
    const publicKey = (await readFile(identity + ".pub", "utf8")).trim();
    if (!SSH_PUBLIC_KEY.test(publicKey)) throw new Error("Invalid local SSH key.");
    const quotePath = (path) => {
      if (/[\u0000-\u001f\u007f]/.test(path)) throw new Error("Invalid local SSH path.");
      return '"' + path.replaceAll("%", "%%").replaceAll("\\", "\\\\").replaceAll('"', '\\"') + '"';
    };
    const controls = reuse ? await controlOptions(directory) : undefined;
    await writeFile(knownHosts, `veilway-gateway ${hostKey}\n`, { mode: 0o600, flag: "wx" });
    await writeFile(config, [
      "Host 127.0.0.1",
      "  HostKeyAlias veilway-gateway",
      "  StrictHostKeyChecking yes",
      "  UpdateHostKeys no",
      `  UserKnownHostsFile ${quotePath(knownHosts)}`,
      "  GlobalKnownHostsFile none",
      `  IdentityFile ${quotePath(identity)}`,
      // IdentitiesOnly limits login to the tunnel key while preserving the
      // user's SSH_AUTH_SOCK for an explicit OpenSSH -A request.
      "  IdentitiesOnly yes",
      "  BatchMode yes",
      ...(controls ?? ["ControlMaster no"]).map(option => "  " + option),
      "  ForwardAgent no",
      "",
    ].join("\n"), { mode: 0o600, flag: "wx" });
    return { publicKey, config, directory, dispose, reuse: !!controls };
  } catch (error) {
    await dispose();
    throw error;
  }
}

async function passwordIdentity(protocol) {
  const directory = await mkdtemp(join(tmpdir(), "veilway-tunnel-"));
  const dispose = () => rm(directory, { recursive: true, force: true });
  try {
    if (process.platform === "win32") await windowsAcl(directory, true);
    const secret = randomBytes(32).toString("base64url");
    const hash = createHash("sha256").update(secret).digest();
    const verifier = createHash("sha256").update(hash).digest("base64url");
    hash.fill(0);
    const config = join(directory, {
      mysql: "mysql.cnf", postgres: "pgpass", redis: "redis-password", http: "curl.conf",
    }[protocol]);
    return {
      verifier, config, dispose,
      async configure(port) {
        const contents = {
          mysql: `[client]\nhost=127.0.0.1\nport=${port}\nuser=veilway\npassword=${secret}\n`,
          postgres: `127.0.0.1:${port}:*:veilway:${secret}\n`,
          redis: `${secret}\n`,
          http: `header = "Authorization: Bearer ${secret}"\n`,
        }[protocol];
        await writeFile(config, contents, { mode: 0o600, flag: "wx" });
      },
    };
  } catch (error) {
    await dispose();
    throw error;
  }
}

// Discovery and each new TCP connection use separate, short-lived grants.
async function readApplication(auth, id, endpoint, query) {
  const context = await auth.context();
  if (!context) throw new Error("Pair this device with veilway login first.");
  const { config } = context;
  const admission = { ...config, signal: AbortSignal.timeout(10000), nonceCache: {} };
  const session = await requestSession(admission, {});
  try {
    const url = applicationUrl(config, id, endpoint, query);
    const response = await requestWithDpop(admission, {
      method: "GET", path: url.pathname + url.search, accessToken: session.session_token,
    });
    return { config, data: JSON.parse(response.body.toString("utf8")) };
  } finally {
    await closeRuntime(config, session);
  }
}

// Only locally defined, fixed guidance is safe for the CLI and MCP error surfaces.
export class AssetSelectionError extends Error {}

function validLabel(value, max) {
  return typeof value === "string" && value.length <= max * 2 &&
    !/[\p{Cc}\p{Cs}]/u.test(value) && [...value].length <= max;
}

function validFolder(path) {
  return path.startsWith("/") && path.slice(1).split("/").every(part => part.trim().length > 0);
}

function validNodePaths(paths) {
  if (!Array.isArray(paths) || paths.length > 128) return false;
  let bytes = 0;
  for (const path of paths) {
    if (!validLabel(path, 4096) || !validFolder(path)) return false;
    bytes += Buffer.byteLength(path);
    if (bytes > 64 * 1024) return false;
  }
  return true;
}

function assetSummary(item) {
  const { id, name, address, account, group, org_name, node_paths } = item ?? {};
  if (!isTunnelId(id) || typeof name !== "string" || typeof account !== "string" ||
      [address, group].some(field => field != null && typeof field !== "string") ||
      (org_name !== undefined && !validLabel(org_name, 128)) ||
      (node_paths !== undefined && !validNodePaths(node_paths))) {
    throw new AssetSelectionError("Unexpected JumpServer asset details from the gateway.");
  }
  // Never forward other fields such as upstream IDs or credentials to the host.
  return { id: id.toLowerCase(), name, address, account, group, org_name, node_paths };
}

export async function listAssets(auth, id, { q = "", folder, org_name, offset = 0, limit = 50 } = {}) {
  if (!isTunnelId(id) || !validLabel(q, 128) || !Number.isSafeInteger(offset) || offset < 0 ||
      !Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
    throw new AssetSelectionError("Use an application ID, a query of at most 128 characters, a nonnegative offset and a limit from 1 to 100.");
  }
  const query = { q, offset, limit };
  if (folder !== undefined) {
    const path = validLabel(folder, 4096) && folder.replace(/\/$/, "");
    if (!path || !validFolder(path)) {
      throw new AssetSelectionError("Use an absolute JumpServer folder path of at most 4096 characters.");
    }
    query.folder = path;
  }
  if (org_name !== undefined) {
    if (!validLabel(org_name, 128) || !org_name.trim()) {
      throw new AssetSelectionError("Use an exact JumpServer organization name of 1 to 128 characters.");
    }
    query.org_name = org_name;
  }
  const { data } = await readApplication(auth, id, "assets", query);
  if (!Array.isArray(data?.assets) || data.assets.length > limit ||
      !Number.isSafeInteger(data.total) || data.total < data.assets.length) {
    throw new AssetSelectionError("Unexpected JumpServer asset list from the gateway.");
  }
  const assets = data.assets.map(assetSummary);
  // An older gateway may silently ignore filters and return a different environment.
  if (assets.some(asset =>
    (query.org_name && asset.org_name !== query.org_name) ||
    (query.folder && !asset.node_paths?.some(path => path === query.folder || path.startsWith(query.folder + "/"))))) {
    throw new AssetSelectionError("The gateway returned assets outside the selected JumpServer folder or organization.");
  }
  return { assets, total: data.total };
}

export async function openTunnel(auth, id, share, asset) {
  if (!isTunnelId(id) || (share !== undefined && !isTunnelId(share)) ||
      (asset !== undefined && (!isTunnelId(asset) || share !== undefined))) {
    throw new AssetSelectionError("Use an application ID with at most one share ID or asset ID.");
  }
  // A listener and its private SSH control socket always have a single target.
  const target = asset ? { asset: asset.toLowerCase() } : share ? { share } : {};
  const { config, data: metadata } = await readApplication(auth, id, "connection", target);
  if (metadata.application_id !== id.toLowerCase() || !["mysql","redis","postgres","http","ssh"].includes(metadata.protocol) || !metadata.source) {
    throw new Error("Unexpected tunnel metadata from the gateway.");
  }

  const isSsh = metadata.protocol === "ssh";
  if (!asset && metadata.parameters?.asset_required) {
    throw new AssetSelectionError("Choose an authorized asset with veilway_assets_list or veilway assets, then pass its id as asset or --asset.");
  }
  const selected = metadata.parameters?.asset;
  const confirmed = isSsh && (metadata.parameters?.exec_only === true || metadata.parameters?.access_summary?.exec === "controlled") && selected?.id === target.asset;
  if ((asset && !confirmed) || (!asset && selected != null)) {
    throw new AssetSelectionError("The gateway did not confirm the selected JumpServer asset.");
  }
  const selectedAsset = asset ? assetSummary(selected) : undefined;
  if (!isSsh && (metadata.protocol === "http"
    ? metadata.parameters?.authentication !== "bearer"
    : metadata.parameters?.password_required !== true)) {
    throw new Error("Upgrade the Veilway gateway to use authenticated local tunnels.");
  }
  const ssh = isSsh ? sshOptions(metadata.parameters) : undefined;
  const identity = isSsh
    ? await sshIdentity(metadata.parameters?.host_key, ssh.reuse)
    : await passwordIdentity(metadata.protocol);
  const clients = new Set();
  let lastFailure;
  const reportFailure = (failure) => {
    lastFailure = failure;
    const connection = failure.connection_id ? ` (connection ${failure.connection_id})` : "";
    process.stderr.write(`Veilway: ${failure.message}${connection}\n`);
  };
  const listener = createServer({ allowHalfOpen: true, pauseOnConnect: true }, (client) => {
    if (clients.size >= MAX_CLIENTS) {
      client.destroy();
      return;
    }
    const controller = new AbortController();
    clients.add(client);
    client.on("error", () => client.destroy());
    client.once("close", () => {
      if (!client.readableEnded || !client.writableFinished) controller.abort();
      clients.delete(client);
    });
    relay(client, config, id, target, controller.signal, identity, reportFailure).catch((error) => {
      if (!controller.signal.aborted) {
        reportFailure(gatewayFailure(error) ?? { message: "Could not connect to the Veilway gateway." });
      }
      client.destroy();
    });
  });
  let ttyBroker;
  try {
    listener.listen(0, "127.0.0.1");
    await once(listener, "listening");
    await identity.configure?.(listener.address().port);
    if (isSsh && ssh.access?.exec !== "controlled" && !ssh.execOnly && (!ssh.access || (ssh.access.allow_shell && ssh.access.allow_pty))) {
      ttyBroker = await createSshTtyBroker({
        directory: identity.directory,
        sshConfigPath: identity.config,
        port: listener.address().port,
        applicationId: metadata.application_id,
        cliEntryPath: CLI_ENTRY_PATH,
        // The TTY boot marker arrives only after the user has answered every
        // round. Allow for the initial handshake and the ordinary shell startup.
        ...(ssh.policy !== "off" && { bootTimeoutMs: (60 + ssh.timeout + 15) * 1000 }),
      });
    }
  } catch (error) {
    await ttyBroker?.close().catch(() => {});
    listener.close();
    for (const client of clients) client.destroy();
    await identity.dispose();
    throw error;
  }
  const listenerClosed = once(listener, "close");
  let stopping = false;
  let closingPromise;
  const close = () => {
    if (!stopping) {
      stopping = true;
      closingPromise = (async () => {
        await ttyBroker?.close().catch(() => {});
        listener.close();
        for (const client of clients) client.destroy();
        await listenerClosed;
        await identity.dispose();
      })();
    }
    return closingPromise;
  };
  const finished = listenerClosed.then(async () => {
    if (closingPromise) {
      await closingPromise;
      return;
    }
    await ttyBroker?.close().catch(() => {});
    await identity.dispose();
  });
  const listenerId = randomUUID();
  const port = listener.address().port;
  const usage = formatTunnelUsage(metadata, port, identity.config, ttyBroker, ssh, identity.reuse);
  return {
    describe() {
      return {
        handle: listenerId, application_id: metadata.application_id, source: metadata.source,
        protocol: metadata.protocol, host: "127.0.0.1", port,
        parameters: isSsh
          ? {
              username: "veilway",
              ssh_config_path: identity.config,
              ...(selectedAsset && { asset: { ...selectedAsset } }),
              exec_only: ssh.execOnly,
              ...(ssh.access && { access_summary: ssh.access }),
              ssh_reuse: identity.reuse,
              interactive_auth: ssh.policy,
              ...(ssh.policy !== "off" && { interactive_timeout_seconds: ssh.timeout }),
              ...(ttyBroker && {
                tty_config_path: ttyBroker.configPath,
                tty_cli_entry: CLI_ENTRY_PATH,
              }),
            }
          : { ...metadata.parameters, client_config_path: identity.config },
        ...(usage && { usage }),
        ...(lastFailure && { last_failure: lastFailure }),
        ...(metadata.protocol === "http" ? { url: `http://127.0.0.1:${port}` } : {}), active_clients: clients.size, max_clients: MAX_CLIENTS,
      };
    },
    close,
    finished,
  };
}


function formatTunnelUsage({ protocol, parameters }, port, configPath, ttyBroker, ssh, reuse) {
  const quoted = quotePosix(configPath);
  const dontRead = (paths) => `(Do not read or print ${paths}.)`;
  const policy = parameters.access_summary;
  if (protocol === "ssh") {
    const client = `ssh -F ${quoted} -T -p ${port} veilway@127.0.0.1`;
    const base = policy?.exec === "disabled"
      ? policy.allow_shell ? client : `SSH config: ${configPath} (port ${port}). No shell or command execution.`
      : `${client} '<command>'`;
    const sudoHint = ttyBroker
      ? ` For interactive password sudo, stage scripts under ~/.veilway-staging/ and run node ${quotePosix(CLI_ENTRY_PATH)} tty exec --tty-config ${quotePosix(ttyBroker.configPath)} -- '<sudo command>'.`
      : "";
    const guardPaths = ttyBroker
      ? `${configPath}, its private key, or ${ttyBroker.configPath}`
      : `${configPath} or its private key`;
    const mode = policy?.exec === "controlled"
      ? ` Controlled shell: ${client.replace(" -T ", " -tt ")} then type help. One approved command per line. Only the owner can approve requests in Logs.`
      : policy?.exec === "fixed"
      ? " Use one exact approved command from parameters.access_summary.commands. No stdin, PTY, shell, SFTP or forwarding."
      : ssh.execOnly ? " Only non-PTY commands are allowed." : sudoHint;
    const verification = ssh.policy !== "off"
      ? " The user may need to review SSH verification in the Veilway console. Never ask for or submit verification codes."
      : "";
    const reuseHint = reuse
      ? " OpenSSH can reuse this connection for 30 seconds after the last channel closes."
      : ssh.policy !== "off" || ssh.reuse ? " A new SSH connection may require verification again." : "";
    return `${base}${mode}${verification}${reuseHint} ${dontRead(guardPaths)}`;
  }
  const mysql = `mysql --defaults-file=${quoted} --protocol=TCP --ssl-mode=DISABLED`;
  const postgres = `PGPASSFILE=${quoted} psql "host=127.0.0.1 port=${port} user=veilway dbname=local sslmode=disable gssencmode=disable"`;
  const redis = `REDISCLI_AUTH="$(cat ${quoted})" redis-cli -3 -h 127.0.0.1 -p ${port}`;
  const commands = {
    postgres: `${postgres} ${dontRead(configPath)}`,
    mysql: `${mysql} ${dontRead(configPath)}`,
    redis: `${redis} ${dontRead(configPath)}`,
    http: `curl --config ${quoted} 'http://127.0.0.1:${port}/<path>' (Keep redirects disabled; do not read or print ${configPath}.)`,
  };
  if (protocol === "http" && policy?.kind === "http_routes") {
    return `${commands.http} Use only the exact methods, paths, query names and flat JSON fields in parameters.access_summary.routes.`;
  }
  if (["mysql", "postgres", "redis"].includes(protocol) && policy?.kind === `${protocol}_query_only`) {
    // Only display known numeric fields from the gateway in terminal output.
    const bounds = protocol === "redis" ? policy.limits ?? {} : policy;
    const limits = [
      [policy.policy_revision, value => `revision ${value}`],
      [bounds.max_rows ?? bounds.rows, value => `${value} ${protocol === "redis" ? "items" : "rows"}`],
      [bounds.response_bytes, value => `${value} bytes`],
      [bounds.timeout_ms, value => `${value} ms`],
    ].flatMap(([value, label]) => Number.isSafeInteger(value) && value > 0 ? [label(value)] : []);
    const scope = limits.length ? ` (${limits.join(", ")})` : "";
    const hint = `${dontRead(configPath)} Gateway-enforced read-only access${scope}.`;
    if (protocol === "redis") {
      return `${redis} '<allowed command>' '<authorized key>' ${hint} Every key must match an approved literal prefix. Use the configured database only.`;
    }
    const catalog = policy.allow_catalog === true ? " SHOW TABLES and DESCRIBE are available for authorized objects." : "";
    const client = protocol === "postgres" ? `${postgres} -X -c '<single-table SELECT in public>'`
      : `${mysql} --default-character-set=utf8mb4 --batch --skip-column-names --execute '<single-table SELECT>'`;
    return `${client} ${hint} Use only authorized columns from one table.${catalog} Do not retry denied operations through another source.`;
  }
  return commands[protocol];
}

export function manageTunnels(auth) {
  const listeners = new Map();
  let closing = false;
  return {
    async open(id, share, asset) {
      if (closing) throw new Error("This MCP process is closing.");
      if (listeners.size >= MAX_LISTENERS) throw new Error("Close an existing tunnel before opening another.");
      const tunnel = await openTunnel(auth, id, share, asset);
      if (closing) {
        await tunnel.close();
        throw new Error("This MCP process is closing.");
      }
      const result = tunnel.describe();
      listeners.set(result.handle, tunnel);
      tunnel.finished.then(() => listeners.delete(result.handle), () => listeners.delete(result.handle));
      return result;
    },
    list() {
      return [...listeners.values()].map(tunnel => tunnel.describe());
    },
    async close(handle) {
      const tunnel = listeners.get(handle);
      if (!tunnel) throw new Error("This MCP process does not own that tunnel handle.");
      await tunnel.close();
    },
    async closeAll() {
      closing = true;
      await Promise.allSettled([...listeners.values()].map(tunnel => tunnel.close()));
    },
  };
}

export async function runTunnel(auth, id, share, asset) {
  const tunnel = await openTunnel(auth, id, share, asset);
  const stop = () => { void tunnel.close().catch(() => {}); };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  try {
    const { port, protocol, parameters, usage } = tunnel.describe();
    if (protocol === "ssh") {
      process.stdout.write(
        `SSH listening at 127.0.0.1:${port} (OpenSSH config: ${parameters.ssh_config_path}${parameters.tty_config_path ? `; TTY config: ${parameters.tty_config_path}` : ""})\n`,
      );
      if (parameters.exec_only || parameters.interactive_auth !== "off" || parameters.ssh_reuse || parameters.access_summary) {
        if (parameters.asset) process.stderr.write(`Selected Veilway asset: ${parameters.asset.id}\n`);
        process.stderr.write(`${usage}\n`);
      }
    } else {
      const description = { redis: "Redis", mysql: "MySQL", postgres: "PostgreSQL", http: "HTTP" }[protocol];
      const user = ["mysql","postgres"].includes(protocol) ? "user veilway, " : "";
      process.stdout.write(`${description} listening at 127.0.0.1:${port} (${user}client config: ${parameters.client_config_path})\n`);
      if (parameters.access_summary) {
        process.stderr.write(`${usage}\n`);
      }
    }
    // Permission names are data. Never substitute them into a shell command.
    const policy = parameters.access_summary;
    if (policy && ["ssh_restricted", "http_routes", "redis_query_only"].includes(policy.kind)) {
      const fields = policy.kind === "http_routes" ? ["routes"] : policy.kind === "ssh_restricted"
        ? ["exec", "commands", "allow_shell", "allow_pty", "controlled"] : ["database", "key_prefixes", "commands"];
      const summary = Object.fromEntries(["kind", "policy_revision", ...fields].map(key => [key, policy[key]]));
      const printable = JSON.stringify(summary).replace(/[\u007f-\u009f\u2028-\u202e\u2066-\u2069]/gu, " ");
      process.stderr.write(`Veilway access policy: ${printable}\n`);
    }
    await tunnel.finished;
  } finally {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
    await tunnel.close();
  }
}
