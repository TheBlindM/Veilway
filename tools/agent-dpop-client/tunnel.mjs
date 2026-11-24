import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { once } from "node:events";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { createServer } from "node:net";
import WebSocket from "ws";
import { createProof, diagnosticId, gatewayError, gatewayFailure, requestSession, requestWithDpop } from "./client.mjs";
import { windowsAcl } from "./local-identity.mjs";

const MAX_DATA = 16 * 1024;
const MAX_CLIENTS = 64;
const MAX_REJECTION_BYTES = 8 * 1024;
// The gateway gives its bounded native bridge up to one second to drain.
const GATEWAY_CLOSE_GRACE_MS = 1500;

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
    socket.once("upgrade", (response) => {
      connectionId = diagnosticId(response.headers["veilway-connection-id"]);
      socket.pause();
    });
    socket.once("open", () => {
      socket.pause();
      resolve({ socket, connectionId });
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

function applicationUrl(config, id, endpoint, share) {
  const url = new URL(`/api/v1/applications/${id}/${endpoint}`, config.publicOrigin);
  if (share) url.searchParams.set("share", share);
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
  ssh_upstream_failed: "SSH connection to the upstream failed",
  ssh_channel_open_failed: "Upstream SSH channel could not be opened",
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

async function relay(client, config, id, share, signal, identity, reportFailure) {
  const session = await requestSession({ ...config, signal, nonceCache: {} }, {});
  if (client.destroyed) {
    await closeRuntime(config, session);
    return;
  }
  const endSession = () => closeRuntime(config, session);
  client.once("close", endSession);
  const url = applicationUrl(config, id, "tunnel", share);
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
  ws.once("close", endSession);
  const kill = () => { ws.terminate(); client.destroy(); };
  client.once("close", () => {
    if (client.readableEnded && client.writableFinished) {
      pending.then(() => {
        if (ws.readyState !== WebSocket.OPEN) return;
        if (downstreamEof && result.connectionId) {
          // A native client may finish immediately after EOF. Leave enough time
          // for the gateway's control close to arrive before ending the session.
          closeGrace = setTimeout(() => ws.terminate(), GATEWAY_CLOSE_GRACE_MS);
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
    if (!signal.aborted) {
      const failure = closeFailure(status, reason.toString("utf8"), result.connectionId, downstreamEof);
      if (failure) reportFailure(failure);
    }
    if (downstreamEof) client.end();
    else client.destroy();
  });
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

async function sshIdentity(hostKey) {
  if (typeof hostKey !== "string" || !SSH_PUBLIC_KEY.test(hostKey)) {
    throw new Error("Invalid SSH host key from the gateway.");
  }
  const directory = await mkdtemp(join(tmpdir(), "veilway-ssh-"));
  const dispose = () => rm(directory, { recursive: true, force: true });
  try {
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
      "  ControlMaster no",
      "  ForwardAgent no",
      "",
    ].join("\n"), { mode: 0o600, flag: "wx" });
    return { publicKey, config, dispose };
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

export async function openTunnel(auth, id, share) {
  if (!isTunnelId(id) || (share !== undefined && !isTunnelId(share))) {
    throw new Error("Invalid application or share ID.");
  }
  const context = await auth.context();
  if (!context) throw new Error("Pair this device with veilway login first.");
  const { config } = context;
  const admission = { ...config, signal: AbortSignal.timeout(10000), nonceCache: {} };
  const session = await requestSession(admission, {});
  let metadata;
  try {
    const url = applicationUrl(config, id, "connection", share);
    const response = await requestWithDpop(admission, {
      method: "GET", path: url.pathname + url.search, accessToken: session.session_token,
    });
    metadata = JSON.parse(response.body.toString("utf8"));
    if (metadata.application_id !== id.toLowerCase() || !["mysql","redis","postgres","http","ssh"].includes(metadata.protocol) || !metadata.source) {
      throw new Error("Unexpected tunnel metadata from the gateway.");
    }
  } finally {
    await closeRuntime(config, session);
  }

  const isSsh = metadata.protocol === "ssh";
  if (!isSsh && (metadata.protocol === "http"
    ? metadata.parameters?.authentication !== "bearer"
    : metadata.parameters?.password_required !== true)) {
    throw new Error("Upgrade the Veilway gateway to use authenticated local tunnels.");
  }
  const identity = isSsh
    ? await sshIdentity(metadata.parameters?.host_key)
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
    relay(client, config, id, share, controller.signal, identity, reportFailure).catch((error) => {
      if (!controller.signal.aborted) {
        reportFailure(gatewayFailure(error) ?? { message: "Could not connect to the Veilway gateway." });
      }
      client.destroy();
    });
  });
  try {
    listener.listen(0, "127.0.0.1");
    await once(listener, "listening");
    await identity.configure?.(listener.address().port);
  } catch (error) {
    listener.close();
    for (const client of clients) client.destroy();
    await identity.dispose();
    throw error;
  }
  const finished = once(listener, "close").then(() => identity.dispose());
  let stopping = false;
  const close = () => {
    if (!stopping) {
      stopping = true;
      listener.close();
      for (const client of clients) client.destroy();
    }
    return finished;
  };
  const listenerId = randomUUID();
  const port = listener.address().port;
  return {
    describe() {
      return {
        handle: listenerId, application_id: metadata.application_id, source: metadata.source,
        protocol: metadata.protocol, host: "127.0.0.1", port,
        parameters: isSsh
          ? { username: "veilway", ssh_config_path: identity.config }
          : { ...metadata.parameters, client_config_path: identity.config },
        ...(lastFailure && { last_failure: lastFailure }),
        ...(metadata.protocol === "http" ? { url: `http://127.0.0.1:${port}` } : {}), active_clients: clients.size, max_clients: MAX_CLIENTS,
      };
    },
    close,
    finished,
  };
}


export function manageTunnels(auth) {
  const listeners = new Map();
  let closing = false;
  return {
    async open(id, share) {
      if (closing) throw new Error("This MCP process is closing.");
      if (listeners.size >= MAX_LISTENERS) throw new Error("Close an existing tunnel before opening another.");
      const tunnel = await openTunnel(auth, id, share);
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

export async function runTunnel(auth, id, share) {
  const tunnel = await openTunnel(auth, id, share);
  const stop = () => { void tunnel.close().catch(() => {}); };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  try {
    const { port, protocol, parameters } = tunnel.describe();
    if (protocol === "ssh") {
      process.stdout.write(`SSH listening at 127.0.0.1:${port} (OpenSSH config: ${parameters.ssh_config_path})\n`);
    } else {
      const description = { redis: "Redis", mysql: "MySQL", postgres: "PostgreSQL", http: "HTTP" }[protocol];
      const user = ["mysql","postgres"].includes(protocol) ? "user veilway, " : "";
      process.stdout.write(`${description} listening at 127.0.0.1:${port} (${user}client config: ${parameters.client_config_path})\n`);
    }
    await tunnel.finished;
  } finally {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
    await tunnel.close();
  }
}
