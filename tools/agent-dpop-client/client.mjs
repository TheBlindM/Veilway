#!/usr/bin/env node
// Controlled Agent profile reference client. Node >= 22, no third-party dependencies.
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
} from "node:crypto";
import { constants } from "node:fs";
import { open, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import http from "node:http";
import https from "node:https";

const DOCUMENT_LIMIT = 64 * 1024;
const RESPONSE_LIMIT = 1024 * 1024;
// Shorter than the controlled gateway's 120-second nonce lifetime.
const NONCE_CACHE_SECONDS = 110;
const fail = (message) => {
  throw new Error(message);
};
const hash = (value) => createHash("sha256").update(value).digest("base64url");

export function publicJwk(privateKey) {
  const jwk = createPublicKey(privateKey).export({ format: "jwk" });
  if (jwk.kty !== "EC" || jwk.crv !== "P-256")
    fail("A P-256 Agent key is required.");
  return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
}

export function jwkThumbprint(jwk) {
  return hash(JSON.stringify({ crv: "P-256", kty: "EC", x: jwk.x, y: jwk.y }));
}

async function readProtected(path) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const info = await handle.stat();
    if (
      !info.isFile() ||
      info.size > DOCUMENT_LIMIT ||
      (info.mode & 0o077) !== 0 ||
      (process.getuid && info.uid !== process.getuid())
    )
      fail("Credential file must be owned by this user and mode 0600.");
    return await handle.readFile("utf8");
  } finally {
    await handle.close();
  }
}

export async function readAgentPrivateKey(path) {
  const key = createPrivateKey(await readProtected(path));
  publicJwk(key);
  return key;
}

export async function generateKeyFiles(privatePath, publicPath) {
  const { privateKey } = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const jwk = publicJwk(privateKey);
  await writeFile(
    privatePath,
    privateKey.export({ format: "pem", type: "pkcs8" }),
    { flag: "wx", mode: 0o600 },
  );
  await writeFile(publicPath, JSON.stringify(jwk, null, 2) + "\n", {
    flag: "wx",
    mode: 0o644,
  });
  return { jkt: jwkThumbprint(jwk) };
}

function isLoopback(url) {
  return ["127.0.0.1", "localhost", "::1", "[::1]"].includes(url.hostname);
}

function targetUrl(input) {
  if (
    typeof input !== "string" ||
    input.length > 4096 ||
    /[\\\x00-\x20\x7f]/.test(input)
  )
    fail("Invalid external URL.");
  const parts = /^(?:https|http):\/\/([^/?#]+)([^?#]*)(?:\?[^#]*)?$/i.exec(
    input,
  );
  if (!parts || parts[1].includes("@")) fail("Invalid external authority.");
  const path = parts[2];
  if (
    !/^[A-Za-z0-9\-._~!$&'()*+,;=:@/%]*$/.test(path) ||
    /%(?![0-9a-f]{2})/i.test(path) ||
    /%(?:2f|5c|0[0-9a-f]|1[0-9a-f]|7f)/i.test(path) ||
    path.split("/").some((part) => /^(?:\.|%2e){1,2}$/i.test(part))
  )
    fail("Ambiguous external path.");
  const url = new URL(input);
  if (
    (url.protocol !== "https:" &&
      !(url.protocol === "http:" && isLoopback(url))) ||
    url.username ||
    url.password ||
    url.hash
  ) {
    fail(
      "An HTTPS external URL (or loopback HTTP) without userinfo or fragment is required.",
    );
  }
  return url;
}

export function createProof(privateKey, { method, url, nonce, accessToken }) {
  if (!/^[A-Z!#$%&'*+.^_`|~0-9-]{1,32}$/.test(method))
    fail("Invalid HTTP method.");
  const target = targetUrl(url);
  target.search = "";
  if (nonce !== undefined && !/^[\x21-\x7e]{16,256}$/.test(nonce))
    fail("Invalid server nonce.");
  const header = { typ: "dpop+jwt", alg: "ES256", jwk: publicJwk(privateKey) };
  const payload = {
    jti: randomBytes(24).toString("base64url"),
    htm: method,
    htu: target.href,
    iat: Math.floor(Date.now() / 1000),
  };
  if (nonce !== undefined) payload.nonce = nonce;
  if (accessToken !== undefined) {
    if (!/^[\x21-\x7e]{1,16384}$/.test(accessToken))
      fail("Invalid access token.");
    payload.ath = hash(Buffer.from(accessToken, "ascii"));
  }
  const input = `${Buffer.from(JSON.stringify(header)).toString("base64url")}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}`;
  const signature = sign("sha256", Buffer.from(input), {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  });
  return `${input}.${signature.toString("base64url")}`;
}

function nonceBinding(config, accessToken) {
  return {
    origin: config.publicOrigin,
    jkt: jwkThumbprint(publicJwk(config.privateKey)),
    context: accessToken === undefined ? "bootstrap" : "resource",
    credential_hash: hash(accessToken ?? "device-bootstrap"),
  };
}

function cachedNonce(entry, binding) {
  const now = Math.floor(Date.now() / 1000);
  if (
    !entry ||
    !Number.isSafeInteger(entry.received_at) ||
    !Number.isSafeInteger(entry.expires_at) ||
    now < entry.received_at ||
    now >= entry.expires_at ||
    entry.expires_at - entry.received_at > NONCE_CACHE_SECONDS ||
    !/^[\x21-\x7e]{16,256}$/.test(entry.nonce ?? "") ||
    Object.entries(binding).some(([key, value]) => entry[key] !== value)
  )
    return undefined;
  return entry.nonce;
}

// MCP commands may run for the gateway maximum of 120 seconds. Keep the
// transport deadline aligned with the exported Host tool budget; auth stays 30s.
function makeRequest(url, options, body, { ca, stream }) {
  return new Promise((resolvePromise, reject) => {
    const transport = url.protocol === "http:" ? http : https;
    const request = transport.request(
      url,
      {
        ...options,
        ca,
        rejectUnauthorized: true,
        timeout:
          url.pathname === "/mcp" && options.method === "POST"
            ? 130_000
            : 30_000,
        signal: options.signal,
      },
      (response) => {
        const status = response.statusCode;
        const headers = response.headers;
        if (stream && status >= 200 && status < 300) {
          // Stream successful SSE only; each reconnect must call the public request API again.
          response.pipe(stream, { end: false });
          response.on("end", () =>
            resolvePromise({ status, headers, body: Buffer.alloc(0) }),
          );
          response.on("error", reject);
          request.setTimeout(0);
          return;
        }
        const chunks = [];
        let length = 0;
        response.on("data", (chunk) => {
          length += chunk.length;
          if (length > RESPONSE_LIMIT) {
            response.destroy(new Error("Response exceeded its size bound."));
            return;
          }
          chunks.push(chunk);
        });
        response.on("end", () =>
          resolvePromise({ status, headers, body: Buffer.concat(chunks) }),
        );
        response.on("error", reject);
      },
    );
    request.on("timeout", () =>
      request.destroy(
        new Error("Request timed out; business completion may be unknown."),
      ),
    );
    request.on("error", reject);
    request.end(body);
  });
}

const GATEWAY_FAILURES = Object.freeze({
  AUTH_REQUIRED: "Gateway authentication required",
  SESSION_EXPIRED: "Device session expired",
  SESSION_REVOKED: "Device session revoked",
  INSTALLATION_REVOKED: "Device access revoked",
  INSTALLATION_EXPIRED: "Device access expired",
  CAPABILITY_DENIED: "Access to the application or source was denied",
  RESOURCE_NOT_FOUND: "Application or source was not found",
  VALIDATION_FAILED: "Gateway rejected the connection parameters",
  UPSTREAM_UNAVAILABLE: "Upstream connection unavailable",
  RATE_LIMITED: "Connection limit reached",
  RETRY_LATER: "Gateway temporarily unavailable",
  CREDENTIAL_DISABLED: "Application credential disabled",
  INTERNAL: "Gateway could not complete the request",
  invalid_token: "Device session token was rejected",
  invalid_dpop_proof: "Gateway rejected the device proof",
  use_dpop_nonce: "Gateway did not accept the device proof after retry",
});

export function diagnosticId(value) {
  return typeof value === "string" &&
    /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value)
    ? value
    : undefined;
}

export function gatewayError(status, body) {
  const error = new Error(
    `Gateway request failed (HTTP ${status}); no business retry was attempted.`,
  );
  error.status = status;
  if (typeof body?.error?.code === "string") error.code = body.error.code;
  else if (
    typeof body?.error === "string" &&
    Object.hasOwn(GATEWAY_FAILURES, body.error)
  ) {
    error.code = body.error;
  }
  error.requestId = diagnosticId(body?.error?.request_id ?? body?.request_id);
  return error;
}

export function gatewayFailure(error) {
  if (
    !Number.isInteger(error?.status) ||
    error.status < 100 ||
    error.status > 599
  )
    return undefined;
  const code =
    typeof error.code === "string" && Object.hasOwn(GATEWAY_FAILURES, error.code)
      ? error.code
      : undefined;
  const request_id = diagnosticId(error.requestId);
  const labels = [
    `HTTP ${error.status}`,
    code,
    request_id && `request ${request_id}`,
  ].filter(Boolean);
  return {
    message: `${code ? GATEWAY_FAILURES[code] : "Gateway request failed"} (${labels.join(", ")}).`,
    status: error.status,
    ...(code && { code }),
    ...(request_id && { request_id }),
  };
}

/// A new proof is generated for every attempt; only an explicit nonce challenge is retried once.
export async function requestWithDpop(
  config,
  {
    method,
    path,
    body,
    accessToken,
    stream,
    onNonce,
    mcpSessionId,
    mcpProtocolVersion = "2025-06-18",
    publicBootstrap = false,
  },
) {
  if (
    typeof path !== "string" ||
    !path.startsWith("/") ||
    path.startsWith("//")
  )
    fail("Use an origin-relative endpoint path.");
  const url = targetUrl(config.publicOrigin + path);
  if (url.origin !== config.publicOrigin)
    fail("Endpoint origin differs from the configured gateway.");
  if (publicBootstrap ? accessToken !== undefined : accessToken === undefined)
    fail("An access token is required outside device bootstrap.");
  if (body && Buffer.byteLength(body) > DOCUMENT_LIMIT)
    fail("Request body is too large.");
  if (
    mcpSessionId !== undefined &&
    !/^[A-Za-z0-9_-]{1,128}$/.test(mcpSessionId)
  )
    fail("Invalid MCP session identifier.");
  if (!["2024-11-05", "2025-03-26", "2025-06-18"].includes(mcpProtocolVersion))
    fail("Unsupported MCP protocol version.");
  const binding = nonceBinding(config, accessToken);
  config.nonceCache ??= {};
  let nonce = cachedNonce(config.nonceCache[binding.context], binding);
  const remember = async (value) => {
    if (!/^[\x21-\x7e]{16,256}$/.test(value)) fail("Invalid server nonce.");
    const received_at = Math.floor(Date.now() / 1000);
    const entry = {
      ...binding,
      nonce: value,
      received_at,
      expires_at: received_at + NONCE_CACHE_SECONDS,
    };
    config.nonceCache[binding.context] = entry;
    if (onNonce) await onNonce(entry);
    return value;
  };
  for (let attempt = 0; attempt < 2; attempt++) {
    const dpop = createProof(config.privateKey, {
      method,
      url: url.href,
      nonce,
      accessToken,
    });
    const authorization =
      accessToken !== undefined ? `DPoP ${accessToken}` : undefined;
    const response = await makeRequest(
      url,
      {
        method,
        signal: config.signal,
        headers: {
          ...(authorization ? { Authorization: authorization } : {}),
          DPoP: dpop,
          Accept: stream ? "text/event-stream" : "application/json",
          ...(url.pathname === "/mcp"
            ? {
                "MCP-Protocol-Version": mcpProtocolVersion,
                ...(mcpSessionId ? { "Mcp-Session-Id": mcpSessionId } : {}),
              }
            : {}),
          ...(body
            ? {
                "Content-Type": "application/json",
                "Content-Length": Buffer.byteLength(body),
              }
            : {}),
        },
      },
      body,
      { ca: config.ca, stream },
    );
    if (response.status >= 300 && response.status < 400)
      fail("Gateway redirect refused; credentials were not forwarded.");
    let envelope;
    try {
      envelope = JSON.parse(response.body.toString("utf8"));
    } catch {
      /* resource challenge may have no JSON body */
    }
    const nonceChallenge =
      accessToken === undefined
        ? response.status === 400 && envelope?.error === "use_dpop_nonce"
        : response.status === 401 &&
          /\bDPoP\b.*\berror="use_dpop_nonce"/.test(
            response.headers["www-authenticate"] ?? "",
          );
    if (
      nonceChallenge &&
      attempt === 0 &&
      typeof response.headers["dpop-nonce"] === "string"
    ) {
      nonce = await remember(response.headers["dpop-nonce"]);
      continue;
    }
    if (response.status < 200 || response.status >= 300) {
      throw gatewayError(response.status, envelope);
    }
    if (typeof response.headers["dpop-nonce"] === "string")
      await remember(response.headers["dpop-nonce"]);
    return response;
  }
  fail("Nonce challenge retry limit reached.");
}

export async function requestSession(config, request = {}) {
  if (!config.installationId) fail("An installation_id is required.");
  const response = await requestWithDpop(config, {
    method: "POST",
    path: "/api/v1/auth/token",
    publicBootstrap: true,
    body: JSON.stringify({
      installation_id: config.installationId,
      ...(config.userId ? { user_id: config.userId } : {}),
      client_type: config.clientType || "mcp",
      ...(config.runtimeSessionId
        ? { runtime_session_id: config.runtimeSessionId }
        : {}),
      ...(request.run_id ? { run_id: request.run_id } : {}),
    }),
  });
  const session = JSON.parse(response.body.toString("utf8"));
  if (
    session.installation_id !== config.installationId ||
    session.token_type !== "DPoP" ||
    typeof session.session_token !== "string" ||
    typeof session.runtime_session_id !== "string" ||
    typeof session.audience !== "string" ||
    (config.audience && session.audience !== config.audience)
  )
    fail("Invalid device session response.");
  config.audience = session.audience;
  config.runtimeSessionId = session.runtime_session_id;
  return session;
}

const sessionSummary = (session) => ({
  session_id: session.session_id,
  expires_at: session.expires_at,
  token_type: session.token_type,
});

// One instance per MCP transport. Share the persistent sender identity, never
// the JWT or nonce state: the gateway binds each MCP session to its issuing JWT.
export function createSessionClient(config) {
  const runtime = { ...config, nonceCache: {} };
  let session;
  return {
    async exchangeSession(request) {
      const next = await requestSession(runtime, request);
      const expiry = Date.parse(next.expires_at);
      if (!Number.isFinite(expiry) || expiry <= Date.now())
        fail("Invalid session expiry.");
      session = next;
      delete runtime.nonceCache.resource;
      return sessionSummary(session);
    },
    async close() {
      if (!session?.runtime_session_id) return;
      await requestWithDpop(
        { ...runtime, signal: AbortSignal.timeout(2000) },
        {
          method: "POST",
          path: `/api/v1/runtime-sessions/${encodeURIComponent(session.runtime_session_id)}/end`,
          accessToken: session.session_token,
        },
      );
      session = undefined;
    },
    async resourceRequest(options) {
      if (!session) fail("Initialize the Agent session first.");
      return requestWithDpop(runtime, {
        ...options,
        accessToken: session.session_token,
      });
    },
  };
}

async function main(args) {
  const [command, ...rest] = args;
  const flags = new Map();
  for (let i = 0; i < rest.length; i += 2) {
    if (!rest[i]?.startsWith("--") || !rest[i + 1] || flags.has(rest[i]))
      fail("Invalid command options.");
    flags.set(rest[i], rest[i + 1]);
  }
  const required = (flag) =>
    flags.get(flag) ?? fail("A required option is missing.");
  if (command === "keygen") {
    process.stdout.write(
      JSON.stringify(
        await generateKeyFiles(
          required("--private-key"),
          required("--public-jwk"),
        ),
      ) + "\n",
    );
    return;
  }
  fail("Unknown command.");
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href
) {
  main(process.argv.slice(2)).catch(() => {
    process.stderr.write(
      "Agent key generation failed. Check target paths and file permissions.\n",
    );
    process.exitCode = 1;
  });
}
