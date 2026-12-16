#!/usr/bin/env node
// MCP stdio -> Veilway HTTPS/DPoP. No upstream or administrator credentials.
import { readFile, stat } from "node:fs/promises";
import { createSessionClient, gatewayFailure, loadConfig } from "./client.mjs";
import { isTunnelId, manageTunnels } from "./tunnel.mjs";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const LIMIT = 64 * 1024;
const MCP_TOOL_NAME_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const LEGACY_LOCAL_TOOL_NAMES = new Map([
  ["veilway.status", "veilway_status"],
  ["veilway.login", "veilway_login"],
  ["veilway.update", "veilway_update"],
  ["veilway.tunnel.open", "veilway_tunnel_open"],
  ["veilway.tunnel.list", "veilway_tunnel_list"],
  ["veilway.tunnel.close", "veilway_tunnel_close"],
]);

function exposeToolName(name) {
  if (typeof name !== "string" || !name) return name;
  if (MCP_TOOL_NAME_RE.test(name)) return name;
  return name.replace(/[^a-zA-Z0-9_-]+/g, "_").slice(0, 64);
}

function normalizeRemoteTools(tools, remoteToolNames, seen = new Set()) {
  const exposed = [];
  for (const tool of tools) {
    if (!tool || typeof tool.name !== "string") continue;
    const name = exposeToolName(tool.name);
    if (seen.has(name)) continue;
    seen.add(name);
    remoteToolNames.set(name, tool.name);
    exposed.push(name === tool.name ? tool : { ...tool, name });
  }
  return exposed;
}

const errorReply = (id, code, message) => ({
  jsonrpc: "2.0",
  id,
  error: { code, message },
});
const send = (message) => process.stdout.write(JSON.stringify(message) + "\n");

async function main() {
  const args = process.argv.slice(2);
  const flags = new Map();
  for (let i = 0; i < args.length; i += 2) {
    if (
      !["--config", "--request"].includes(args[i]) ||
      !args[i + 1] ||
      flags.has(args[i])
    )
      throw new Error("Invalid arguments");
    flags.set(args[i], args[i + 1]);
  }
  if (flags.size !== 2) throw new Error("Missing configuration");
  const config = await loadConfig(flags.get("--config"));
  if ((await stat(flags.get("--request"))).size > LIMIT)
    throw new Error("Oversized session request");
  const grant = JSON.parse(await readFile(flags.get("--request"), "utf8"));
  await runStdio(config, grant);
}

export async function runStdio(config, grant) {
  const client = createSessionClient(config);
  let initialized = false,
    protocolSession,
    protocolVersion = "2025-06-18";
  let initialization,
    expiresAt = 0;
  const remoteToolNames = new Map();
  let remoteToolsLoaded = false;

  async function authenticate() {
    const session = await client.exchangeSession(grant);
    expiresAt = Date.parse(session.expires_at);
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now())
      throw new Error("Invalid session expiry");
  }

  async function forward(message) {
    const response = await client.resourceRequest({
      method: "POST",
      path: "/mcp",
      body: JSON.stringify(message),
      mcpSessionId: protocolSession,
      mcpProtocolVersion: protocolVersion,
    });
    const reply = response.body.length
      ? JSON.parse(response.body.toString("utf8"))
      : undefined;
    if (message.method === "initialize" && reply?.result) {
      protocolSession = response.headers["mcp-session-id"];
      protocolVersion = reply.result.protocolVersion;
      initialized = true;
      // This first adapter does not subscribe to the gateway's SSE event stream.
      // Calls still receive live authorization checks; reconnect to refresh discovery.
      if (reply.result.capabilities?.tools)
        reply.result.capabilities.tools.listChanged = false;
    }
    return reply;
  }

  async function handle(line) {
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      send(errorReply(null, -32700, "Invalid JSON."));
      return;
    }
    if (
      !message ||
      Array.isArray(message) ||
      message.jsonrpc !== "2.0" ||
      typeof message.method !== "string" ||
      (Object.hasOwn(message, "id") &&
        typeof message.id !== "string" &&
        !Number.isSafeInteger(message.id))
    ) {
      send(errorReply(null, -32600, "Invalid MCP request."));
      return;
    }
    const request = Object.hasOwn(message, "id");
    try {
      if (message.method === "initialize") {
        if (!request || initialized) throw new Error("Invalid initialization");
        await authenticate();
      } else if (!initialized) {
        if (request)
          send(
            errorReply(
              message.id,
              -32002,
              "Initialize the MCP connection first.",
            ),
          );
        return;
      }
      if (initialized && Date.now() + 15000 >= expiresAt) {
        await authenticate();
        protocolSession = undefined;
        initialized = false;
        remoteToolNames.clear();
        remoteToolsLoaded = false;
        const renewed = await forward({
          ...initialization,
          id: "veilway-reinitialize",
        });
        if (!renewed?.result || !initialized)
          throw new Error("Protocol renewal failed");
        await forward({ jsonrpc: "2.0", method: "notifications/initialized" });
        if (message.method === "notifications/initialized") return;
      }
      let outbound = message;
      if (
        message.method === "tools/call" &&
        typeof message.params?.name === "string"
      ) {
        const requestedName = message.params.name;
        if (
          !remoteToolNames.has(requestedName) &&
          !remoteToolsLoaded &&
          !requestedName.includes(".")
        ) {
          const listing = await forward({
            jsonrpc: "2.0",
            id: "veilway-tools-list",
            method: "tools/list",
            params: {},
          });
          if (Array.isArray(listing?.result?.tools)) {
            remoteToolNames.clear();
            normalizeRemoteTools(listing.result.tools, remoteToolNames);
            remoteToolsLoaded = true;
          }
        }
        const upstreamName = remoteToolNames.get(requestedName) ?? requestedName;
        if (upstreamName !== requestedName) {
          outbound = {
            ...message,
            params: { ...message.params, name: upstreamName },
          };
        }
      }
      const reply = await forward(outbound);
      if (message.method === "initialize" && reply?.result)
        initialization = message;
      if (
        message.method === "tools/list" &&
        Array.isArray(reply?.result?.tools)
      ) {
        if (!message.params?.cursor) remoteToolNames.clear();
        reply.result = {
          ...reply.result,
          tools: normalizeRemoteTools(reply.result.tools, remoteToolNames),
        };
        remoteToolsLoaded = true;
      }
      if (request) {
        if (!reply || reply.jsonrpc !== "2.0" || reply.id !== message.id)
          throw new Error("Invalid upstream response");
        send(reply);
      }
    } catch {
      // Error internals can contain credentials, remote response data or local paths.
      if (request)
        send(
          errorReply(
            message.id,
            -32001,
            "Veilway connection or authorization failed. The operation was not retried; execution status may be unknown.",
          ),
        );
      else
        process.stderr.write("Veilway notification could not be delivered.\n");
    }
  }

  // Bounded newline-delimited input; sequential requests avoid renewal races.
  let pending = Buffer.alloc(0);
  for await (const chunk of process.stdin) {
    pending = Buffer.concat([pending, chunk]);
    let newline;
    while ((newline = pending.indexOf(10)) !== -1) {
      if (newline > LIMIT) throw new Error("Oversized MCP message");
      const line = pending.subarray(0, newline).toString("utf8").trim();
      pending = pending.subarray(newline + 1);
      if (line) await handle(line);
    }
    if (pending.length > LIMIT) throw new Error("Oversized MCP message");
  }
  if (pending.length) await handle(pending.toString("utf8"));
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href
)
  main().catch(() => {
    process.stderr.write(
      "Veilway MCP adapter stopped: check configuration, protected credential files and input size.\n",
    );
    process.exitCode = 1;
  });

export async function runDeviceStdio(auth, updates) {
  const localTools = [
    {
      name: "veilway_status",
      description:
        "Check device authorization status. No credentials are returned.",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
    },
    {
      name: "veilway_login",
      description:
        "Open the browser for device approval, or request a new device if the previous one was revoked or expired. Sign in if needed and approve only the request you initiated. If no browser is available, use the returned URL or the terminal login command on the Veilway connection page.",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
    },
  ];
  const tunnels = manageTunnels(auth);
  const tunnelTools = [
    {
      name: "veilway_tunnel_open",
      description: "Open a local loopback listener for an application from applications_list. Pass share_id for a shared source. Use the returned private client configuration path with the native client. For SSH operations requiring an interactive sudo password, keep the tunnel open, stage multi-line scripts under ~/.veilway-staging/ via standard ssh, and run `node <parameters.tty_cli_entry> tty exec --tty-config <parameters.tty_config_path> -- <sudo command>` to prompt once in a local terminal and reuse the elevated TTY across steps.",
      inputSchema: { type: "object", additionalProperties: false, required: ["application_id"],
        properties: { application_id: { type: "string" }, share_id: { type: "string" } } },
    },
    {
      name: "veilway_tunnel_list",
      description: "List this MCP process's open tunnels, local client counts, and the last connection failure observed for each tunnel, when available.",
      inputSchema: { type: "object", additionalProperties: false, properties: {} },
    },
    {
      name: "veilway_tunnel_close",
      description: "Close a tunnel owned by this MCP process and disconnect its clients.",
      inputSchema: { type: "object", additionalProperties: false, required: ["handle"], properties: { handle: { type: "string" } } },
    },
  ];
  const remoteToolNames = new Map();
  let remoteToolsLoaded = false;
  let initialized = false,
    initialization,
    remote,
    protocolSession,
    protocolVersion = "2025-06-18",
    remoteIdentity,
    expiresAt = 0,
    closed = false,
    background,
    lastInstallation;
  const logLevels = ["debug", "info", "notice", "warning", "error", "critical", "alert", "emergency"];
  let logLevel = "notice", updateScan, updateTimer, announced;
  function checkUpdate() {
    if (!updates) return;
    updateScan ??= updates.check().then(notice => {
      const marker = notice && `${notice.digest}:${notice.state}`;
      if (!closed && updateTimer && marker && marker !== announced) {
        const message = notice.state === "available"
          ? `Veilway Agent ${notice.version} is available. Check veilway_status for the release digest and install it from a terminal.`
          : `Veilway Agent ${notice.version} was installed. Restart the MCP connection to use it.`;
        process.stderr.write(message + "\n");
        if (logLevels.indexOf(logLevel) <= logLevels.indexOf("notice")) send({
          jsonrpc: "2.0",
          method: "notifications/message",
          params: { level: "notice", logger: "veilway.update", data: { message, ...notice } },
        });
        announced = marker;
      } else if (!marker) announced = undefined;
      return notice;
    }).catch(() => undefined).finally(() => { updateScan = undefined; });
    return updateScan;
  }
  const stop = new AbortController();
  const pause = () =>
    delay(1000, undefined, { signal: stop.signal }).catch(() => {});
  function pairing() {
    if (background || closed) return;
    background = (async () => {
      let status = await auth.status();
      if (
        ["NOT_ENROLLED", "ENROLLMENT_PENDING", "ENROLLMENT_EXPIRED"].includes(
          status.status,
        )
      )
        status = await auth.login({ automatic: true });
      while (!closed && status.status === "ENROLLMENT_PENDING") {
        await pause();
        if (!closed) status = await auth.poll();
      }
      if (!closed && status.status === "ENROLLED" && lastInstallation !== status.installation_id)
        send({ jsonrpc: "2.0", method: "notifications/tools/list_changed" });
      lastInstallation = status.installation_id;
    })()
      .catch(() => {
        if (!closed)
          process.stderr.write(
            "Veilway device login is unavailable. Check the gateway or run login in a terminal.\n",
          );
      })
      .finally(() => {
        background = undefined;
      });
  }
  async function ensureRemote() {
    const context = await auth.context();
    if (!context) return false;
    if (remote && remoteIdentity !== context.config.installationId) {
      await remote.close().catch(() => {});
      remote = undefined;
      protocolSession = undefined;
      expiresAt = 0;
      remoteToolNames.clear();
      remoteToolsLoaded = false;
    }
    if (!remote) {
      remote = createSessionClient(context.config);
      remoteIdentity = context.config.installationId;
    }
    if (Date.now() + 15000 >= expiresAt || !protocolSession) {
      const session = await remote.exchangeSession(context.grant);
      expiresAt = Date.parse(session.expires_at);
      if (!Number.isFinite(expiresAt) || expiresAt <= Date.now())
        throw new Error("Invalid session expiry");
      const response = await remote.resourceRequest({
        method: "POST",
        path: "/mcp",
        body: JSON.stringify({ ...initialization, id: "veilway-initialize" }),
        mcpProtocolVersion: protocolVersion,
      });
      const reply = JSON.parse(response.body.toString("utf8"));
      protocolSession = response.headers["mcp-session-id"];
      if (!reply.result || !protocolSession)
        throw new Error("Gateway MCP initialization failed");
      protocolVersion = reply.result.protocolVersion;
      await remote.resourceRequest({
        method: "POST",
        path: "/mcp",
        body: JSON.stringify({
          jsonrpc: "2.0",
          method: "notifications/initialized",
        }),
        mcpSessionId: protocolSession,
        mcpProtocolVersion: protocolVersion,
      });
    }
    return true;
  }
  async function handle(line, call) {
    let m;
    try {
      m = JSON.parse(line);
    } catch {
      send(errorReply(null, -32700, "Invalid JSON."));
      return;
    }
    if (
      !m ||
      Array.isArray(m) ||
      m.jsonrpc !== "2.0" ||
      typeof m.method !== "string" ||
      (Object.hasOwn(m, "id") &&
        typeof m.id !== "string" &&
        !Number.isSafeInteger(m.id))
    ) {
      send(errorReply(null, -32600, "Invalid MCP request."));
      return;
    }
    const request = Object.hasOwn(m, "id");
    const cancelled = () => {
      if (!call?.cancelled) return false;
      send(errorReply(m.id, -32800, "Request cancelled before execution."));
      return true;
    };
    try {
      if (m.method === "initialize") {
        if (initialized || !request) throw new Error("Already initialized");
        protocolVersion = ["2024-11-05", "2025-03-26", "2025-06-18"].includes(
          m.params?.protocolVersion,
        )
          ? m.params.protocolVersion
          : "2025-06-18";
        initialization = { ...m, params: { ...m.params, protocolVersion } };
        initialized = true;
        send({
          jsonrpc: "2.0",
          id: m.id,
          result: {
            protocolVersion,
            capabilities: { tools: { listChanged: true }, ...(updates && { logging: {} }) },
            serverInfo: { name: "Veilway", version: "0.3.0" },
            instructions: [
              ...(updates
                ? [
                    "Show Veilway Agent update notices to the user. Agent installation and rollback use the launcher in a terminal.",
                  ]
                : []),
              "For SSH tunnels where sudo requires a password: keep the tunnel open, stage multi-line configs or scripts under ~/.veilway-staging/ (0700 dir, 0600 files) via non-interactive ssh, then invoke `node <parameters.tty_cli_entry> tty exec --tty-config <parameters.tty_config_path> -- <single-line sudo command>` so the user enters their sudo password once in a visible local terminal and subsequent sudo steps reuse that persistent TTY ticket. Run `tty revoke` (or close the tunnel) when privileged operations finish.",
            ].join(" "),
          },
        });
        if (updates) {
          void updates.markStarted().catch(() => {
            process.stderr.write("Veilway could not save the working Agent release for rollback.\n");
          });
        }
        pairing();
        return;
      }
      if (!initialized) {
        if (request)
          send(
            errorReply(m.id, -32002, "Initialize the MCP connection first."),
          );
        return;
      }
      if (!request) {
        if (updates && m.method === "notifications/initialized" && !updateTimer) {
          updateTimer = setInterval(checkUpdate, 5 * 60 * 1000);
          updateTimer.unref();
          checkUpdate();
        }
        // Cancellation shares the in-flight call's JWT and MCP session. Never
        // renew here: replacing its session would cancel a different context.
        if (
          remote &&
          protocolSession &&
          m.method !== "notifications/initialized"
        ) {
          await remote.resourceRequest({
            method: "POST",
            path: "/mcp",
            body: JSON.stringify(m),
            mcpSessionId: protocolSession,
            mcpProtocolVersion: protocolVersion,
          });
        }
        return;
      }
      if (cancelled()) return;
      if (m.method === "ping") {
        send({ jsonrpc: "2.0", id: m.id, result: {} });
        return;
      }
      if (updates && m.method === "logging/setLevel") {
        const level = m.params?.level;
        if (!logLevels.includes(level)) {
          send(errorReply(m.id, -32602, "Invalid log level."));
        } else {
          logLevel = level;
          send({ jsonrpc: "2.0", id: m.id, result: {} });
        }
        return;
      }
      const requestedToolName =
        m.method === "tools/call" ? m.params?.name : undefined;
      const localToolName =
        LEGACY_LOCAL_TOOL_NAMES.get(requestedToolName) ?? requestedToolName;
      if (m.method === "tools/call" && localToolName === "veilway_update") {
        send({ jsonrpc: "2.0", id: m.id, result: {
          isError: true,
          content: [{ type: "text", text: JSON.stringify({ message: "Install the release from a terminal using the Veilway launcher and the digest from veilway_status." }) }],
        } });
        return;
      }
      if (
        m.method === "tools/call" &&
        ["veilway_status", "veilway_login"].includes(localToolName)
      ) {
        if (
          m.params.arguments &&
          (typeof m.params.arguments !== "object" ||
            Array.isArray(m.params.arguments) ||
            Object.keys(m.params.arguments).length)
        )
          throw new Error("Login tools take no arguments");
        const status =
          localToolName === "veilway_login"
            ? await auth.login()
            : await auth.status();
        const update = localToolName === "veilway_status" ? await checkUpdate() : undefined;
        pairing();
        send({
          jsonrpc: "2.0",
          id: m.id,
          result: { content: [{ type: "text", text: JSON.stringify({ ...status, ...(update && { update }) }) }] },
        });
        return;
      }
      const tunnelTool = m.method === "tools/call" && tunnelTools.find(tool => tool.name === localToolName);
      if (tunnelTool) {
        const args = m.params.arguments ?? {};
        let result;
        try {
          if (!args || typeof args !== "object" || Array.isArray(args)
              || Object.keys(args).some(key => !Object.hasOwn(tunnelTool.inputSchema.properties, key))
              || (tunnelTool.inputSchema.required ?? []).some(key => !isTunnelId(args[key]))
              || (args.share_id !== undefined && !isTunnelId(args.share_id))) {
            result = { isError: true, message: "Pass only the IDs declared by this tool." };
          } else if (tunnelTool.name === "veilway_tunnel_list") {
            result = { tunnels: tunnels.list() };
          } else if (tunnelTool.name === "veilway_tunnel_close") {
            await tunnels.close(args.handle);
            result = { handle: args.handle, closed: true };
          } else {
            result = await tunnels.open(args.application_id, args.share_id);
            if (call?.cancelled) {
              await tunnels.close(result.handle);
              if (cancelled()) return;
            }
          }
        } catch (error) {
          const failure = gatewayFailure(error);
          const message = error.message === "This MCP process does not own that tunnel handle."
            || error.message === "Close an existing tunnel before opening another."
            || error.message === "Pair this device with veilway login first."
            ? error.message
            : failure?.message ?? "Could not open the local listener. Check Veilway gateway connectivity and local port availability.";
          result = { ...failure, isError: true, message };
        }
        send({ jsonrpc: "2.0", id: m.id, result: {
          isError: result.isError === true,
          content: [{ type: "text", text: JSON.stringify(result) }],
        } });
        return;
      }
      if (m.method === "tools/list") {
        const ready = await ensureRemote();
        if (cancelled()) return;
        const builtin = [...localTools, ...(ready ? tunnelTools : [])];
        const seen = new Set(builtin.map(tool => tool.name));
        let tools = [];
        if (ready) {
          call.forwarded = true;
          const response = await remote.resourceRequest({
            method: "POST",
            path: "/mcp",
            body: JSON.stringify(m),
            mcpSessionId: protocolSession,
            mcpProtocolVersion: protocolVersion,
          });
          const reply = JSON.parse(response.body.toString("utf8"));
          if (!Array.isArray(reply.result?.tools))
            throw new Error("Invalid tool directory");
          if (!m.params?.cursor) remoteToolNames.clear();
          tools = normalizeRemoteTools(reply.result.tools, remoteToolNames, seen);
          remoteToolsLoaded = true;
        }
        send({
          jsonrpc: "2.0",
          id: m.id,
          result: { tools: [...builtin, ...tools] },
        });
        return;
      }
      if (!(await ensureRemote())) {
        send({
          jsonrpc: "2.0",
          id: m.id,
          result: {
            isError: true,
            content: [
              {
                type: "text",
                text: "AUTH_REQUIRED: Complete Veilway browser approval using veilway_login, or use the terminal login command on the Veilway connection page.",
              },
            ],
          },
        });
        return;
      }
      if (cancelled()) return;
      let outbound = m;
      if (
        m.method === "tools/call" &&
        typeof requestedToolName === "string"
      ) {
        if (
          !remoteToolNames.has(requestedToolName) &&
          !remoteToolsLoaded &&
          !requestedToolName.includes(".")
        ) {
          const listingResponse = await remote.resourceRequest({
            method: "POST",
            path: "/mcp",
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: "veilway-tools-list",
              method: "tools/list",
              params: {},
            }),
            mcpSessionId: protocolSession,
            mcpProtocolVersion: protocolVersion,
          });
          if (cancelled()) return;
          const listingReply = JSON.parse(listingResponse.body.toString("utf8"));
          if (Array.isArray(listingReply.result?.tools)) {
            remoteToolNames.clear();
            normalizeRemoteTools(listingReply.result.tools, remoteToolNames);
            remoteToolsLoaded = true;
          }
        }
        const upstreamName =
          remoteToolNames.get(requestedToolName) ?? requestedToolName;
        if (upstreamName !== requestedToolName) {
          outbound = {
            ...m,
            params: { ...m.params, name: upstreamName },
          };
        }
      }
      call.forwarded = true;
      const response = await remote.resourceRequest({
        method: "POST",
        path: "/mcp",
        body: JSON.stringify(outbound),
        mcpSessionId: protocolSession,
        mcpProtocolVersion: protocolVersion,
      });
      if (call.cancelled && !response.body.length) {
        send(
          errorReply(
            m.id,
            -32800,
            "Request cancelled; external effects may already have occurred.",
          ),
        );
        return;
      }
      const reply = JSON.parse(response.body.toString("utf8"));
      if (reply.id !== m.id) throw new Error("Invalid MCP response");
      send(reply);
    } catch (error) {
      await auth.invalidate(error, remoteIdentity);
      if (request)
        send(
          errorReply(
            m.id,
            -32001,
            error.code === "INSTALLATION_REVOKED"
              ? "INSTALLATION_REVOKED: This device was revoked. Call veilway_login or run veilway login, then approve a new device."
              : error.code === "INSTALLATION_EXPIRED"
                ? "INSTALLATION_EXPIRED: Device access expired. Call veilway_login or run veilway login, then approve a new device."
                : error.status === 401
                  ? "AUTH_REQUIRED: Device access is unavailable. Check device authorization in Veilway."
                  : "Veilway connection failed. The operation was not retried; execution status may be unknown.",
          ),
        );
    }
  }
  let pending = Buffer.alloc(0),
    requests = Promise.resolve();
  const notifications = new Set(),
    calls = new Map();
  let queued = 0;
  function dispatch(line) {
    let message;
    try {
      message = JSON.parse(line);
    } catch {}
    if (
      message?.method === "notifications/cancelled" &&
      !Object.hasOwn(message, "id")
    ) {
      const call = calls.get(message.params?.requestId);
      if (call) {
        call.cancelled = true;
        call.abort?.();
      }
      if (call?.forwarded) {
        const job = handle(line);
        notifications.add(job);
        job.finally(() => notifications.delete(job));
      }
    } else {
      // Continue accepting cancellations without an unbounded business queue.
      if (queued >= 64) {
        if (message && Object.hasOwn(message, "id"))
          send(
            errorReply(
              typeof message.id === "string" || Number.isSafeInteger(message.id)
                ? message.id
                : null,
              -32000,
              "Too many pending MCP requests.",
            ),
          );
        return;
      }
      queued++;
      const call =
        message && Object.hasOwn(message, "id")
          ? { cancelled: false, forwarded: false }
          : undefined;
      if (call) calls.set(message.id, call);
      requests = requests
        .then(() => handle(line, call))
        .finally(() => {
          queued--;
          if (call && calls.get(message.id) === call) calls.delete(message.id);
        });
    }
  }
  try {
    for await (const chunk of process.stdin) {
      pending = Buffer.concat([pending, chunk]);
      let end;
      while ((end = pending.indexOf(10)) !== -1) {
        if (end > LIMIT) throw new Error("Oversized MCP message");
        const line = pending.subarray(0, end).toString("utf8").trim();
        pending = pending.subarray(end + 1);
        if (line) dispatch(line);
      }
      if (pending.length > LIMIT) throw new Error("Oversized MCP message");
    }
    if (pending.length) dispatch(pending.toString("utf8"));
    await requests;
    await Promise.all(notifications);
  } finally {
    closed = true;
    clearInterval(updateTimer);
    stop.abort();
    await tunnels.closeAll();
    await remote?.close().catch(() => {});
    auth.close();
    await background;
  }
}
