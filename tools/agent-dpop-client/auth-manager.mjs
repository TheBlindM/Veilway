import { createPrivateKey } from "node:crypto";
import { hostname } from "node:os";
import { publicJwk, requestWithDpop } from "./client.mjs";
import { identityStore } from "./local-identity.mjs";
import { openPairingBrowser } from "./browser-login.mjs";
import { gatewayOrigin, resolveGatewayCa } from "./runtime-update.mjs";
import { inspectHostParentCommand, resolveHostClient, resolveImmediateHostClient } from "./host-client.mjs";

export function publicSettings(env = process.env, { mode = "mcp" } = {}) {
  const origin = gatewayOrigin(env.VEILWAY_URL);
  const ca = resolveGatewayCa(env);
  const userId = env.VEILWAY_USER_ID;
  if (userId !== undefined && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(userId)) throw new Error("VEILWAY_USER_ID must be the account ID exported by the console.");
  const workspace = userId ? undefined : env.VEILWAY_WORKSPACE;
  if (!userId && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(workspace ?? ""))
    throw new Error("Copy the Veilway configuration from the console.");
  const immediateClientType = resolveImmediateHostClient(env);
  return {
    ...(userId ? { userId } : {}),
    ...(ca ? { ca } : {}),
    origin,
    workspace,
    mode,
    env,
    clientType: immediateClientType ?? (mode === "cli" ? "veilway-cli" : "mcp"),
    immediateClientType,
  };
}
export function createAuthManager(settings) {
  const store = identityStore(settings.origin, settings.workspace, undefined, settings.userId);
  let nonceCache = {};
  let clientInfoName;
  let parentLookup;
  const resolveClientType = async () => {
    if (settings.immediateClientType) return settings.immediateClientType;
    if (!settings.env && settings.clientType) return settings.clientType;
    const env = settings.env ?? process.env;
    const immediate = resolveImmediateHostClient(env);
    if (immediate) return immediate;
    parentLookup ??= inspectHostParentCommand();
    return resolveHostClient({
      env,
      parentCommand: await parentLookup,
      clientInfoName,
      mode: settings.mode,
    });
  };
  const controller = new AbortController();
  const wire = (profile) => ({
    publicOrigin: settings.origin,
    privateKey: createPrivateKey(profile.private_key),
    ...(settings.ca ? { ca: settings.ca } : {}),
    nonceCache,
    signal: controller.signal,
  });
  const state = (profile) => {
    if (!profile)
      return { status: "NOT_ENROLLED", workspace: settings.workspace };
    if (profile.phase === "active")
      return {
        status: "ENROLLED",
        workspace: settings.workspace,
        installation_id: profile.installation.id,
        ...(profile.installation.owner_user_id ? {user_id:profile.installation.owner_user_id} : {}),
      };
    if (profile.phase === "expired")
      return { status: "INSTALLATION_EXPIRED", workspace: settings.workspace };
    if (profile.phase === "revoked")
      return { status: "INSTALLATION_REVOKED", workspace: settings.workspace };
    const e = profile.enrollment;
    return {
      status:
        e?.status === "expired"
          ? "ENROLLMENT_EXPIRED"
          : e?.status === "rejected"
            ? "ENROLLMENT_REJECTED"
            : e
              ? "ENROLLMENT_PENDING"
              : "NOT_ENROLLED",
      workspace: settings.workspace,
      ...(e
        ? {
            verification_uri: e.verification_uri,
            verification_uri_complete: `${settings.origin}/device#code=${e.user_code}`,
            browser_opened: e.browser_opened === true,
            user_code: e.user_code,
            expires_at: e.expires_at,
            interval: e.interval,
          }
        : {}),
    };
  };
  async function request(profile, path, body, accessToken) {
    const result = await requestWithDpop(wire(profile), {
      method: "POST",
      path,
      body: JSON.stringify(body),
      ...(accessToken ? { accessToken } : { publicBootstrap: true }),
    });
    return JSON.parse(result.body.toString("utf8"));
  }
  const manager = {
    setClientInfo(clientInfo) {
      if (typeof clientInfo?.name === "string" && clientInfo.name.trim()) {
        clientInfoName = clientInfo.name.trim();
      }
    },
    async status() {
      const client_type = await resolveClientType();
      return { ...(await state(await store.snapshot())), client_type };
    },
    async login({ force = false, automatic = false } = {}) {
      // Check the server before opening a resumed request: its original display
      // deadline cannot truncate consumption recovery or lead to a stale page.
      if (!force) {
        const prior = await store.snapshot();
        if (
          prior?.phase === "pending" &&
          prior.enrollment &&
          !["expired", "rejected"].includes(prior.enrollment.status)
        )
          await manager.poll();
      }
      const result = await store.locked(async ({ read, write }) => {
        let profile;
        try {
          profile = await read();
        } catch (e) {
          if (!force) throw e;
        }
        const needsNewDevice = ["revoked", "expired"].includes(profile?.phase);
        if (!force && (profile?.phase === "active" || (automatic && needsNewDevice)))
          return state(profile);
        if (
          force ||
          !profile ||
          needsNewDevice ||
          (profile.phase === "pending" &&
            profile.enrollment &&
            ["expired", "rejected"].includes(profile.enrollment.status))
        ) {
          profile = store.fresh();
          nonceCache = {};
          await write(profile);
        }
        if (profile.enrollment) {
          return state(profile);
        }
        const clientName = await resolveClientType();
        const result = await request(profile, "/api/v1/device-enrollments", {
          workspace: settings.workspace,
          ...(settings.userId ? {user_id:settings.userId} : {}),
          device_name: hostname().slice(0, 128) || "Computer",
          client_name: clientName,
          registration_id: profile.registration_id,
          public_key_jwk: publicJwk(createPrivateKey(profile.private_key)),
          device_code: profile.device_code,
        });
        const uri = new URL(result.verification_uri);
        if (
          uri.origin !== settings.origin ||
          uri.username ||
          uri.password ||
          uri.search ||
          uri.hash ||
          uri.pathname !== "/device" ||
          !/^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(result.user_code) ||
          !Number.isSafeInteger(result.expires_in) ||
          result.expires_in <= 0 ||
          result.expires_in > 600 ||
          result.device_code !== profile.device_code ||
          !Number.isSafeInteger(result.interval) ||
          result.interval < 5 ||
          result.interval > 60
        )
          throw new Error("Invalid gateway pairing response.");
        profile.enrollment = {
          id: result.enrollment_id,
          verification_uri: uri.href,
          user_code: result.user_code,
          expires_at: Date.now() + result.expires_in * 1000,
          interval: result.interval,
        };
        await write(profile);
        return state(profile);
      });
      if (
        result.status !== "ENROLLMENT_PENDING" ||
        process.env.VEILWAY_OPEN_BROWSER === "0"
      )
        return result;
      // A durable reservation prevents concurrent Hosts opening duplicate tabs.
      // Explicit login may reopen a closed tab; automatic startup tries once.
      return store.locked(async ({ read, write }) => {
        const profile = await read();
        if (
          !profile ||
          profile.phase !== "pending" ||
          !profile.enrollment ||
          ["expired", "rejected"].includes(profile.enrollment.status) ||
          (automatic && profile.enrollment.browser_attempted_at)
        )
          return state(profile);
        profile.enrollment.browser_attempted_at = Date.now();
        await write(profile);
        profile.enrollment.browser_opened = await openPairingBrowser(
          state(profile).verification_uri_complete,
        );
        await write(profile);
        return state(profile);
      });
    },
    // The server owns enrollment expiry, including the post-consumption recovery
    // window. A local display-code deadline must never replace a durable sender.
    async poll() {
      return store.locked(async ({ read, write }) => {
        const profile = await read();
        if (
          !profile ||
          profile.phase !== "pending" ||
          !profile.enrollment ||
          profile.enrollment.status === "expired" ||
          profile.enrollment.status === "rejected"
        )
          return state(profile);
        if (profile.next_poll_at > Date.now()) return state(profile);
        profile.next_poll_at = Date.now() + profile.enrollment.interval * 1000;
        await write(profile);
        let result;
        try {
          result = await request(
            profile,
            "/api/v1/device-enrollments/token",
            { enrollment_id: profile.enrollment.id },
            profile.device_code,
          );
        } catch (error) {
          // Missing/retired records and unusable sender-bound credentials are
          // authoritative failures. Network/proof/clock failures stay retryable.
          if (error.code !== "AUTH_REQUIRED") throw error;
          profile.enrollment.status = "expired";
          await write(profile);
          return state(profile);
        }
        if (result.status === "approved") {
          if (
            typeof result.installation?.id !== "string" ||
            (!settings.userId && result.installation.workspace_slug !== settings.workspace) ||
            result.installation.status !== "active" ||
            (settings.userId && result.installation.owner_user_id !== settings.userId)
          )
            throw new Error("Invalid registered installation response.");
          profile.phase = "active";
          profile.installation = result.installation;
          delete profile.enrollment;
          delete profile.device_code;
          delete profile.next_poll_at;
          await write(profile);
        } else if (result.status === "rejected") {
          profile.enrollment.status = "rejected";
          await write(profile);
        } else if (result.status === "expired") {
          profile.enrollment.status = "expired";
          await write(profile);
        } else if (
          ["pending", "slow_down"].includes(result.status) &&
          Number.isSafeInteger(result.interval) &&
          result.interval >= 5 &&
          result.interval <= 60
        ) {
          profile.enrollment.interval = result.interval;
          profile.next_poll_at = Date.now() + result.interval * 1000;
          await write(profile);
        } else throw new Error("Invalid gateway pairing state.");
        return state(profile);
      });
    },
    async context() {
      return (async () => {
        const profile = await store.snapshot();
        if (profile?.phase !== "active") return undefined;
        if (settings.userId && profile.installation.owner_user_id !== settings.userId) throw new Error("Device belongs to a different account. Run veilway login --force for this account.");
        const clientType = await resolveClientType();
        return {
          config: {
            ...wire(profile),
            installationId: profile.installation.id,
            clientType,
            ...(settings.userId ? {userId:settings.userId} : {}),
          },
          grant: {},
        };
      })();
    },
    async invalidate(error, id) {
      if (
        !["INSTALLATION_REVOKED", "INSTALLATION_EXPIRED"].includes(error.code)
      )
        return;
      await store.locked(async ({ read, write }) => {
        const profile = await read();
        if (profile?.installation?.id === id) {
          profile.phase =
            error.code === "INSTALLATION_REVOKED" ? "revoked" : "expired";
          await write(profile);
        }
      });
    },
    async devices() {
      const profile = await store.snapshot();
      return {
        workspace: settings.workspace,
        source: "local_registration",
        installations: profile?.installation ? [profile.installation] : [],
      };
    },
    async logout() {
      await store.clear();
      return { status: "NOT_ENROLLED", workspace: settings.workspace };
    },
    close() {
      controller.abort();
    },
  };
  return manager;
}
