import { createHash, randomUUID } from "node:crypto";
import { execFile } from "node:child_process";
import { access, mkdtemp, readFile, rename, rm, unlink, writeFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import { isAbsolute, join } from "node:path";
import tls from "node:tls";
import { promisify } from "node:util";
import { identityStore } from "./local-identity.mjs";

const execute = promisify(execFile);
const API = "/api/v1/agent-runtime/";
const SHA256 = /^[a-f0-9]{64}$/;
const CA_CERT_LIMIT = 64 * 1024;
const RELEASE_UNAVAILABLE = "The Veilway Agent release could not be verified.";
const RELEASE_CHANGED = "The available release changed. Check for updates again.";

export const isRuntimeDigest = (value) => typeof value === "string" && SHA256.test(value);

export function resolveGatewayCa(env = process.env) {
  const raw = env.VEILWAY_CA_CERT ?? env.npm_config_ca ?? env.NPM_CONFIG_CA;
  if (raw === undefined || raw === "") return undefined;
  if (typeof raw !== "string" || Buffer.byteLength(raw, "utf8") > CA_CERT_LIMIT) {
    throw new Error("VEILWAY_CA_CERT must be a valid PEM certificate.");
  }
  const normalized = raw.replace(/\r\n/g, "\n").trim();
  if (
    !normalized.includes("-----BEGIN CERTIFICATE-----") ||
    !normalized.includes("-----END CERTIFICATE-----") ||
    normalized.includes("PRIVATE KEY")
  ) {
    throw new Error("VEILWAY_CA_CERT must be a valid PEM certificate.");
  }
  return [...tls.rootCertificates, normalized + "\n"];
}

function npmRegistryEnv(env = process.env) {
  const copy = { ...env };
  delete copy.npm_config_ca;
  delete copy.NPM_CONFIG_CA;
  return copy;
}

export function gatewayOrigin(value) {
  const invalid = () => new Error(
    "VEILWAY_URL must be an HTTPS gateway origin (loopback HTTP is allowed for development).",
  );
  let url;
  try {
    url = new URL(value);
  } catch {
    throw invalid();
  }
  const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname);
  if (
    (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) ||
    url.username || url.password || url.pathname !== "/" || url.search || url.hash
  ) throw invalid();
  return url.origin;
}

function getBytes(rawUrl, { limit, timeout, ca = resolveGatewayCa() }) {
  const url = new URL(rawUrl);
  const transport = url.protocol === "http:" ? http : https;
  return new Promise((resolve, reject) => {
    const fail = () => reject(new Error(RELEASE_UNAVAILABLE));
    const req = transport.request(
      url,
      {
        method: "GET",
        ca,
        rejectUnauthorized: true,
        signal: AbortSignal.timeout(timeout),
      },
      (res) => {
        if (!res.statusCode || res.statusCode < 200 || res.statusCode >= 300) {
          res.resume();
          fail();
          return;
        }
        const chunks = [];
        let length = 0;
        res.on("data", (chunk) => {
          length += chunk.length;
          if (length > limit) {
            res.destroy(new Error(RELEASE_UNAVAILABLE));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => resolve(Buffer.concat(chunks, length)));
        res.on("error", () => fail());
      },
    );
    req.on("error", () => fail());
    req.end();
  });
}

async function latestRelease(origin) {
  const data = JSON.parse(await getBytes(origin + API + "settings", {
    timeout: 3000, limit: 16 * 1024,
  }));
  const url = new URL(data.runtime_package_url);
  const match = url.pathname.startsWith(API)
    ? /^([a-f0-9]{64})\.tgz$/.exec(url.pathname.slice(API.length))
    : null;
  const version = data.runtime_version;
  if (
    gatewayOrigin(data.public_origin) !== origin || data.export_ready !== true ||
    url.origin !== origin || url.username || url.password || url.search || url.hash ||
    !match || typeof version !== "string" || !/^[0-9][0-9A-Za-z.+-]{0,80}$/.test(version)
  ) throw new Error(RELEASE_UNAVAILABLE);
  return { digest: match[1], version, url: url.href };
}

function runtimeEntry(directory, digest) {
  return join(directory, digest, "node_modules", "@veilway", "agent", "agent.mjs");
}

async function selectedRuntime(directory, pointer = "current") {
  const digest = await readFile(join(directory, pointer), "utf8").catch(error => {
    if (error.code === "ENOENT") return undefined;
    throw error;
  });
  if (digest === undefined) return undefined;
  if (!SHA256.test(digest)) throw new Error("Invalid local Veilway Agent installation.");
  const entry = runtimeEntry(directory, digest);
  await access(entry);
  return { digest, entry };
}

async function prepareRuntime(directory, release) {
  const entry = runtimeEntry(directory, release.digest);
  if (await access(entry).then(() => true, error => {
    if (error.code === "ENOENT") return false;
    throw error;
  })) return;
  const bytes = await getBytes(release.url, { timeout: 15000, limit: 8 * 1024 * 1024 });
  if (createHash("sha256").update(bytes).digest("hex") !== release.digest) {
    throw new Error(RELEASE_UNAVAILABLE);
  }
  const staging = await mkdtemp(join(directory, "install-"));
  try {
    const archive = join(staging, "agent.tgz");
    await writeFile(archive, bytes, { flag: "wx", mode: 0o600 });
    const npmOptions = [
      "install", "--ignore-scripts", "--no-audit", "--no-fund", "--no-package-lock",
      "--omit=optional", "--", archive,
    ];
    const npm = process.env.npm_execpath;
    const childEnv = npmRegistryEnv();
    if (npm && isAbsolute(npm)) {
      await execute(process.execPath, [npm, ...npmOptions], { cwd: staging, env: childEnv, timeout: 60000 });
    } else {
      await execute("npm", npmOptions, { cwd: staging, env: childEnv, timeout: 60000 });
    }
    const installed = join(staging, "node_modules", "@veilway", "agent");
    const manifest = JSON.parse(await readFile(join(installed, "package.json"), "utf8"));
    if (manifest.name !== "@veilway/agent" || manifest.version !== release.version) {
      throw new Error(RELEASE_UNAVAILABLE);
    }
    await access(join(installed, "agent.mjs"));
    await unlink(archive);
    await rename(staging, join(directory, release.digest));
  } finally {
    await rm(staging, { recursive: true, force: true });
  }
}

async function readPointerDigest(directory, pointer) {
  const digest = await readFile(join(directory, pointer), "utf8").catch(error => {
    if (error.code === "ENOENT") return undefined;
    throw error;
  });
  if (digest === undefined) return undefined;
  const trimmed = digest.trim();
  return SHA256.test(trimmed) ? trimmed : undefined;
}

async function writePointerDigest(directory, pointer, digest) {
  const temporary = join(directory, randomUUID() + ".tmp");
  try {
    await writeFile(temporary, digest, { flag: "wx", mode: 0o600 });
    await rename(temporary, join(directory, pointer));
  } finally {
    await rm(temporary, { force: true });
  }
}

async function selectRuntime(directory, digest, pointer = "current") {
  await writePointerDigest(directory, pointer, digest);
  return { digest, entry: runtimeEntry(directory, digest) };
}

export function managedRuntime(origin, runningDigest) {
  // The package cache is shared per gateway and lives in a separate protected directory.
  const store = identityStore(origin, "@agent-runtime");
  return {
    async launch() {
      return store.locked(async ({ directory }) => {
        const current = await selectedRuntime(directory).catch(() => undefined);
        const blocked = await readPointerDigest(directory, "blocked");
        try {
          const release = await latestRelease(origin);
          if (release.digest !== blocked && current?.digest !== release.digest) {
            await prepareRuntime(directory, release);
            return await selectRuntime(directory, release.digest);
          }
        } catch (error) {
          // Offline or corrupt remote update: fall back to verified cached release if present.
          if (!current) throw error;
        }
        if (current) return current;
        const release = await latestRelease(origin);
        await prepareRuntime(directory, release);
        return await selectRuntime(directory, release.digest);
      });
    },
    async recoverFailedLaunch(failedDigest) {
      if (!isRuntimeDigest(failedDigest)) return undefined;
      return store.locked(async ({ directory }) => {
        await writePointerDigest(directory, "blocked", failedDigest);
        const previous = await selectedRuntime(directory, "last-good").catch(() => undefined);
        if (!previous || previous.digest === failedDigest) return undefined;
        return await selectRuntime(directory, previous.digest);
      });
    },
    async check() {
      if (!isRuntimeDigest(runningDigest)) return undefined;
      const release = await latestRelease(origin);
      if (release.digest === runningDigest) return undefined;
      const blocked = await store.inspect(dir => readPointerDigest(dir, "blocked"));
      if (release.digest === blocked) return undefined;
      let selected = await store.inspect(dir => selectedRuntime(dir).catch(() => undefined));
      if (selected?.digest !== release.digest) {
        // Pre-stage the new release automatically so a single MCP restart activates it immediately.
        selected = await store.locked(async ({ directory }) => {
          await prepareRuntime(directory, release);
          return await selectRuntime(directory, release.digest);
        }).catch(() => selected);
      }
      return {
        version: release.version,
        digest: release.digest,
        state: selected?.digest === release.digest ? "restart_required" : "available",
      };
    },
    async update(approvedDigest) {
      if (approvedDigest !== undefined && !isRuntimeDigest(approvedDigest)) {
        throw new Error(RELEASE_CHANGED);
      }
      return store.locked(async ({ directory }) => {
        const release = await latestRelease(origin);
        if (approvedDigest !== undefined && release.digest !== approvedDigest) {
          throw new Error(RELEASE_CHANGED);
        }
        await prepareRuntime(directory, release);
        if ((await latestRelease(origin)).digest !== release.digest) throw new Error(RELEASE_CHANGED);
        await rm(join(directory, "blocked"), { force: true });
        await selectRuntime(directory, release.digest);
        return {
          version: release.version,
          digest: release.digest,
          state: release.digest === runningDigest ? "current" : "restart_required",
        };
      });
    },
    async markStarted() {
      if (!isRuntimeDigest(runningDigest)) return;
      await store.locked(async ({ directory }) => {
        const blocked = await readPointerDigest(directory, "blocked");
        if (blocked === runningDigest) {
          await rm(join(directory, "blocked"), { force: true });
        }
        const knownGood = await selectedRuntime(directory, "last-good").catch(() => undefined);
        if (knownGood?.digest === runningDigest) return;
        // A host using an older package can finish initializing after a newer
        // one was selected. It can supply a fallback until the new one starts.
        if (!knownGood || (await selectedRuntime(directory).catch(() => undefined))?.digest === runningDigest) {
          await selectRuntime(directory, runningDigest, "last-good");
        }
      });
    },
    async rollback() {
      return store.locked(async ({ directory }) => {
        const current = await selectedRuntime(directory).catch(() => undefined);
        const previous = await selectedRuntime(directory, "last-good");
        if (!previous) throw new Error("No previously started Agent release is available.");
        if (current && current.digest !== previous.digest) {
          await writePointerDigest(directory, "blocked", current.digest);
        }
        await selectRuntime(directory, previous.digest);
        return { digest: previous.digest, state: "restart_required" };
      });
    },
  };
}
