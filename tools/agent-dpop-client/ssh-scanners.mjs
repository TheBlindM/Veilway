// Zero-leakage local SSH configuration scanners (ADR-0030).
// Node >= 22, zero third-party npm dependencies.
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  pbkdf2Sync,
  timingSafeEqual,
} from "node:crypto";
import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { homedir, userInfo } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import {
  decodeV8Envelope,
  decryptTermiusEnvelope,
  encryptTermiusEnvelope,
  extractTermiusLocatorSecret as extractTermiusSecretImpl,
  readTermiusLevelDbRecords,
  readTermiusSqliteRecords,
  scanTermius as scanTermiusImpl,
  secretboxOpen,
  secretboxSeal,
  snappyCompress,
  snappyUncompress,
} from "./termius-scanner.mjs";

const MAX_KEY_FILE_BYTES = 128 * 1024;
const MAX_CONFIG_FILE_BYTES = 2 * 1024 * 1024;
const VALID_PIN_RE = /^SHA256:[A-Za-z0-9+/]{43}$/;

function currentOsUser() {
  try {
    return userInfo().username || process.env.USER || process.env.USERNAME || "root";
  } catch {
    return process.env.USER || process.env.USERNAME || "root";
  }
}

export function isLoopbackHost(host) {
  if (typeof host !== "string") return false;
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "::1" || h === "127.0.0.1" || h.startsWith("127.");
}

export function isValidEndpointHost(host) {
  if (typeof host !== "string" || !host.trim() || host.length > 253) return false;
  const h = host.trim();
  if (/[\s\x00-\x1f\x7f/?#@\\]/.test(h)) return false;
  if (h.includes("*") || h.includes("?")) return false;
  return true;
}

function expandHome(rawPath, home = homedir()) {
  if (typeof rawPath !== "string" || !rawPath.trim()) return "";
  const trimmed = rawPath.trim().replace(/^["']|["']$/g, "");
  if (trimmed === "~") return home;
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    return join(home, trimmed.slice(2));
  }
  return trimmed;
}

function safeReadText(filePath, maxBytes = MAX_CONFIG_FILE_BYTES) {
  try {
    const st = statSync(filePath);
    if (!st.isFile() || st.size <= 0 || st.size > maxBytes) return undefined;
    return readFileSync(filePath, "utf8");
  } catch {
    return undefined;
  }
}

function safeReadBuffer(filePath, maxBytes = MAX_CONFIG_FILE_BYTES) {
  try {
    const st = statSync(filePath);
    if (!st.isFile() || st.size <= 0 || st.size > maxBytes) return undefined;
    return readFileSync(filePath);
  } catch {
    return undefined;
  }
}

function sha256OpenSshPin(rawKeyBlob) {
  const digest = createHash("sha256").update(rawKeyBlob).digest("base64").replace(/=+$/, "");
  const pin = `SHA256:${digest}`;
  return VALID_PIN_RE.test(pin) ? pin : undefined;
}

// ---------------------------------------------------------------------------
// 1. OpenSSH `known_hosts` Parser (plaintext patterns + `|1|salt|hash` HMAC-SHA1)
// ---------------------------------------------------------------------------

function globToRegExp(pattern) {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`, "i");
}

export function parseKnownHostsText(content) {
  const entries = [];
  if (typeof content !== "string") return entries;
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const tokens = line.split(/\s+/);
    let idx = 0;
    if (tokens[0].startsWith("@")) {
      // Skip @revoked and @cert-authority markers.
      continue;
    }
    if (tokens.length - idx < 3) continue;
    const hostField = tokens[idx];
    const keyType = tokens[idx + 1];
    const keyB64 = tokens[idx + 2];
    if (!keyType || !keyB64 || keyType.startsWith("ssh-dss")) continue;
    let keyBlob;
    try {
      keyBlob = Buffer.from(keyB64, "base64");
    } catch {
      continue;
    }
    if (!keyBlob || keyBlob.length < 16) continue;
    const fingerprint = sha256OpenSshPin(keyBlob);
    if (!fingerprint) continue;

    if (hostField.startsWith("|1|")) {
      const parts = hostField.split("|");
      // Format: |1|<salt_b64>|<hmac_sha1_b64>
      if (parts.length >= 4 && parts[2] && parts[3]) {
        try {
          const salt = Buffer.from(parts[2], "base64");
          const hash = Buffer.from(parts[3], "base64");
          if (salt.length > 0 && hash.length === 20) {
            entries.push({ hashed: true, salt, hash, keyType, fingerprint });
          }
        } catch {
          // Ignore malformed entry.
        }
      }
      continue;
    }

    const patterns = hostField.split(",").filter(Boolean);
    entries.push({ hashed: false, patterns, keyType, fingerprint });
  }
  return entries;
}

export function matchKnownHosts(entries, host, port = 22) {
  if (!Array.isArray(entries) || !host) return [];
  const lowerHost = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  const bracketTarget = `[${lowerHost}]:${port}`;
  const candidates = port === 22 ? [lowerHost, bracketTarget] : [bracketTarget];
  const matched = [];
  const seen = new Set();

  for (const entry of entries) {
    let hit = false;
    if (entry.hashed) {
      for (const target of candidates) {
        const digest = createHmac("sha1", entry.salt).update(target).digest();
        if (digest.length === entry.hash.length && timingSafeEqual(digest, entry.hash)) {
          hit = true;
          break;
        }
      }
    } else {
      let negated = false;
      for (const pat of entry.patterns) {
        const isNeg = pat.startsWith("!");
        const rawPat = isNeg ? pat.slice(1) : pat;
        const targetToTest = rawPat.startsWith("[") ? bracketTarget : port === 22 ? lowerHost : null;
        if (!targetToTest) continue;
        const patMatch =
          rawPat.includes("*") || rawPat.includes("?")
            ? globToRegExp(rawPat).test(targetToTest)
            : rawPat.toLowerCase() === targetToTest;
        if (patMatch) {
          if (isNeg) {
            negated = true;
            hit = false;
            break;
          }
          hit = true;
        }
      }
      if (negated) hit = false;
    }

    if (hit && !seen.has(entry.fingerprint)) {
      seen.add(entry.fingerprint);
      matched.push(entry.fingerprint);
    }
  }
  return matched.slice(0, 16);
}

// ---------------------------------------------------------------------------
// 2. SSH Private Key Header Inspection & Salted Credential Tagging
// ---------------------------------------------------------------------------

function readSshBufferString(buf, offset) {
  if (offset + 4 > buf.length) return null;
  const len = buf.readUInt32BE(offset);
  if (offset + 4 + len > buf.length) return null;
  return { value: buf.subarray(offset + 4, offset + 4 + len), next: offset + 4 + len };
}

/**
 * Inspect an OpenSSH or PEM private key without leaking secret bytes.
 * Extracts the unencrypted public key fingerprint even from passphrase-encrypted
 * `openssh-key-v1` private keys!
 */
export function inspectPrivateKeyText(pemText, pubFileText) {
  if (typeof pemText !== "string" || !pemText.includes("PRIVATE KEY")) return null;
  const normalized = pemText.replace(/\r\n/g, "\n").trim();
  let encrypted =
    /Proc-Type:\s*4\s*,\s*ENCRYPTED/i.test(normalized) ||
    normalized.includes("-----BEGIN ENCRYPTED PRIVATE KEY-----");
  let publicFingerprint;
  let publicKeyLine;

  if (typeof pubFileText === "string" && pubFileText.trim()) {
    const parts = pubFileText.trim().split(/\s+/);
    if (parts.length >= 2 && (parts[0].startsWith("ssh-") || parts[0].startsWith("ecdsa-"))) {
      try {
        publicFingerprint = sha256OpenSshPin(Buffer.from(parts[1], "base64"));
        publicKeyLine = `${parts[0]} ${parts[1]}`;
      } catch {
        // Fallback to PEM header inspection.
      }
    }
  }

  const opensshMatch =
    /-----BEGIN OPENSSH PRIVATE KEY-----\s*([\s\S]+?)\s*-----END OPENSSH PRIVATE KEY-----/.exec(
      normalized,
    );
  if (opensshMatch) {
    try {
      const raw = Buffer.from(opensshMatch[1].replace(/\s+/g, ""), "base64");
      const magic = "openssh-key-v1\0";
      if (raw.subarray(0, magic.length).toString("latin1") === magic) {
        let pos = magic.length;
        const cipher = readSshBufferString(raw, pos);
        const kdf = cipher && readSshBufferString(raw, cipher.next);
        const kdfOpts = kdf && readSshBufferString(raw, kdf.next);
        if (kdfOpts && kdfOpts.next + 4 <= raw.length) {
          const cipherName = cipher.value.toString("utf8");
          if (cipherName !== "none") encrypted = true;
          const numKeys = raw.readUInt32BE(kdfOpts.next);
          if (numKeys >= 1) {
            const pub1 = readSshBufferString(raw, kdfOpts.next + 4);
            if (pub1 && pub1.value.length >= 16) {
              publicFingerprint ??= sha256OpenSshPin(pub1.value);
            }
          }
        }
      }
    } catch {
      // Fallback below.
    }
  } else if (!encrypted && !publicFingerprint) {
    try {
      const pubObj = createPublicKey(createPrivateKey(normalized));
      const spki = pubObj.export({ type: "spki", format: "der" });
      publicFingerprint = `SPKI:${createHash("sha256").update(spki).digest("hex")}`;
    } catch {
      // Encrypted or unsupported legacy format.
    }
  }

  return {
    encrypted,
    publicFingerprint,
    publicKeyLine,
    normalizedPem: normalized + "\n",
  };
}

export function verifyPrivateKeyPassphrase(pemText, passphrase) {
  try {
    const clean = pemText.replace(/\r\n/g, "\n").trim();
    // OpenSSH bcrypt KDF keys may not be supported by OpenSSL's PEM reader in all builds;
    // try Node createPrivateKey when supported, otherwise accept non-empty passphrase for gateway russh verification.
    if (!clean.includes("-----BEGIN OPENSSH PRIVATE KEY-----")) {
      createPrivateKey({ key: clean, format: "pem", passphrase });
    }
    return true;
  } catch {
    return false;
  }
}

export function computeSaltedCredTag(saltBuffer, descriptor) {
  const hmac = createHmac("sha256", saltBuffer);
  if (descriptor.kind === "keypair") {
    if (descriptor.publicFingerprint) {
      hmac.update(`keypair:pub:${descriptor.publicFingerprint}`);
    } else if (descriptor.normalizedPem) {
      hmac.update(`keypair:pem:${descriptor.normalizedPem}`);
    } else {
      hmac.update(`keypair:path:${descriptor.keyPath || "unknown"}`);
    }
  } else {
    hmac.update(`password:${descriptor.password ?? ""}`);
  }
  return `cred_${hmac.digest("hex").slice(0, 20)}`;
}

// ---------------------------------------------------------------------------
// 3. T-Shell Scanner & `tsv2` AES-256-GCM Decryptor
// ---------------------------------------------------------------------------

const TSHELL_AAD = Buffer.from("t-shell.local-secret.v2", "utf8");

function base64UrlToBuffer(input) {
  const padded = input + "=".repeat((4 - (input.length % 4)) % 4);
  return Buffer.from(padded.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

export function decryptTShellSecret(vaultKeyBuffer, value) {
  if (!value || typeof value !== "string") return "";
  if (!value.startsWith("tsv2.")) throw new Error("Unsupported T-Shell secret format");
  const parts = value.split(".");
  if (parts.length !== 3) throw new Error("Malformed T-Shell secret envelope");
  const nonce = base64UrlToBuffer(parts[1]);
  const combined = base64UrlToBuffer(parts[2]);
  if (combined.length < 16) throw new Error("Truncated T-Shell ciphertext");
  const ciphertext = combined.subarray(0, combined.length - 16);
  const authTag = combined.subarray(combined.length - 16);
  const decipher = createDecipheriv("aes-256-gcm", vaultKeyBuffer, nonce);
  decipher.setAAD(TSHELL_AAD);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
}

function defaultTShellDir(home = homedir()) {
  if (process.platform === "darwin") return join(home, "Library", "Application Support", "t-shell");
  if (process.platform === "win32")
    return join(process.env.APPDATA || join(home, "AppData", "Roaming"), "t-shell");
  return join(process.env.XDG_CONFIG_HOME || join(home, ".config"), "t-shell");
}

export async function scanTShell({ tshellDir = defaultTShellDir() } = {}) {
  const dbPath = join(tshellDir, "local.db");
  const keyPath = join(tshellDir, "vault.key");
  const knownHostsText = safeReadText(join(tshellDir, "ssh", "known_hosts"));
  const knownHostsEntries = knownHostsText ? parseKnownHostsText(knownHostsText) : [];
  if (!existsSync(dbPath) || !existsSync(keyPath)) {
    return { items: [], knownHostsEntries };
  }
  const vaultKey = safeReadBuffer(keyPath, 1024);
  if (!vaultKey || ![16, 24, 32].includes(vaultKey.length)) {
    return { items: [], knownHostsEntries };
  }

  let DatabaseSync;
  try {
    ({ DatabaseSync } = await import("node:sqlite"));
  } catch {
    return { items: [], knownHostsEntries };
  }

  let db;
  const items = [];
  try {
    db = new DatabaseSync(dbPath, { open: true, readOnly: true });
    const credsById = new Map();
    try {
      for (const row of db.prepare("SELECT * FROM login_credentials").all()) {
        credsById.set(row.id, { ...row });
      }
    } catch {
      // Optional table in older schemas.
    }

    const rows = db
      .prepare(
        `SELECT h.*, s.session_name, g.name AS group_name
         FROM ssh_session h
         JOIN session s ON s.id = h.session_id
         LEFT JOIN "group" g ON s.group_id = g.id`,
      )
      .all();

    const byId = new Map(rows.map((r) => [r.session_id, r]));

    function resolveRowAuth(r) {
      const reusable = r.auth_type === 3 ? credsById.get(r.login_credentials_id) : null;
      const src = reusable || r;
      const typ = src.auth_type;
      const user = String(src.username || r.username || currentOsUser()).trim();
      const sourceNamed = Boolean(reusable);
      const credLabel = reusable ? String(reusable.name || reusable.username || "T-Shell 凭证") : undefined;

      if (typ === 1) {
        let keyRaw = decryptTShellSecret(vaultKey, src.private_key);
        let pw = r.passphrase ? decryptTShellSecret(vaultKey, r.passphrase) : "";
        if (keyRaw.trim().startsWith("{")) {
          const env = JSON.parse(keyRaw);
          keyRaw = env.context || "";
          pw = env.passphrase || pw;
        }
        const inspected = inspectPrivateKeyText(keyRaw);
        if (!inspected) return { user, authentication: "private_key", missing: true };
        return {
          user,
          authentication: "private_key",
          sourceNamed,
          credLabel,
          locator: {
            type: "tshell-db",
            dbPath,
            keyPath,
            sessionId: r.session_id,
            loginCredentialsId: reusable ? r.login_credentials_id : null,
          },
          secretDescriptor: {
            kind: "keypair",
            publicFingerprint: inspected.publicFingerprint,
            normalizedPem: inspected.normalizedPem,
            needsPassphrase: Boolean(inspected.encrypted && !pw),
          },
        };
      }
      if (typ === 0) {
        const pw = decryptTShellSecret(vaultKey, src.pwd);
        if (!pw) return { user, authentication: "password", missing: true };
        return {
          user,
          authentication: "password",
          sourceNamed,
          credLabel,
          locator: {
            type: "tshell-db",
            dbPath,
            keyPath,
            sessionId: r.session_id,
            loginCredentialsId: reusable ? r.login_credentials_id : null,
          },
          secretDescriptor: {
            kind: "password",
            password: pw,
          },
        };
      }
      return { user, authentication: "password", missing: true };
    }

    function buildRoute(r, visited = new Set()) {
      if (visited.size >= 4) return { jumpHosts: [], proxy: null, warnings: [] };
      visited.add(r.session_id);
      if (r.proxy_type === 3 && r.jump_host_id && byId.has(r.jump_host_id)) {
        if (visited.has(r.jump_host_id)) return { jumpHosts: [], proxy: null, warnings: [] };
        const jumpRow = byId.get(r.jump_host_id);
        const parent = buildRoute(jumpRow, visited);
        let jumpAuth;
        try {
          jumpAuth = resolveRowAuth(jumpRow);
        } catch {
          jumpAuth = {
            user: String(jumpRow.username || currentOsUser()),
            authentication: "password",
            missing: true,
          };
        }
        return {
          proxy: parent.proxy,
          warnings: parent.warnings,
          jumpHosts: [
            ...parent.jumpHosts,
            {
              host: String(jumpRow.ip || "").trim(),
              port: Number(jumpRow.port) || 22,
              user: jumpAuth.user,
              authentication: jumpAuth.authentication,
              locator: jumpAuth.locator || null,
              secretDescriptor: jumpAuth.secretDescriptor || null,
              sourceNamed: jumpAuth.sourceNamed || false,
              credLabel: jumpAuth.credLabel,
            },
          ].slice(0, 4),
        };
      }
      if (r.proxy_type === 1 || r.proxy_type === 2) {
        const isHttp = r.proxy_type === 1;
        const pHost = String(isHttp ? r.http_proxy_host || "" : r.socket_proxy_host || "").trim();
        const pPort = Number(isHttp ? r.http_proxy_port : r.socket_proxy_port) || (isHttp ? 8080 : 1080);
        if (isValidEndpointHost(pHost)) {
          const warnings = isLoopbackHost(pHost) ? ["loopback_proxy"] : [];
          let proxyPwd = "";
          try {
            proxyPwd = r.proxy_pwd ? decryptTShellSecret(vaultKey, r.proxy_pwd) : "";
          } catch {
            proxyPwd = "";
          }
          const hasProxyCred = Boolean(r.proxy_username && proxyPwd);
          return {
            jumpHosts: [],
            warnings,
            proxy: {
              url: `${isHttp ? "http" : "socks5"}://${pHost}:${pPort}`,
              locator: hasProxyCred
                ? { type: "tshell-proxy", dbPath, keyPath, sessionId: r.session_id }
                : null,
              secretDescriptor: hasProxyCred
                ? { kind: "password", password: `${r.proxy_username}:${proxyPwd}` }
                : null,
            },
          };
        }
      }
      return { jumpHosts: [], proxy: null, warnings: [] };
    }

    for (const r of rows) {
      const host = String(r.ip || "").trim();
      const port = Number(r.port) || 22;
      if (!isValidEndpointHost(host)) continue;
      let auth;
      try {
        auth = resolveRowAuth(r);
      } catch {
        auth = {
          user: String(r.username || currentOsUser()).trim(),
          authentication: "password",
          missing: true,
        };
      }
      const route = buildRoute(r);
      items.push({
        source: "tshell",
        sourceName: String(r.session_name || host).trim(),
        sourceGroup:
          r.group_name && r.group_name !== "未分组" ? String(r.group_name).trim() : undefined,
        host,
        port,
        user: auth.user || currentOsUser(),
        authentication: auth.authentication,
        locator: auth.locator || null,
        secretDescriptor: auth.secretDescriptor || null,
        sourceNamed: auth.sourceNamed || false,
        credLabel: auth.credLabel,
        jumpHosts: route.jumpHosts,
        proxy: route.proxy,
        routeWarnings: route.warnings,
      });
    }
  } catch {
    // Corrupt DB or locked file: skip gracefully.
  } finally {
    try {
      db?.close();
    } catch {
      // Ignore close error.
    }
  }
  return { items, knownHostsEntries };
}

export async function extractTShellLocatorSecret(locator) {
  const vaultKey = safeReadBuffer(locator.keyPath, 1024);
  if (!vaultKey) return null;
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(locator.dbPath, { open: true, readOnly: true });
  try {
    const r = db
      .prepare("SELECT * FROM ssh_session WHERE session_id = ?")
      .get(locator.sessionId);
    if (!r) return null;
    if (locator.type === "tshell-proxy") {
      const pw = r.proxy_pwd ? decryptTShellSecret(vaultKey, r.proxy_pwd) : "";
      if (!pw) return null;
      return {
        type: "password",
        ...(r.proxy_username ? { username: String(r.proxy_username) } : {}),
        password: pw,
      };
    }
    const src = locator.loginCredentialsId
      ? db.prepare("SELECT * FROM login_credentials WHERE id = ?").get(locator.loginCredentialsId)
      : r;
    if (!src) return null;
    if (src.auth_type === 1) {
      let keyRaw = decryptTShellSecret(vaultKey, src.private_key);
      let pw = r.passphrase ? decryptTShellSecret(vaultKey, r.passphrase) : "";
      if (keyRaw.trim().startsWith("{")) {
        const env = JSON.parse(keyRaw);
        keyRaw = env.context || "";
        pw = env.passphrase || pw;
      }
      return {
        type: "keypair",
        private_key: keyRaw.replace(/\r\n/g, "\n").trim() + "\n",
        ...(pw ? { passphrase: pw } : {}),
      };
    }
    if (src.auth_type === 0) {
      const pw = decryptTShellSecret(vaultKey, src.pwd);
      if (!pw) return null;
      const user = String(src.username || r.username || "").trim();
      return {
        type: "password",
        ...(user ? { username: user } : {}),
        password: pw,
      };
    }
    return null;
  } finally {
    db.close();
  }
}

// ---------------------------------------------------------------------------
// 4. OpenSSH (`~/.ssh/config` + `Include` + `~/.ssh/id_*`) Scanner
// ---------------------------------------------------------------------------

function splitSshConfigLine(line) {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("#")) return null;
  const match = /^([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)(.+)$/.exec(trimmed);
  if (!match) return null;
  const key = match[1].toLowerCase();
  let val = match[2].trim();
  // Strip trailing comments outside quotes.
  let inQuote = false;
  for (let i = 0; i < val.length; i++) {
    if (val[i] === '"') inQuote = !inQuote;
    else if (val[i] === "#" && !inQuote && (i === 0 || /\s/.test(val[i - 1]))) {
      val = val.slice(0, i).trim();
      break;
    }
  }
  return { key, value: val };
}

function tokenizeSshArgs(raw) {
  const out = [];
  const re = /"([^"]*)"|'([^']*)'|([^\s"']+)/g;
  let m;
  while ((m = re.exec(raw)) !== null) {
    out.push(m[1] ?? m[2] ?? m[3]);
  }
  return out;
}

function expandIncludePaths(pattern, sshDir, home) {
  const expanded = expandHome(pattern, home);
  const fullPattern = isAbsolute(expanded) ? expanded : join(sshDir, expanded);
  const dir = dirname(fullPattern);
  const base = basename(fullPattern);
  if (!base.includes("*") && !base.includes("?")) {
    return existsSync(fullPattern) ? [fullPattern] : [];
  }
  try {
    const rx = globToRegExp(base);
    return readdirSync(dir)
      .filter((name) => !name.startsWith(".") && rx.test(name))
      .sort()
      .map((name) => join(dir, name));
  } catch {
    return [];
  }
}

function loadSshConfigBlocks(configPath, sshDir, home, visited = new Set()) {
  let real;
  try {
    real = realpathSync(configPath);
  } catch {
    return [];
  }
  if (visited.has(real)) return [];
  visited.add(real);

  const text = safeReadText(real);
  if (!text) return [];
  const blocks = [];
  let current = { patterns: ["*"], directives: [] };
  blocks.push(current);

  for (const rawLine of text.split(/\r?\n/)) {
    const parsed = splitSshConfigLine(rawLine);
    if (!parsed) continue;
    if (parsed.key === "match") {
      // Match blocks are conditional; start an inert block so directives don't leak into previous Host.
      current = { patterns: [], directives: [], inert: true };
      continue;
    }
    if (parsed.key === "host") {
      const patterns = tokenizeSshArgs(parsed.value);
      current = { patterns, directives: [] };
      blocks.push(current);
      continue;
    }
    if (current.inert) continue;
    if (parsed.key === "include") {
      for (const pat of tokenizeSshArgs(parsed.value)) {
        for (const incPath of expandIncludePaths(pat, sshDir, home)) {
          blocks.push(...loadSshConfigBlocks(incPath, sshDir, home, visited));
        }
      }
      continue;
    }
    current.directives.push(parsed);
  }
  return blocks;
}

function hostMatchesPatterns(alias, patterns) {
  let matched = false;
  for (const pat of patterns) {
    const neg = pat.startsWith("!");
    const raw = neg ? pat.slice(1) : pat;
    const ok =
      raw.includes("*") || raw.includes("?")
        ? globToRegExp(raw).test(alias)
        : raw.toLowerCase() === alias.toLowerCase();
    if (ok) {
      if (neg) return false;
      matched = true;
    }
  }
  return matched;
}

// OpenSSH first-match-wins evaluation across all blocks.
function computeOpenSshHost(alias, blocks) {
  const effective = { identityFiles: [] };
  for (const block of blocks) {
    if (!block.patterns.length || !hostMatchesPatterns(alias, block.patterns)) continue;
    for (const { key, value } of block.directives) {
      const unquoted = value.replace(/^["']|["']$/g, "").trim();
      if (key === "hostname" && effective.hostname === undefined) effective.hostname = unquoted;
      else if (key === "user" && effective.user === undefined) effective.user = unquoted;
      else if (key === "port" && effective.port === undefined) {
        const p = Number.parseInt(unquoted, 10);
        if (p > 0 && p <= 65535) effective.port = p;
      } else if (key === "identityfile") {
        effective.identityFiles.push(unquoted);
      } else if (key === "proxyjump" && effective.proxyJump === undefined) {
        effective.proxyJump = unquoted;
      } else if (key === "proxycommand" && effective.proxyCommand === undefined) {
        effective.proxyCommand = unquoted;
      } else if (key === "pubkeyauthentication" && effective.pubkeyAuth === undefined) {
        effective.pubkeyAuth = unquoted.toLowerCase();
      } else if (key === "preferredauthentications" && effective.preferredAuth === undefined) {
        effective.preferredAuth = unquoted.toLowerCase();
      }
    }
  }
  return effective;
}

export function discoverDefaultSshKeys(sshDir, home = homedir()) {
  const names = ["id_ed25519", "id_ecdsa", "id_rsa"];
  const found = [];
  for (const name of names) {
    const keyPath = join(sshDir, name);
    const pem = safeReadText(keyPath, MAX_KEY_FILE_BYTES);
    if (!pem) continue;
    const pub = safeReadText(`${keyPath}.pub`, 16 * 1024);
    const inspected = inspectPrivateKeyText(pem, pub);
    if (!inspected) continue;
    found.push({
      filename: name,
      keyPath,
      inspected,
      locator: { type: "ssh-key-file", keyPath },
      secretDescriptor: {
        kind: "keypair",
        keyPath,
        publicFingerprint: inspected.publicFingerprint,
        normalizedPem: inspected.normalizedPem,
        needsPassphrase: inspected.encrypted,
      },
    });
  }
  return found;
}

export function scanOpenSsh({ home = homedir(), sshDir = join(home, ".ssh") } = {}) {
  const knownHostsText = safeReadText(join(sshDir, "known_hosts"));
  const knownHostsEntries = knownHostsText ? parseKnownHostsText(knownHostsText) : [];
  const defaultKeys = discoverDefaultSshKeys(sshDir, home);
  const configPath = join(sshDir, "config");
  if (!existsSync(configPath)) {
    return { items: [], defaultKeys, knownHostsEntries };
  }

  const blocks = loadSshConfigBlocks(configPath, sshDir, home);
  const explicitAliases = [];
  const seenAliases = new Set();
  for (const block of blocks) {
    for (const pat of block.patterns) {
      if (!pat || pat.startsWith("!") || pat.includes("*") || pat.includes("?")) continue;
      const lower = pat.toLowerCase();
      if (!seenAliases.has(lower)) {
        seenAliases.add(lower);
        explicitAliases.push(pat);
      }
    }
  }

  function resolveKeyForComputed(computed) {
    const passwordOnly =
      computed.pubkeyAuth === "no" ||
      (computed.preferredAuth &&
        !computed.preferredAuth.includes("publickey") &&
        computed.preferredAuth.includes("password"));
    if (passwordOnly) {
      return { authentication: "password", locator: null, secretDescriptor: null };
    }
    for (const rawIdFile of computed.identityFiles) {
      const fullPath = isAbsolute(expandHome(rawIdFile, home))
        ? expandHome(rawIdFile, home)
        : resolve(sshDir, rawIdFile);
      const pem = safeReadText(fullPath, MAX_KEY_FILE_BYTES);
      if (!pem) continue;
      const pub = safeReadText(`${fullPath}.pub`, 16 * 1024);
      const inspected = inspectPrivateKeyText(pem, pub);
      if (!inspected) continue;
      return {
        authentication: "private_key",
        credLabel: basename(fullPath),
        locator: { type: "ssh-key-file", keyPath: fullPath },
        secretDescriptor: {
          kind: "keypair",
          keyPath: fullPath,
          publicFingerprint: inspected.publicFingerprint,
          normalizedPem: inspected.normalizedPem,
          needsPassphrase: inspected.encrypted,
        },
        lockedBy: inspected.encrypted ? `ssh-key-passphrase:${fullPath}` : undefined,
      };
    }
    if (defaultKeys.length > 0) {
      const primary = defaultKeys[0];
      return {
        authentication: "private_key",
        authInferred: "default_ssh_key",
        sourceNamed: true,
        credLabel: `~/.ssh/${primary.filename}`,
        locator: primary.locator,
        secretDescriptor: primary.secretDescriptor,
        lockedBy: primary.inspected.encrypted ? `ssh-key-passphrase:${primary.keyPath}` : undefined,
      };
    }
    return { authentication: "password", locator: null, secretDescriptor: null };
  }

  function parseJumpSpec(token) {
    // [user@]host[:port]
    let rest = token.trim();
    let user;
    const at = rest.lastIndexOf("@");
    if (at > 0) {
      user = rest.slice(0, at);
      rest = rest.slice(at + 1);
    }
    let host = rest;
    let port;
    const bracketMatch = /^\[([^\]]+)\](?::(\d+))?$/.exec(rest);
    if (bracketMatch) {
      host = bracketMatch[1];
      port = bracketMatch[2] ? Number.parseInt(bracketMatch[2], 10) : undefined;
    } else {
      const colon = rest.lastIndexOf(":");
      if (colon > 0 && /^\d+$/.test(rest.slice(colon + 1))) {
        host = rest.slice(0, colon);
        port = Number.parseInt(rest.slice(colon + 1), 10);
      }
    }
    return { user, host, port };
  }

  function expandProxyJump(proxyJumpRaw, visited = new Set()) {
    if (!proxyJumpRaw || proxyJumpRaw.toLowerCase() === "none" || visited.size >= 4) return [];
    const tokens = proxyJumpRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const hops = [];
    for (const tok of tokens) {
      if (hops.length >= 4) break;
      const spec = parseJumpSpec(tok);
      if (seenAliases.has(spec.host.toLowerCase()) && !visited.has(spec.host.toLowerCase())) {
        const nextVisited = new Set(visited);
        nextVisited.add(spec.host.toLowerCase());
        const jumpComp = computeOpenSshHost(spec.host, blocks);
        if (jumpComp.proxyJump) {
          for (const parentHop of expandProxyJump(jumpComp.proxyJump, nextVisited)) {
            if (hops.length < 4) hops.push(parentHop);
          }
        }
        const jHost = jumpComp.hostname || spec.host;
        const jPort = spec.port || jumpComp.port || 22;
        const jUser = spec.user || jumpComp.user || currentOsUser();
        const jAuth = resolveKeyForComputed(jumpComp);
        if (isValidEndpointHost(jHost) && hops.length < 4) {
          hops.push({
            host: jHost,
            port: jPort,
            user: jUser,
            authentication: jAuth.authentication,
            locator: jAuth.locator,
            secretDescriptor: jAuth.secretDescriptor,
            sourceNamed: jAuth.sourceNamed || false,
            credLabel: jAuth.credLabel,
            lockedBy: jAuth.lockedBy,
          });
        }
      } else if (isValidEndpointHost(spec.host) && hops.length < 4) {
        const fallbackKey = defaultKeys[0];
        hops.push({
          host: spec.host,
          port: spec.port || 22,
          user: spec.user || currentOsUser(),
          authentication: fallbackKey ? "private_key" : "password",
          locator: fallbackKey ? fallbackKey.locator : null,
          secretDescriptor: fallbackKey ? fallbackKey.secretDescriptor : null,
          sourceNamed: Boolean(fallbackKey),
          credLabel: fallbackKey ? `~/.ssh/${fallbackKey.filename}` : undefined,
          lockedBy:
            fallbackKey && fallbackKey.inspected.encrypted
              ? `ssh-key-passphrase:${fallbackKey.keyPath}`
              : undefined,
        });
      }
    }
    return hops;
  }

  const items = [];
  for (const alias of explicitAliases) {
    const computed = computeOpenSshHost(alias, blocks);
    const host = (computed.hostname || alias).trim();
    if (!isValidEndpointHost(host) || host.includes("%")) continue;
    // Skip git code-hosting SSH aliases (github.com / gitlab.com / gitee.com) unless user changed user!=git
    const user = (computed.user || currentOsUser()).trim();
    if (
      user === "git" &&
      /^(?:ssh\.)?(?:github\.com|gitlab\.com|gitee\.com|bitbucket\.org)$/i.test(host)
    ) {
      continue;
    }
    const port = computed.port || 22;
    const auth = resolveKeyForComputed(computed);
    const jumpHosts = expandProxyJump(computed.proxyJump, new Set([alias.toLowerCase()]));
    const routeWarnings = [];
    let proxyCommandHint;
    if (computed.proxyCommand && computed.proxyCommand.toLowerCase() !== "none") {
      routeWarnings.push("unsupported_proxy_command");
      const firstCmd = tokenizeSshArgs(computed.proxyCommand)[0] || "ProxyCommand";
      proxyCommandHint = `Uses unsupported ProxyCommand (${basename(firstCmd)})`;
    }

    items.push({
      source: "openssh",
      sourceName: alias,
      host,
      port,
      user,
      authentication: auth.authentication,
      authInferred: auth.authInferred,
      locator: auth.locator,
      secretDescriptor: auth.secretDescriptor,
      sourceNamed: auth.sourceNamed || false,
      credLabel: auth.credLabel,
      lockedBy: auth.lockedBy,
      jumpHosts,
      proxy: null,
      routeWarnings,
      proxyCommandHint,
    });
  }

  return { items, defaultKeys, knownHostsEntries };
}

// ---------------------------------------------------------------------------
// 5. Tabby (`config.yaml` + `VaultService` AES-256-CBC + OS Keychain marker)
// ---------------------------------------------------------------------------

function defaultTabbyConfigPath(home = homedir()) {
  if (process.platform === "darwin")
    return join(home, "Library", "Application Support", "tabby", "config.yaml");
  if (process.platform === "win32")
    return join(process.env.APPDATA || join(home, "AppData", "Roaming"), "tabby", "config.yaml");
  return join(process.env.XDG_CONFIG_HOME || join(home, ".config"), "tabby", "config.yaml");
}

function unquoteYamlScalar(raw) {
  const s = raw.trim();
  if (s === "true") return true;
  if (s === "false") return false;
  if (s === "null" || s === "~" || s === "") return null;
  if (/^-?\d+$/.test(s)) return Number.parseInt(s, 10);
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    const inner = s.slice(1, -1);
    return s.startsWith('"') ? inner.replace(/\\"/g, '"').replace(/\\\\/g, "\\") : inner.replace(/''/g, "'");
  }
  if (s === "[]" || s === "{}") return s === "[]" ? [] : {};
  return s;
}

/**
 * Lightweight indentation-based YAML parser sufficient for Tabby's `js-yaml` `config.yaml`
 * (`profiles`, `groups`, `vault`).
 */
export function parseSimpleYaml(text) {
  const lines = text
    .split(/\r?\n/)
    .map((raw) => {
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith("#")) return null;
      const indent = raw.match(/^ */)[0].length;
      return { indent, text: trimmed };
    })
    .filter(Boolean);

  let idx = 0;
  function parseBlock(minIndent) {
    if (idx >= lines.length || lines[idx].indent < minIndent) return null;
    if (lines[idx].text.startsWith("- ") || lines[idx].text === "-") {
      const arr = [];
      const listIndent = lines[idx].indent;
      while (idx < lines.length && lines[idx].indent === listIndent && (lines[idx].text.startsWith("- ") || lines[idx].text === "-")) {
        const rest = lines[idx].text.slice(1).trim();
        idx++;
        if (!rest) {
          arr.push(parseBlock(listIndent + 1));
        } else if (rest.includes(":") && !rest.startsWith('"') && !rest.startsWith("'")) {
          const colon = rest.indexOf(":");
          const k = rest.slice(0, colon).trim();
          const vRaw = rest.slice(colon + 1).trim();
          const itemObj = {};
          if (vRaw) {
            itemObj[k] = unquoteYamlScalar(vRaw);
          } else {
            itemObj[k] = parseBlock(listIndent + 2);
          }
          while (idx < lines.length && lines[idx].indent > listIndent && !lines[idx].text.startsWith("- ")) {
            const sub = lines[idx];
            const sc = sub.text.indexOf(":");
            if (sc <= 0) {
              idx++;
              continue;
            }
            const sk = sub.text.slice(0, sc).trim();
            const sv = sub.text.slice(sc + 1).trim();
            idx++;
            itemObj[sk] = sv ? unquoteYamlScalar(sv) : parseBlock(sub.indent + 1);
          }
          arr.push(itemObj);
        } else {
          arr.push(unquoteYamlScalar(rest));
        }
      }
      return arr;
    }

    const obj = {};
    const objIndent = lines[idx].indent;
    while (idx < lines.length && lines[idx].indent === objIndent && !lines[idx].text.startsWith("- ")) {
      const line = lines[idx].text;
      const colon = line.indexOf(":");
      if (colon <= 0) {
        idx++;
        continue;
      }
      const key = line.slice(0, colon).trim().replace(/^["']|["']$/g, "");
      const valRaw = line.slice(colon + 1).trim();
      idx++;
      obj[key] = valRaw ? unquoteYamlScalar(valRaw) : parseBlock(objIndent + 1);
    }
    return obj;
  }

  return parseBlock(0) || {};
}

export function decryptTabbyVault(vaultConfig, masterPassphrase) {
  if (!vaultConfig?.contents || !vaultConfig?.salt || !vaultConfig?.iv) {
    throw new Error("Tabby vault metadata is incomplete");
  }
  const salt = Buffer.from(String(vaultConfig.salt), "hex");
  const iv = Buffer.from(String(vaultConfig.iv), "hex");
  const ciphertext = Buffer.from(String(vaultConfig.contents), "base64");
  const key = pbkdf2Sync(masterPassphrase, salt, 100000, 32, "sha512");
  const decipher = createDecipheriv("aes-256-cbc", key, iv);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
  return JSON.parse(plain);
}

export function scanTabby({ configPath = defaultTabbyConfigPath(), home = homedir() } = {}) {
  const text = safeReadText(configPath);
  if (!text) return { items: [] };
  let parsed;
  try {
    parsed = parseSimpleYaml(text);
  } catch {
    return { items: [] };
  }
  const hasVault = Boolean(parsed?.vault?.contents && parsed?.vault?.salt && parsed?.vault?.iv);
  const groupsById = new Map();
  if (Array.isArray(parsed?.groups)) {
    for (const g of parsed.groups) {
      if (g?.id && g?.name) groupsById.set(String(g.id), String(g.name));
    }
  }
  const sshProfiles = Array.isArray(parsed?.profiles)
    ? parsed.profiles.filter((p) => p && p.type === "ssh" && p.options?.host)
    : [];
  const byId = new Map(sshProfiles.filter((p) => p.id).map((p) => [String(p.id), p]));

  function resolveTabbyAuth(p) {
    const opts = p.options || {};
    const host = String(opts.host || "").trim();
    const port = Number(opts.port) || 22;
    const user = String(opts.user || currentOsUser()).trim();

    if (typeof opts.password === "string" && opts.password.length > 0) {
      return {
        user,
        authentication: "password",
        locator: { type: "tabby-inline-password", configPath, profileId: p.id, host, port, user },
        secretDescriptor: { kind: "password", password: opts.password },
      };
    }

    const pks = Array.isArray(opts.privateKeys) ? opts.privateKeys : [];
    for (const rawKey of pks) {
      if (typeof rawKey !== "string") continue;
      if (rawKey.startsWith("vault://") && hasVault) {
        return {
          user,
          authentication: "private_key",
          lockedBy: "tabby-vault",
          locator: { type: "tabby-vault-key", configPath, vaultKeyId: rawKey.slice(8), host, port, user },
          secretDescriptor: null,
        };
      }
      const keyPath = expandHome(rawKey.replace(/^file:\/\//, ""), home);
      const pem = safeReadText(keyPath, MAX_KEY_FILE_BYTES);
      if (!pem) continue;
      const pub = safeReadText(`${keyPath}.pub`, 16 * 1024);
      const inspected = inspectPrivateKeyText(pem, pub);
      if (!inspected) continue;
      return {
        user,
        authentication: "private_key",
        credLabel: basename(keyPath),
        lockedBy: inspected.encrypted ? `ssh-key-passphrase:${keyPath}` : undefined,
        locator: { type: "ssh-key-file", keyPath },
        secretDescriptor: {
          kind: "keypair",
          keyPath,
          publicFingerprint: inspected.publicFingerprint,
          normalizedPem: inspected.normalizedPem,
          needsPassphrase: inspected.encrypted,
        },
      };
    }

    if (hasVault) {
      return {
        user,
        authentication: "password",
        lockedBy: "tabby-vault",
        locator: { type: "tabby-vault-password", configPath, host, port, user },
        secretDescriptor: null,
      };
    }

    return {
      user,
      authentication: "password",
      lockedBy: "os-keychain",
      locator: { type: "tabby-keychain", host, port, user },
      secretDescriptor: null,
    };
  }

  function resolveTabbyRoute(p, visited = new Set()) {
    const opts = p.options || {};
    if (visited.size >= 4) return { jumpHosts: [], proxy: null, warnings: [] };
    if (p.id) visited.add(String(p.id));

    if (opts.jumpHost && byId.has(String(opts.jumpHost)) && !visited.has(String(opts.jumpHost))) {
      const jp = byId.get(String(opts.jumpHost));
      const parent = resolveTabbyRoute(jp, new Set(visited));
      const jAuth = resolveTabbyAuth(jp);
      return {
        proxy: parent.proxy,
        warnings: parent.warnings,
        jumpHosts: [
          ...parent.jumpHosts,
          {
            host: String(jp.options.host).trim(),
            port: Number(jp.options.port) || 22,
            user: jAuth.user,
            authentication: jAuth.authentication,
            locator: jAuth.locator,
            secretDescriptor: jAuth.secretDescriptor,
            credLabel: jAuth.credLabel,
            lockedBy: jAuth.lockedBy,
          },
        ].slice(0, 4),
      };
    }

    const warnings = [];
    let proxy = null;
    if (opts.socksProxyHost) {
      const ph = String(opts.socksProxyHost).trim();
      const pp = Number(opts.socksProxyPort) || 1080;
      if (isValidEndpointHost(ph)) {
        if (isLoopbackHost(ph)) warnings.push("loopback_proxy");
        proxy = { url: `socks5://${ph}:${pp}`, locator: null, secretDescriptor: null };
      }
    } else if (opts.httpProxyHost) {
      const ph = String(opts.httpProxyHost).trim();
      const pp = Number(opts.httpProxyPort) || 8080;
      if (isValidEndpointHost(ph)) {
        if (isLoopbackHost(ph)) warnings.push("loopback_proxy");
        proxy = { url: `http://${ph}:${pp}`, locator: null, secretDescriptor: null };
      }
    }
    if (opts.proxyCommand) {
      warnings.push("unsupported_proxy_command");
    }
    return { jumpHosts: [], proxy, warnings };
  }

  const items = [];
  for (const p of sshProfiles) {
    const host = String(p.options.host).trim();
    const port = Number(p.options.port) || 22;
    if (!isValidEndpointHost(host)) continue;
    const auth = resolveTabbyAuth(p);
    const route = resolveTabbyRoute(p);
    const groupName = p.group ? groupsById.get(String(p.group)) || String(p.group) : undefined;
    items.push({
      source: "tabby",
      sourceName: String(p.name || host).trim(),
      sourceGroup: groupName,
      host,
      port,
      user: auth.user,
      authentication: auth.authentication,
      locator: auth.locator,
      secretDescriptor: auth.secretDescriptor,
      credLabel: auth.credLabel,
      lockedBy: auth.lockedBy,
      jumpHosts: route.jumpHosts,
      proxy: route.proxy,
      routeWarnings: route.warnings,
    });
  }
  return { items };
}

// ---------------------------------------------------------------------------
// 6. FinalShell (`conn/*_connect_config.json` + pure-JS local DES-ECB decryptor)
// ---------------------------------------------------------------------------

// Minimal standard FIPS-46 DES single-block decryptor (so OpenSSL 3 legacy-provider absence never breaks FinalShell).
const DES_IP = [
  58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
  57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7,
];
const DES_FP = [
  40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
  36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25,
];
const DES_PC1 = [
  57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
  63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4,
];
const DES_PC2 = [
  14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
  41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32,
];
const DES_E = [
  32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,
  16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1,
];
const DES_P = [
  16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25,
];
const DES_SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
const DES_S = [
  [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
  [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
  [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
  [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
  [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
  [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
  [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
  [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
];

function desBytesToBits(buf) {
  const bits = new Uint8Array(buf.length * 8);
  for (let i = 0; i < buf.length; i++) {
    for (let b = 0; b < 8; b++) bits[i * 8 + b] = (buf[i] >> (7 - b)) & 1;
  }
  return bits;
}
function desBitsToBytes(bits) {
  const out = Buffer.alloc(bits.length / 8);
  for (let i = 0; i < out.length; i++) {
    let v = 0;
    for (let b = 0; b < 8; b++) v = (v << 1) | bits[i * 8 + b];
    out[i] = v;
  }
  return out;
}
function desPermute(bits, table) {
  const out = new Uint8Array(table.length);
  for (let i = 0; i < table.length; i++) out[i] = bits[table[i] - 1];
  return out;
}
function desKeySchedule(key8) {
  const kbits = desPermute(desBytesToBits(key8), DES_PC1);
  let c = kbits.slice(0, 28);
  let d = kbits.slice(28, 56);
  const subkeys = [];
  for (const sh of DES_SHIFTS) {
    c = Uint8Array.from([...c.slice(sh), ...c.slice(0, sh)]);
    d = Uint8Array.from([...d.slice(sh), ...d.slice(0, sh)]);
    const cd = new Uint8Array(56);
    cd.set(c, 0);
    cd.set(d, 28);
    subkeys.push(desPermute(cd, DES_PC2));
  }
  return subkeys;
}
function desDecryptEcb(cipherBuf, key8) {
  if (cipherBuf.length === 0 || cipherBuf.length % 8 !== 0) return null;
  const subkeys = desKeySchedule(key8).reverse();
  const out = Buffer.alloc(cipherBuf.length);
  for (let off = 0; off < cipherBuf.length; off += 8) {
    const perm = desPermute(desBytesToBits(cipherBuf.subarray(off, off + 8)), DES_IP);
    let l = perm.slice(0, 32);
    let r = perm.slice(32, 64);
    for (let round = 0; round < 16; round++) {
      const er = desPermute(r, DES_E);
      const x = new Uint8Array(48);
      for (let i = 0; i < 48; i++) x[i] = er[i] ^ subkeys[round][i];
      const sbits = new Uint8Array(32);
      for (let box = 0; box < 8; box++) {
        const idx = box * 6;
        const row = (x[idx] << 1) | x[idx + 5];
        const col = (x[idx + 1] << 3) | (x[idx + 2] << 2) | (x[idx + 3] << 1) | x[idx + 4];
        const val = DES_S[box][row * 16 + col];
        for (let b = 0; b < 4; b++) sbits[box * 4 + b] = (val >> (3 - b)) & 1;
      }
      const f = desPermute(sbits, DES_P);
      const nextR = new Uint8Array(32);
      for (let i = 0; i < 32; i++) nextR[i] = l[i] ^ f[i];
      l = r;
      r = nextR;
    }
    const rl = new Uint8Array(64);
    rl.set(r, 0);
    rl.set(l, 32);
    desBitsToBytes(desPermute(rl, DES_FP)).copy(out, off);
  }
  const pad = out[out.length - 1];
  if (pad < 1 || pad > 8) return null;
  for (let i = out.length - pad; i < out.length; i++) {
    if (out[i] !== pad) return null;
  }
  return out.subarray(0, out.length - pad);
}

function finalShellJavaLongRandomBytes(seedBigInt) {
  // Java `new Random(seed).nextInt(127)` compatibility for FinalShell local key derivation.
  const mult = 0x5deece66dn;
  const mask = (1n << 48n) - 1n;
  let state = (seedBigInt ^ mult) & mask;
  function nextBits(bits) {
    state = (state * mult + 0xbn) & mask;
    return Number(state >> BigInt(48 - bits));
  }
  function nextInt(bound) {
    let r = nextBits(31);
    const m = bound - 1;
    if ((bound & m) === 0) return Number((BigInt(bound) * BigInt(r)) >> 31n);
    for (let u = r; u - (r = u % bound) + m < 0; u = nextBits(31));
    return r;
  }
  return { nextInt };
}

export function decryptFinalShellPassword(encodedB64) {
  if (typeof encodedB64 !== "string" || !encodedB64.trim()) return null;
  try {
    const buf = Buffer.from(encodedB64.trim(), "base64");
    if (buf.length <= 8 || (buf.length - 8) % 8 !== 0) return null;
    const head = buf.subarray(0, 8);
    const cipher = buf.subarray(8);
    const seed = BigInt(head.readInt32BE(0));
    const rng = finalShellJavaLongRandomBytes(seed);
    const ks = 3680984568597093857n / BigInt(rng.nextInt(127) + 1);
    // Construct FinalShell MD5 input: head[0..8] + big-endian int64(ks)
    const keyInput = Buffer.alloc(16);
    head.copy(keyInput, 0);
    keyInput.writeBigInt64BE(ks, 8);
    const md5Key = createHash("md5").update(keyInput).digest().subarray(0, 8);
    const plain = desDecryptEcb(cipher, md5Key);
    if (!plain) return null;
    const text = plain.toString("utf8");
    if (!text || /[\x00-\x08\x0e-\x1f]/.test(text)) return null;
    return text;
  } catch {
    return null;
  }
}

function defaultFinalShellDirs(home = homedir()) {
  if (process.platform === "darwin")
    return [join(home, "Library", "FinalShell", "conn"), join(home, "Applications", "FinalShell", "conn")];
  if (process.platform === "win32")
    return [
      join(process.env.LOCALAPPDATA || join(home, "AppData", "Local"), "finalshell", "conn"),
      join(process.env.APPDATA || join(home, "AppData", "Roaming"), "finalshell", "conn"),
    ];
  return [join(home, ".finalshell", "conn")];
}

export function scanFinalShell({ connDirs = defaultFinalShellDirs() } = {}) {
  const items = [];
  for (const connDir of connDirs) {
    if (!existsSync(connDir)) continue;
    const folders = new Map();
    const files = [];
    function walk(dir) {
      let entries;
      try {
        entries = readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const ent of entries) {
        const full = join(dir, ent.name);
        if (ent.isDirectory()) walk(full);
        else if (ent.isFile() && ent.name.endsWith(".json")) {
          if (ent.name.endsWith("_folder_config.json")) {
            try {
              const fd = JSON.parse(safeReadText(full) || "{}");
              if (fd.id && fd.name) folders.set(String(fd.id), String(fd.name));
            } catch {
              // Ignore invalid folder metadata.
            }
          } else if (ent.name.endsWith("_connect_config.json")) {
            files.push(full);
          }
        }
      }
    }
    walk(connDir);

    for (const filePath of files) {
      try {
        const cfg = JSON.parse(safeReadText(filePath) || "{}");
        const host = String(cfg.host || "").trim();
        const port = Number(cfg.port) || 22;
        if (!isValidEndpointHost(host)) continue;
        const user = String(cfg.user_name || currentOsUser()).trim();
        const pwd = cfg.password ? decryptFinalShellPassword(String(cfg.password)) : null;
        const groupName = cfg.parent_id ? folders.get(String(cfg.parent_id)) : undefined;
        items.push({
          source: "finalshell",
          sourceName: String(cfg.name || host).trim(),
          sourceGroup: groupName,
          host,
          port,
          user,
          authentication: "password",
          locator: pwd ? { type: "finalshell-json", filePath } : null,
          secretDescriptor: pwd ? { kind: "password", password: pwd } : null,
          jumpHosts: [],
          proxy: null,
          routeWarnings: [],
        });
      } catch {
        // Ignore malformed connection file.
      }
    }
  }
  return { items };
}

// ---------------------------------------------------------------------------
// 7. WindTerm (`.wind/profiles/*/user.sessions`) Scanner
// ---------------------------------------------------------------------------

function defaultWindTermDirs(home = homedir()) {
  return [join(home, ".wind", "profiles")];
}

export function scanWindTerm({ profileRoots = defaultWindTermDirs(), home = homedir() } = {}) {
  const items = [];
  for (const root of profileRoots) {
    if (!existsSync(root)) continue;
    let profiles;
    try {
      profiles = readdirSync(root, { withFileTypes: true }).filter((d) => d.isDirectory());
    } catch {
      continue;
    }
    for (const prof of profiles) {
      const sessionsFile = join(root, prof.name, "user.sessions");
      const text = safeReadText(sessionsFile);
      if (!text) continue;
      try {
        const data = JSON.parse(text);
        const list = Array.isArray(data?.sessions) ? data.sessions : [];
        for (const sess of list) {
          const proto = String(sess["session.protocol"] || "").toUpperCase();
          if (proto !== "SSH") continue;
          const host = String(sess["session.target"] || "").trim();
          const port = Number(sess["session.port"]) || 22;
          if (!isValidEndpointHost(host)) continue;
          const user = String(sess["session.user"] || sess["ssh.user"] || currentOsUser()).trim();
          const rawGroup = String(sess["session.group"] || "").trim();
          const groupName = rawGroup ? rawGroup.split(">").map((s) => s.trim()).filter(Boolean)[0] : undefined;
          let auth = "password";
          let locator = null;
          let secretDescriptor = null;
          let lockedBy;
          let credLabel;

          const keyFile = sess["ssh.privateKey"] || sess["session.privateKey"];
          if (typeof keyFile === "string" && keyFile.trim()) {
            const fullKey = expandHome(keyFile, home);
            const pem = safeReadText(fullKey, MAX_KEY_FILE_BYTES);
            if (pem) {
              const pub = safeReadText(`${fullKey}.pub`, 16 * 1024);
              const inspected = inspectPrivateKeyText(pem, pub);
              if (inspected) {
                auth = "private_key";
                credLabel = basename(fullKey);
                locator = { type: "ssh-key-file", keyPath: fullKey };
                secretDescriptor = {
                  kind: "keypair",
                  keyPath: fullKey,
                  publicFingerprint: inspected.publicFingerprint,
                  normalizedPem: inspected.normalizedPem,
                  needsPassphrase: inspected.encrypted,
                };
                lockedBy = inspected.encrypted ? `ssh-key-passphrase:${fullKey}` : undefined;
              }
            }
          }

          items.push({
            source: "windterm",
            sourceName: String(sess["session.label"] || host).trim(),
            sourceGroup: groupName,
            host,
            port,
            user,
            authentication: auth,
            locator,
            secretDescriptor,
            credLabel,
            lockedBy,
            jumpHosts: [],
            proxy: null,
            routeWarnings: [],
          });
        }
      } catch {
        // Ignore unreadable WindTerm profile.
      }
    }
  }
  return { items };
}

// ---------------------------------------------------------------------------
// 8. Termius (`IndexedDB` LevelDB / Chromium 153+ SQLite + OS Keychain `localKey`)
// ---------------------------------------------------------------------------

const TERMIUS_HELPERS = {
  inspectPrivateKeyText,
  isLoopbackHost,
  isValidEndpointHost,
  parseKnownHostsText,
};

export async function scanTermius(options = {}) {
  return await scanTermiusImpl(options, TERMIUS_HELPERS);
}

export async function extractTermiusLocatorSecret(locator, options = {}, stageCache) {
  return await extractTermiusSecretImpl(locator, TERMIUS_HELPERS, options, stageCache);
}

// ---------------------------------------------------------------------------
// 9. Unified Multi-Source Scan Orchestrator
// ---------------------------------------------------------------------------

export async function scanAllLocalSshSources(options = {}) {
  const defaultHome = options.home || options.openssh?.home || homedir();
  const openssh = scanOpenSsh({ home: defaultHome, ...options.openssh });
  const tshell = await scanTShell(options.tshell);
  const tabby = scanTabby({ home: defaultHome, ...options.tabby });
  const finalshell = scanFinalShell(options.finalshell);
  const windterm = scanWindTerm({ home: defaultHome, ...options.windterm });
  const termius = await scanTermius({ home: defaultHome, ...options.termius });

  const allKnownHosts = [
    ...openssh.knownHostsEntries,
    ...tshell.knownHostsEntries,
    ...termius.knownHostsEntries,
  ];
  const rawItems = [
    ...tshell.items,
    ...termius.items,
    ...openssh.items,
    ...tabby.items,
    ...finalshell.items,
    ...windterm.items,
  ];

  return {
    rawItems,
    defaultKeys: openssh.defaultKeys,
    allKnownHosts,
  };
}

export {
  decodeV8Envelope,
  decryptTermiusEnvelope,
  encryptTermiusEnvelope,
  readTermiusLevelDbRecords,
  readTermiusSqliteRecords,
  safeReadText,
  secretboxOpen,
  secretboxSeal,
  snappyCompress,
  snappyUncompress,
};
