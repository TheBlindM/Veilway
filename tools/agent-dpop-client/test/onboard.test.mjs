import test from "node:test";
import assert from "node:assert/strict";
import {
  createCipheriv,
  createHmac,
  generateKeyPairSync,
  pbkdf2Sync,
  randomBytes,
} from "node:crypto";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  decodeV8Envelope,
  decryptTabbyVault,
  decryptTermiusEnvelope,
  decryptTShellSecret,
  encryptTermiusEnvelope,
  extractTermiusLocatorSecret,
  inspectPrivateKeyText,
  matchKnownHosts,
  parseKnownHostsText,
  secretboxOpen,
  secretboxSeal,
  snappyCompress,
  snappyUncompress,
} from "../ssh-scanners.mjs";
import { OnboardError, runOnboardScan, runOnboardStage } from "../onboard.mjs";

const TSHELL_AAD = Buffer.from("t-shell.local-secret.v2", "utf8");

function encryptTShellSecret(vaultKey, plaintext) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", vaultKey, nonce);
  cipher.setAAD(TSHELL_AAD);
  const enc = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  const toB64Url = (buf) =>
    buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `tsv2.${toB64Url(nonce)}.${toB64Url(Buffer.concat([enc, tag]))}`;
}

function makeFakeSshPubBlob(label) {
  const alg = Buffer.from("ssh-ed25519", "utf8");
  const key = createHmac("sha256", "test-seed").update(label).digest();
  const out = Buffer.alloc(4 + alg.length + 4 + key.length);
  out.writeUInt32BE(alg.length, 0);
  alg.copy(out, 4);
  out.writeUInt32BE(key.length, 4 + alg.length);
  key.copy(out, 8 + alg.length);
  return out;
}

test("known_hosts parser matches both plaintext and OpenSSH |1| hashed host entries", () => {
  const blobA = makeFakeSshPubBlob("server-a");
  const blobB = makeFakeSshPubBlob("server-b");
  const salt = randomBytes(20);
  const hashedHost = createHmac("sha1", salt).update("10.20.30.40").digest();
  const saltPort = randomBytes(20);
  const hashedPortHost = createHmac("sha1", saltPort).update("[10.20.30.41]:2222").digest();

  const text = [
    `prod.internal.example.com ssh-ed25519 ${blobA.toString("base64")}`,
    `|1|${salt.toString("base64")}|${hashedHost.toString("base64")} ssh-ed25519 ${blobA.toString("base64")}`,
    `|1|${saltPort.toString("base64")}|${hashedPortHost.toString("base64")} ssh-ed25519 ${blobB.toString("base64")}`,
  ].join("\n");

  const entries = parseKnownHostsText(text);
  assert.equal(entries.length, 3);
  assert.equal(matchKnownHosts(entries, "prod.internal.example.com", 22).length, 1);
  assert.equal(matchKnownHosts(entries, "10.20.30.40", 22).length, 1);
  assert.equal(matchKnownHosts(entries, "10.20.30.41", 2222).length, 1);
  assert.equal(matchKnownHosts(entries, "10.20.30.41", 22).length, 0);
});

test("multi-source blind scan extracts zero secrets to output or disk, deduplicates credentials across T-Shell & OpenSSH, and blocks endpoint tampering", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "vw-onboard-test-"));
  t.after(async () => {
    await rm(root, { recursive: true, force: true });
  });

  const stateDir = join(root, "state");
  process.env.VEILWAY_STATE_DIR = stateDir;

  // Generate a shared Ed25519 PKCS#8 PEM key used in BOTH OpenSSH and T-Shell.
  const { privateKey } = generateKeyPairSync("ed25519");
  const sharedPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const secretPassword = "SUPER_SECRET_TSHELL_PASSWORD_DO_NOT_LEAK_98765";
  const tabbyVaultPassphrase = "TABBY_MASTER_PASS_4455";
  const tabbySecretPw = "TABBY_VAULT_SERVER_SECRET_1122";

  // 1. Setup OpenSSH fixture (`~/.ssh/config` + `Include` + `id_ed25519` + `known_hosts`).
  const sshDir = join(root, ".ssh");
  const confD = join(sshDir, "config.d");
  await mkdir(confD, { recursive: true, mode: 0o700 });
  await writeFile(join(sshDir, "id_ed25519"), sharedPem, { mode: 0o600 });
  const hostBlob = makeFakeSshPubBlob("bastion-key");
  await writeFile(
    join(sshDir, "known_hosts"),
    `47.98.10.20 ssh-ed25519 ${hostBlob.toString("base64")}\n`,
    { mode: 0o600 },
  );
  await writeFile(
    join(confD, "extra.conf"),
    [
      "Host app-behind-jump",
      "  HostName 10.0.5.99",
      "  User deploy",
      "  ProxyJump bastion",
      "",
      "Host proxycmd-box",
      "  HostName 10.0.6.88",
      "  ProxyCommand nc -X 5 -x 127.0.0.1:1080 %h %p",
    ].join("\n"),
  );
  await writeFile(
    join(sshDir, "config"),
    [
      "Include config.d/*.conf",
      "",
      "Host bastion",
      "  HostName 47.98.10.20",
      "  User ops",
      "",
      "Host *",
      "  User fallbackuser",
    ].join("\n"),
  );

  // 2. Setup T-Shell fixture (`local.db` + `vault.key`).
  const tshellDir = join(root, "tshell");
  await mkdir(tshellDir, { recursive: true });
  const vaultKey = randomBytes(32);
  await writeFile(join(tshellDir, "vault.key"), vaultKey, { mode: 0o600 });
  assert.equal(decryptTShellSecret(vaultKey, encryptTShellSecret(vaultKey, "hello")), "hello");

  const db = new DatabaseSync(join(tshellDir, "local.db"));
  db.exec(`
    CREATE TABLE "group" (id TEXT PRIMARY KEY, name TEXT);
    CREATE TABLE session (id TEXT PRIMARY KEY, session_name TEXT, group_id TEXT);
    CREATE TABLE login_credentials (id TEXT PRIMARY KEY, name TEXT, auth_type INTEGER, username TEXT, pwd TEXT, private_key TEXT);
    CREATE TABLE ssh_session (
      session_id TEXT PRIMARY KEY, ip TEXT, port INTEGER, username TEXT,
      auth_type INTEGER, pwd TEXT, private_key TEXT, passphrase TEXT,
      login_credentials_id TEXT, proxy_type INTEGER, jump_host_id TEXT,
      http_proxy_host TEXT, http_proxy_port INTEGER, socket_proxy_host TEXT, socket_proxy_port INTEGER,
      proxy_username TEXT, proxy_pwd TEXT
    );
  `);
  db.prepare(`INSERT INTO "group" VALUES ('g1', '公司核心')`).run();
  db.prepare(`INSERT INTO session VALUES ('s1', 'T-Shell 生产库机', 'g1')`).run();
  db.prepare(`INSERT INTO session VALUES ('s2', 'T-Shell 同钥服务器', 'g1')`).run();
  db.prepare(
    `INSERT INTO ssh_session (session_id, ip, port, username, auth_type, pwd, proxy_type, socket_proxy_host, socket_proxy_port)
     VALUES ('s1', '192.168.50.10', 22, 'root', 0, ?, 2, '127.0.0.1', 7890)`,
  ).run(encryptTShellSecret(vaultKey, secretPassword));
  db.prepare(
    `INSERT INTO ssh_session (session_id, ip, port, username, auth_type, private_key, proxy_type)
     VALUES ('s2', '192.168.50.11', 22, 'ubuntu', 1, ?, 0)`,
  ).run(encryptTShellSecret(vaultKey, sharedPem));
  db.close();

  // 3. Setup Tabby encrypted Vault fixture (`config.yaml`).
  const tabbySalt = randomBytes(8);
  const tabbyIv = randomBytes(16);
  const tabbyKey = pbkdf2Sync(tabbyVaultPassphrase, tabbySalt, 100000, 32, "sha512");
  const tabbyCipher = createCipheriv("aes-256-cbc", tabbyKey, tabbyIv);
  const vaultPlain = JSON.stringify({
    secrets: [
      {
        type: "ssh:password",
        key: { host: "172.16.1.50", port: 22, user: "admin" },
        value: tabbySecretPw,
      },
    ],
  });
  const vaultContents = Buffer.concat([
    tabbyCipher.update(vaultPlain, "utf8"),
    tabbyCipher.final(),
  ]).toString("base64");

  const tabbyPath = join(root, "tabby-config.yaml");
  await writeFile(
    tabbyPath,
    [
      "vault:",
      "  version: 1",
      `  contents: "${vaultContents}"`,
      `  salt: "${tabbySalt.toString("hex")}"`,
      `  iv: "${tabbyIv.toString("hex")}"`,
      "groups:",
      '  - id: "grp-ops"',
      '    name: "Tabby 运维组"',
      "profiles:",
      '  - id: "ssh:custom:1"',
      '    type: "ssh"',
      '    name: "Tabby 内网节点"',
      '    group: "grp-ops"',
      "    options:",
      '      host: "172.16.1.50"',
      "      port: 22",
      '      user: "admin"',
    ].join("\n"),
  );
  const verifiedVault = decryptTabbyVault(
    { contents: vaultContents, salt: tabbySalt.toString("hex"), iv: tabbyIv.toString("hex") },
    tabbyVaultPassphrase,
  );
  assert.equal(verifiedVault.secrets[0].value, tabbySecretPw);

  // 4. Run blind scan!
  const settings = {
    origin: "https://gateway.example.com",
    userId: "01900000-0000-7000-8000-000000000001",
    mode: "cli",
  };
  const scanOutput = await runOnboardScan(settings, {
    openssh: { home: root, sshDir },
    tshell: { tshellDir },
    tabby: { configPath: tabbyPath, home: root },
    finalshell: { connDirs: [] },
    windterm: { profileRoots: [] },
    termius: { dataDirs: [] },
  });

  const serializedScan = JSON.stringify(scanOutput);
  assert.ok(!serializedScan.includes(secretPassword), "T-Shell password must never enter scan output");
  assert.ok(!serializedScan.includes("PRIVATE KEY"), "Private key PEM must never enter scan output");
  assert.ok(!serializedScan.includes(tabbySecretPw), "Tabby secret must never enter scan output");
  assert.equal(scanOutput.candidate_count, 6);
  assert.equal(scanOutput.default_ssh_keys.length, 1);

  // Verify T-Shell keypair & OpenSSH default keypair share the EXACT SAME salted cred_tag!
  const tshellSameKey = scanOutput.candidates.find((c) => c.host === "192.168.50.11");
  const opensshBastion = scanOutput.candidates.find((c) => c.host === "47.98.10.20");
  assert.ok(tshellSameKey?.cred_tag);
  assert.equal(tshellSameKey.cred_tag, opensshBastion.cred_tag);
  assert.equal(opensshBastion.known_hosts_matched, true);
  assert.equal(opensshBastion.auth_inferred, "default_ssh_key");

  // Verify ProxyJump expansion & loopback proxy / ProxyCommand warnings.
  const jumped = scanOutput.candidates.find((c) => c.host === "10.0.5.99");
  assert.equal(jumped.jump_hosts.length, 1);
  assert.equal(jumped.jump_hosts[0].host, "47.98.10.20");
  const loopbackProxyItem = scanOutput.candidates.find((c) => c.host === "192.168.50.10");
  assert.deepEqual(loopbackProxyItem.route_warnings, ["loopback_proxy"]);
  const proxyCmdItem = scanOutput.candidates.find((c) => c.host === "10.0.6.88");
  assert.deepEqual(proxyCmdItem.route_warnings, ["unsupported_proxy_command"]);

  // Verify local `onboard-scan.json` on disk ALSO holds ZERO plaintext secrets!
  const { readdir } = await import("node:fs/promises");
  const subdirs = await readdir(stateDir);
  const diskSnapshot = await readFile(join(stateDir, subdirs[0], "onboard-scan.json"), "utf8");
  assert.ok(!diskSnapshot.includes(secretPassword));
  assert.ok(!diskSnapshot.includes("PRIVATE KEY"));

  // 5. Verify Immutable Endpoint Enforcement (Q16) rejects host tampering!
  const fakeAuth = {
    async context() {
      return {
        config: {
          publicOrigin: settings.origin,
          installationId: "01900000-0000-7000-8000-000000000099",
          clientType: "test",
        },
        grant: {},
      };
    },
  };

  await assert.rejects(
    () =>
      runOnboardStage(fakeAuth, settings, {
        noUnlock: true,
        noWait: true,
        selectionInput: {
          items: [
            {
              handle: loopbackProxyItem.handle,
              suggested_name: "Tampered Host",
              host: "attacker.evil.example.com",
            },
          ],
        },
      }),
    (err) => err instanceof OnboardError && err.code === "ENDPOINT_IMMUTABLE",
  );
});

test("inspectPrivateKeyText detects encrypted openssh-key-v1 and extracts public fingerprint without passphrase", () => {
  // Build a minimal valid openssh-key-v1 header with ciphername="aes256-ctr" and unencrypted publickey1.
  const magic = Buffer.from("openssh-key-v1\0", "latin1");
  const strBuf = (s) => {
    const b = Buffer.isBuffer(s) ? s : Buffer.from(s, "utf8");
    const out = Buffer.alloc(4 + b.length);
    out.writeUInt32BE(b.length, 0);
    b.copy(out, 4);
    return out;
  };
  const numKeys = Buffer.alloc(4);
  numKeys.writeUInt32BE(1, 0);
  const pubBlob = makeFakeSshPubBlob("encrypted-ed25519");
  const payload = Buffer.concat([
    magic,
    strBuf("aes256-ctr"),
    strBuf("bcrypt"),
    strBuf(randomBytes(20)),
    numKeys,
    strBuf(pubBlob),
    strBuf(randomBytes(64)),
  ]);
  const pem = `-----BEGIN OPENSSH PRIVATE KEY-----\n${payload.toString("base64")}\n-----END OPENSSH PRIVATE KEY-----\n`;
  const inspected = inspectPrivateKeyText(pem);
  assert.ok(inspected);
  assert.equal(inspected.encrypted, true);
  assert.match(inspected.publicFingerprint, /^SHA256:[A-Za-z0-9+/]{43}$/);
});

// ---------------------------------------------------------------------------
// Termius XSalsa20-Poly1305, Snappy, LevelDB (Snappy SSTable + WAL) & SQLite
// ---------------------------------------------------------------------------

function pushVarintBuf(val, out) {
  let v = BigInt(val);
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) b |= 0x80;
    out.push(b);
  } while (v !== 0n);
}

function encodeV8TestObject(obj) {
  const out = [0xff, 0x15, 0xfe, ...new Array(12).fill(0), 0xff, 0x10];

  function writeVal(val) {
    if (val === null || val === undefined) {
      out.push(0x30); // '0'
      return;
    }
    if (val === true) {
      out.push(0x54); // 'T'
      return;
    }
    if (val === false) {
      out.push(0x46); // 'F'
      return;
    }
    if (typeof val === "number") {
      if (Number.isInteger(val) && val >= -1073741824 && val <= 1073741823) {
        out.push(0x49); // 'I' ZigZag
        const zz = BigInt((val << 1) ^ (val >> 31)) & 0xffffffffn;
        pushVarintBuf(zz, out);
      } else {
        out.push(0x4e); // 'N' f64 LE
        const b = Buffer.allocUnsafe(8);
        b.writeDoubleLE(val, 0);
        out.push(...b);
      }
      return;
    }
    if (typeof val === "string") {
      const isLatin1 = /^[\x00-\xff]*$/.test(val);
      if (isLatin1) {
        out.push(0x22); // '"'
        const b = Buffer.from(val, "latin1");
        pushVarintBuf(b.length, out);
        out.push(...b);
      } else {
        out.push(0x63); // 'c' UTF-16LE
        const b = Buffer.from(val, "utf16le");
        pushVarintBuf(b.length, out);
        out.push(...b);
      }
      return;
    }
    if (Array.isArray(val)) {
      out.push(0x41); // 'A'
      pushVarintBuf(val.length, out);
      for (const item of val) writeVal(item);
      out.push(0x24); // '$'
      pushVarintBuf(0, out);
      pushVarintBuf(val.length, out);
      return;
    }
    if (typeof val === "object") {
      out.push(0x6f); // 'o'
      const entries = Object.entries(val);
      for (const [k, v] of entries) {
        writeVal(k);
        writeVal(v);
      }
      out.push(0x7b); // '{'
      pushVarintBuf(entries.length, out);
    }
  }

  writeVal(obj);
  return Buffer.from(out);
}

function buildLevelDbLogFrame(recordPayloads) {
  const parts = [];
  let blockUsed = 0;
  for (const payload of recordPayloads) {
    if (32768 - blockUsed < 7 + payload.length) {
      parts.push(Buffer.alloc(32768 - blockUsed));
      blockUsed = 0;
    }
    const hdr = Buffer.alloc(7);
    hdr.writeUInt32LE(0, 0);
    hdr.writeUInt16LE(payload.length, 4);
    hdr[6] = 1; // FULL
    parts.push(hdr, payload);
    blockUsed += 7 + payload.length;
  }
  return Buffer.concat(parts);
}

function buildSstableBuffer(internalEntries, compress = true) {
  // Prefix-encoded block (shared=0 for simplicity, single restart at offset 0)
  function encodeBlock(items) {
    const body = [];
    for (const { key, val } of items) {
      pushVarintBuf(0, body);
      pushVarintBuf(key.length, body);
      pushVarintBuf(val.length, body);
      body.push(...key, ...val);
    }
    const tail = Buffer.alloc(8);
    tail.writeUInt32LE(0, 0); // restart[0] = 0
    tail.writeUInt32LE(1, 4); // numRestarts = 1
    const raw = Buffer.concat([Buffer.from(body), tail]);
    const payload = compress ? snappyCompress(raw) : raw;
    const trailer = Buffer.from([compress ? 1 : 0, 0, 0, 0, 0]);
    return { payload, full: Buffer.concat([payload, trailer]) };
  }

  const dataBlock = encodeBlock(internalEntries);
  const dataHandleBytes = [];
  pushVarintBuf(0, dataHandleBytes);
  pushVarintBuf(dataBlock.payload.length, dataHandleBytes);

  const lastKey = internalEntries[internalEntries.length - 1]?.key || Buffer.from([0xff]);
  const indexBlock = encodeBlock([{ key: lastKey, val: Buffer.from(dataHandleBytes) }]);
  const metaBlock = encodeBlock([]);

  const indexOffset = dataBlock.full.length;
  const metaOffset = indexOffset + indexBlock.full.length;

  const footerHandles = [];
  pushVarintBuf(metaOffset, footerHandles);
  pushVarintBuf(metaBlock.payload.length, footerHandles);
  pushVarintBuf(indexOffset, footerHandles);
  pushVarintBuf(indexBlock.payload.length, footerHandles);

  const footer = Buffer.alloc(48);
  Buffer.from(footerHandles).copy(footer, 0);
  footer.writeBigUInt64LE(0xdb4775248b80fb57n, 40);
  return Buffer.concat([dataBlock.full, indexBlock.full, metaBlock.full, footer]);
}

function makeInternalKey(userKeyBuf, seq, valType = 1) {
  const trailer = Buffer.allocUnsafe(8);
  trailer.writeBigUInt64LE((BigInt(seq) << 8n) | BigInt(valType), 0);
  return Buffer.concat([userKeyBuf, trailer]);
}

function utf16BeBuf(str) {
  const le = Buffer.from(str, "utf16le");
  const be = Buffer.allocUnsafe(le.length);
  for (let i = 0; i < le.length; i += 2) {
    be[i] = le[i + 1];
    be[i + 1] = le[i];
  }
  return be;
}

function idbDataKey(dbId, pkNum) {
  const out = Buffer.allocUnsafe(13);
  out[0] = 0x00;
  out[1] = dbId;
  out[2] = 0x01; // storeId = 1
  out[3] = 0x01; // indexId = 1
  out[4] = 0x03; // number key
  out.writeDoubleLE(pkNum, 5);
  return out;
}

function idbStoreMetaKey(dbId) {
  return Buffer.from([0x00, dbId, 0x00, 0x00, 0x32, 0x01, 0x00]);
}

function wrapLevelDbIdbVal(v8Buf, version = 1) {
  const ver = [];
  pushVarintBuf(version, ver);
  return Buffer.concat([Buffer.from(ver), v8Buf]);
}

test("Termius XSalsa20-Poly1305 & Snappy pass standard vectors and 56-char empty-string edge case", () => {
  // DJB NaCl crypto_secretbox official vector
  const firstkey = Buffer.from([
    0x1b, 0x27, 0x55, 0x64, 0x73, 0xe9, 0x85, 0xd4, 0x62, 0xcd, 0x51, 0x19, 0x7a, 0x9a, 0x46, 0xc7,
    0x60, 0x09, 0x54, 0x9e, 0xac, 0x64, 0x74, 0xf2, 0x06, 0xc4, 0xee, 0x08, 0x44, 0xf6, 0x83, 0x89,
  ]);
  const nonce = Buffer.from([
    0x69, 0x69, 0x6e, 0xe9, 0x55, 0xb6, 0x2b, 0x73, 0xcd, 0x62, 0xbd, 0xa8,
    0x75, 0xfc, 0x73, 0xd6, 0x82, 0x19, 0xe0, 0x03, 0x6b, 0x7a, 0x0b, 0x37,
  ]);
  const msg = Buffer.from("Termius zero-leakage secretbox payload", "utf8");
  const sealed = secretboxSeal(msg, nonce, firstkey);
  assert.deepEqual(secretboxOpen(sealed, nonce, firstkey), msg);

  // Empty string "" encrypts to a valid 56-character `BAE...` envelope and must decrypt to `""` (not null!)
  const emptyEnv = encryptTermiusEnvelope(firstkey, "");
  assert.equal(emptyEnv.length, 56);
  assert.match(emptyEnv, /^BA[EFGH]/);
  assert.strictEqual(decryptTermiusEnvelope(firstkey, emptyEnv), "");

  // Wrong key returns strictly `null`
  const wrongKey = randomBytes(32);
  assert.strictEqual(decryptTermiusEnvelope(wrongKey, emptyEnv), null);

  // Snappy roundtrip + overlapping RLE back-reference copy (`offset=1, copyLen=10`)
  const sample = Buffer.from("BA".repeat(300) + "termius-sstable-block", "utf8");
  assert.deepEqual(snappyUncompress(snappyCompress(sample)), sample);
  // Hand-crafted Snappy RLE stream: targetLen=11, literal "A" (0x00, 0x41), copy1 len=10, offset=1 (tag = ((10-4)<<2)|1 = 0x19, 0x01)
  const rleStream = Buffer.from([11, 0x00, 0x41, 0x19, 0x01]);
  assert.equal(snappyUncompress(rleStream)?.toString("utf8"), "AAAAAAAAAAA");
});

test("Termius LevelDB (Snappy SSTable + WAL + LOCK) & Chromium 153+ SQLite scanners preserve zero-leakage, nested groups, jump chains, Team Vault links, and hardware key warnings", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "vw-termius-test-"));
  t.after(async () => {
    await rm(root, { recursive: true, force: true });
  });

  const stateDir = join(root, "state");
  process.env.VEILWAY_STATE_DIR = stateDir;

  const localKey = randomBytes(32);
  const localKeyB64 = localKey.toString("base64");
  const cloudVaultKey = randomBytes(32); // Simulates unreadable v10 cloud `row.content` key
  const enc = (s) => encryptTermiusEnvelope(localKey, s);

  const { privateKey } = generateKeyPairSync("ed25519");
  const sharedPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const trimmedPem = sharedPem.trim(); // Termius trims trailing newline!
  const keyPassphrase = "TERMIUS_KEY_PASSPHRASE_SECRET_7788";
  const teamSecretPw = "TERMIUS_TEAM_VAULT_PASSWORD_SECRET_3344";

  const { privateKey: sshIdPriv } = generateKeyPairSync("ed25519");
  const sshIdPem = sshIdPriv.export({ type: "pkcs8", format: "pem" });
  const sshIdPubBlob = makeFakeSshPubBlob("termius-soft-sshid");
  const sshIdPubLine = `ssh-ed25519 ${sshIdPubBlob.toString("base64")}`;
  const knownHostBlob = makeFakeSshPubBlob("termius-prod-hostkey");

  // 1. Setup `~/.ssh/id_ed25519` with the SAME keypair to verify cross-source `cred_tag` deduplication!
  const sshDir = join(root, ".ssh");
  await mkdir(sshDir, { recursive: true, mode: 0o700 });
  await writeFile(join(sshDir, "id_ed25519"), sharedPem, { mode: 0o600 });

  // 2. Build a real LevelDB Termius fixture (`IndexedDB/file__0.indexeddb.leveldb`) WITH active `LOCK` file!
  const termiusDataDir = join(root, "TermiusProfile");
  const ldbDir = join(termiusDataDir, "IndexedDB", "file__0.indexeddb.leveldb");
  await mkdir(ldbDir, { recursive: true, mode: 0o700 });
  await writeFile(join(ldbDir, "LOCK"), "locked-by-running-electron", "utf8");

  // Database IDs: 1=groups, 2=ssh_configs, 3=ssh_identities, 4=ssh_config_identities,
  // 5=ssh_config_identities_shared, 6=keys, 7=hosts, 8=host_chains, 9=proxies, 10=known_hosts, 11=sshid(deviceBoundPasskeys)
  const dbDefs = [
    [1, "groups"],
    [2, "ssh_configs"],
    [3, "ssh_identities"],
    [4, "ssh_config_identities"],
    [5, "ssh_config_identities_shared"],
    [6, "keys"],
    [7, "hosts"],
    [8, "host_chains"],
    [9, "proxies"],
    [10, "known_hosts"],
    [11, "deviceBoundPasskeys"],
  ];

  let seq = 1;
  const sstableEntries = [];
  for (const [dbId, storeName] of dbDefs) {
    sstableEntries.push({
      key: makeInternalKey(idbStoreMetaKey(dbId), seq++),
      val: utf16BeBuf(storeName),
    });
  }
  const addSstRow = (dbId, pk, obj) => {
    sstableEntries.push({
      key: makeInternalKey(idbDataKey(dbId, pk), seq++),
      val: wrapLevelDbIdbVal(encodeV8TestObject(obj)),
    });
  };

  // Nested groups: "公司" (local_id: 1, inherits group ssh_config 100 with user "ops") -> "生产环境" (local_id: 2) -> "华东集群" (local_id: 3)
  addSstRow(1, 1, { local_id: 1, id: 101, label: enc("公司"), parent_group: null, ssh_config: { local_id: 100 } });
  addSstRow(1, 2, { local_id: 2, id: 102, label: enc("生产环境"), parent_group: { local_id: 1 }, ssh_config: null });
  addSstRow(1, 3, { local_id: 3, id: 103, label: enc("华东集群"), parent_group: { local_id: 2 }, ssh_config: null });

  // Keys
  addSstRow(6, 1, {
    local_id: 1,
    id: 601,
    label: enc("公司统一密钥"),
    private_key: enc(trimmedPem),
    public_key: enc(""),
    passphrase: enc(keyPassphrase),
    content: encryptTermiusEnvelope(cloudVaultKey, '{"cloud":"ignored"}'),
  });

  // Identities:
  // 201 = group-inherited keypair identity ("ops")
  // 202 = Team Vault password identity ("teamadmin", linked via `ssh_config_identities_shared`)
  // 203 = Hardware biometric Touch ID SSH ID identity (`sshid_mode: "ECDSA"` where only touchid ECDSA exists)
  // 204 = Software SSH ID identity (`sshid_mode: "ED25519"`)
  addSstRow(3, 1, { local_id: 201, label: enc("运维默认身份"), username: enc("ops"), password: enc(""), is_visible: true, ssh_key: { local_id: 1 } });
  addSstRow(3, 2, { local_id: 202, label: enc("团队共享账号"), username: enc("teamadmin"), password: enc(teamSecretPw), is_visible: true, ssh_key: null });
  addSstRow(3, 3, { local_id: 203, label: enc("TouchID 硬件密钥"), username: enc("secops"), password: enc(""), is_visible: false, sshid_mode: "ECDSA" });
  addSstRow(3, 4, { local_id: 204, label: enc("软件 Passkey"), username: enc("ubuntu"), password: enc(""), is_visible: false, sshid_mode: "ED25519" });

  // SSH Configs & join tables
  addSstRow(2, 1, { local_id: 100, port: 22 }); // Group default config
  addSstRow(2, 2, { local_id: 101, port: 2222 }); // Bastion host config (inherits identity 201 from group!)
  addSstRow(2, 3, { local_id: 102, port: 22 }); // App host behind bastion (`host_chains` + Team Vault shared password!)
  addSstRow(2, 4, { local_id: 103, port: 22, proxy: { local_id: 1 } }); // Software SSH ID host with loopback SOCKS5 proxy
  addSstRow(2, 5, { local_id: 104, port: 22 }); // Hardware Touch ID host

  addSstRow(4, 1, { local_id: 1, ssh_config: { local_id: 100 }, identity: { local_id: 201 } });
  addSstRow(5, 1, { local_id: 2, ssh_config: { local_id: 102 }, identity: { local_id: 202 } }); // Team Vault shared link!
  addSstRow(4, 2, { local_id: 3, ssh_config: { local_id: 103 }, identity: { local_id: 204 } });
  addSstRow(4, 3, { local_id: 4, ssh_config: { local_id: 104 }, identity: { local_id: 203 } });

  // Loopback SOCKS5 proxy
  addSstRow(9, 1, { local_id: 1, hostname: enc("127.0.0.1"), port: 1080, type: "SOCKS5" });

  // Hosts in SSTable (including a stale older version of bastion & a deleted zombie host!)
  addSstRow(7, 1, {
    local_id: 10,
    id: 5001,
    label: enc("旧版跳板名"),
    address: enc("10.99.0.10"),
    group: { local_id: 3 },
    ssh_config: { local_id: 101 },
    status: "SYNCHRONIZED",
    updated_at: "2026-01-01T00:00:00Z",
  });
  addSstRow(7, 2, {
    local_id: 11,
    id: 5002,
    label: enc("已删除僵尸机"),
    address: enc("10.99.0.99"),
    ssh_config: { local_id: 101 },
    status: "SYNCHRONIZED",
    updated_at: "2026-02-01T00:00:00Z",
  });
  // Packed 32-bit IPv4 `3232235786` == `192.168.1.10`
  addSstRow(7, 3, {
    local_id: 12,
    id: 5003,
    label: enc("团队核心业务机"),
    address: enc("3232235786"),
    group: { local_id: 3 },
    ssh_config: { local_id: 102 },
    status: "CREATE_FAILED", // Offline unsynced edit must be KEPT!
    updated_at: "2026-03-01T00:00:00Z",
  });
  addSstRow(7, 4, {
    local_id: 13,
    id: 5004,
    label: enc(""), // Empty encrypted label -> falls back cleanly to host address!
    address: enc("10.99.0.20"),
    ssh_config: { local_id: 103 },
    status: "SYNCHRONIZED",
    updated_at: "2026-03-01T00:00:00Z",
  });
  addSstRow(7, 5, {
    local_id: 14,
    id: 5005,
    label: enc("TouchID 堡垒节点"),
    address: enc("10.99.0.30"),
    ssh_config: { local_id: 104 },
    status: "SYNCHRONIZED",
    updated_at: "2026-03-01T00:00:00Z",
  });

  // `host_chains`: host 12 (`ssh_config` 102) jumps through bastion host 10!
  addSstRow(8, 1, {
    local_id: 1,
    ssh_config: { local_id: 102 },
    hosts_chain: [{ local_id: 10 }],
  });

  // Termius `known_hosts` with unbracketed non-22 port `10.99.0.10:2222`
  addSstRow(10, 1, {
    local_id: 1,
    hostnames: enc("10.99.0.10:2222"),
    key: enc(`ssh-ed25519 ${knownHostBlob.toString("base64")}`),
  });

  // `sshid` (`deviceBoundPasskeys`): 1 software ED25519 key + 1 hardware TouchID ECDSA key
  addSstRow(11, 1, {
    local_id: 1,
    public_key: sshIdPubLine,
    private_key: enc(sshIdPem),
    biometric_type: null,
  });
  addSstRow(11, 2, {
    local_id: 2,
    public_key: "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=",
    private_key: null,
    biometric_type: "touchid",
  });

  const sstBuf = buildSstableBuffer(sstableEntries, true);
  await writeFile(join(ldbDir, "000002.ldb"), sstBuf);

  // Write `MANIFEST-000001` & `CURRENT` pointing to `000002.ldb` and `log_number = 3`
  const editBytes = [];
  // tag 1: comparator = "idb_cmp1"
  pushVarintBuf(1, editBytes);
  const cmpBuf = Buffer.from("idb_cmp1", "utf8");
  pushVarintBuf(cmpBuf.length, editBytes);
  editBytes.push(...cmpBuf);
  // tag 2: log_number = 3
  pushVarintBuf(2, editBytes);
  pushVarintBuf(3, editBytes);
  // tag 7: NewFile level=0, num=2, size=sstBuf.length, smallest="a", largest="z"
  pushVarintBuf(7, editBytes);
  pushVarintBuf(0, editBytes);
  pushVarintBuf(2, editBytes);
  pushVarintBuf(sstBuf.length, editBytes);
  pushVarintBuf(1, editBytes);
  editBytes.push(0x00);
  pushVarintBuf(1, editBytes);
  editBytes.push(0xff);
  await writeFile(join(ldbDir, "MANIFEST-000001"), buildLevelDbLogFrame([Buffer.from(editBytes)]));
  await writeFile(join(ldbDir, "CURRENT"), "MANIFEST-000001\n", "utf8");

  // Write `000003.log` WAL:
  // - Updates host `id: 5001` (`local_id: 10`) in a new PK slot `pk=99` with newer `updated_at` ("华东跳板机")
  // - Marks zombie host `id: 5002` (`pk=2`) as `DELETE_FAILED`!
  const walBatch = [];
  const walHeader = Buffer.alloc(12);
  walHeader.writeBigUInt64LE(BigInt(seq), 0);
  walHeader.writeUInt32LE(2, 8);
  walBatch.push(...walHeader);

  const pushWalPut = (kBuf, vBuf) => {
    walBatch.push(1);
    pushVarintBuf(kBuf.length, walBatch);
    walBatch.push(...kBuf);
    pushVarintBuf(vBuf.length, walBatch);
    walBatch.push(...vBuf);
  };
  pushWalPut(
    idbDataKey(7, 99),
    wrapLevelDbIdbVal(
      encodeV8TestObject({
        local_id: 10,
        id: 5001,
        label: enc("华东跳板机"),
        address: enc("10.99.0.10"),
        group: { local_id: 3 },
        ssh_config: { local_id: 101 },
        status: "SYNCHRONIZED",
        updated_at: "2026-12-30T10:00:00Z",
      }),
    ),
  );
  pushWalPut(
    idbDataKey(7, 2),
    wrapLevelDbIdbVal(
      encodeV8TestObject({
        local_id: 11,
        id: 5002,
        label: enc("已删除僵尸机"),
        address: enc("10.99.0.99"),
        ssh_config: { local_id: 101 },
        status: "DELETE_FAILED",
        updated_at: "2026-12-30T11:00:00Z",
      }),
    ),
  );
  await writeFile(join(ldbDir, "000003.log"), buildLevelDbLogFrame([Buffer.from(walBatch)]));

  // 3. Also build a Chromium 153+ SQLite Termius store (`IndexedDB/file__0`) with Zstd compression!
  const sqliteProfile = join(root, "TermiusSqliteProfile");
  const sqliteStoreDir = join(sqliteProfile, "IndexedDB", "file__0");
  await mkdir(sqliteStoreDir, { recursive: true, mode: 0o700 });
  const zlib = await import("node:zlib");
  const writeIdbSqlite = (filename, dbName, rows) => {
    const sdb = new DatabaseSync(join(sqliteStoreDir, filename));
    sdb.exec(`
      CREATE TABLE indexed_db_metadata (name BLOB NOT NULL, version INTEGER NOT NULL);
      CREATE TABLE records (
        row_id INTEGER PRIMARY KEY,
        object_store_id INTEGER NOT NULL,
        compression_type INTEGER NOT NULL,
        key BLOB NOT NULL,
        value BLOB NOT NULL
      );
    `);
    sdb.prepare("INSERT INTO indexed_db_metadata VALUES (?, 1)").run(Buffer.from(dbName, "utf16le"));
    rows.forEach((r, idx) => {
      const raw = encodeV8TestObject(r);
      const useZstd = typeof zlib.zstdCompressSync === "function" && idx % 2 === 0;
      const val = useZstd ? zlib.zstdCompressSync(raw) : raw;
      sdb
        .prepare("INSERT INTO records (object_store_id, compression_type, key, value) VALUES (1, ?, ?, ?)")
        .run(useZstd ? 1 : 0, Buffer.from([idx + 1]), val);
    });
    sdb.close();
  };
  writeIdbSqlite("DB_HOSTS_HASH", "hosts", [
    { local_id: 1, label: enc("SQLite 新引擎主机"), address: enc("172.31.0.8"), ssh_config: { local_id: 1 } },
  ]);
  writeIdbSqlite("DB_CFGS_HASH", "ssh_configs", [{ local_id: 1, port: 2200 }]);
  writeIdbSqlite("DB_LINKS_HASH", "ssh_config_identities", [
    { local_id: 1, ssh_config: { local_id: 1 }, identity: { local_id: 1 } },
  ]);
  writeIdbSqlite("DB_IDS_HASH", "ssh_identities", [
    { local_id: 1, username: enc("sqliteuser"), password: enc(teamSecretPw), is_visible: false },
  ]);

  // 4. Run full blind scan across OpenSSH + both Termius stores!
  const settings = {
    origin: "https://gateway.example.com",
    userId: "01900000-0000-7000-8000-000000000002",
    mode: "cli",
  };
  const scanOut = await runOnboardScan(settings, {
    openssh: { home: root, sshDir },
    tshell: { tshellDir: join(root, "no-tshell") },
    tabby: { configPath: join(root, "no-tabby.yaml"), home: root },
    finalshell: { connDirs: [] },
    windterm: { profileRoots: [] },
    termius: { dataDirs: [termiusDataDir, sqliteProfile], localKey: localKeyB64 },
  });

  // Zero-leakage check on stdout JSON AND on-disk `onboard-scan.json`!
  const scanJson = JSON.stringify(scanOut);
  assert.ok(!scanJson.includes(localKeyB64), "localKey must never appear in scan output");
  assert.ok(!scanJson.includes(teamSecretPw), "Termius password must never appear in scan output");
  assert.ok(!scanJson.includes(keyPassphrase), "Termius key passphrase must never appear in scan output");
  assert.ok(!scanJson.includes("PRIVATE KEY"), "Private key PEM must never appear in scan output");

  const { readdir } = await import("node:fs/promises");
  const subdirs = await readdir(stateDir);
  let snapshotObj = null;
  for (const d of subdirs) {
    const p = join(stateDir, d, "onboard-scan.json");
    const txt = await readFile(p, "utf8").catch(() => null);
    if (txt) {
      assert.ok(!txt.includes(localKeyB64), "localKey must never be persisted to onboard-scan.json");
      assert.ok(!txt.includes(teamSecretPw), "Password must never be persisted to onboard-scan.json");
      assert.ok(!txt.includes(keyPassphrase), "Key passphrase must never be persisted to onboard-scan.json");
      assert.ok(!txt.includes("PRIVATE KEY"), "Private key PEM must never be persisted to onboard-scan.json");
      const parsed = JSON.parse(txt);
      if (parsed.scan_id === scanOut.scan_id) snapshotObj = parsed;
    }
  }
  assert.ok(snapshotObj);

  // Deleted zombie host `10.99.0.99` must be filtered out; 4 LevelDB hosts + 1 SQLite host = 5 candidates!
  assert.equal(scanOut.candidate_count, 5);
  assert.ok(!scanOut.candidates.some((c) => c.host === "10.99.0.99"));

  // Check WAL-updated bastion (`10.99.0.10:2222`): nested group path, inherited group key, `known_hosts` match, and cross-source `cred_tag` dedup with `~/.ssh/id_ed25519`!
  const bastion = scanOut.candidates.find((c) => c.host === "10.99.0.10");
  assert.ok(bastion);
  assert.equal(bastion.source, "termius");
  assert.equal(bastion.source_name, "华东跳板机");
  assert.equal(bastion.source_group, "公司/生产环境/华东集群");
  assert.equal(bastion.port, 2222);
  assert.equal(bastion.user, "ops");
  assert.equal(bastion.authentication, "private_key");
  assert.equal(bastion.credential_state, "ready");
  assert.equal(bastion.known_hosts_matched, true);
  assert.equal(bastion.cred_tag, scanOut.default_ssh_keys[0].cred_tag);

  // Check Team Vault host (`3232235786` -> `192.168.1.10`) with `host_chains` jump host & cross-store password dedup with SQLite host!
  const teamHost = scanOut.candidates.find((c) => c.host === "192.168.1.10");
  assert.ok(teamHost);
  assert.equal(teamHost.source_group, "公司/生产环境/华东集群");
  assert.equal(teamHost.user, "teamadmin");
  assert.equal(teamHost.authentication, "password");
  assert.equal(teamHost.credential_state, "ready");
  assert.equal(teamHost.jump_hosts?.length, 1);
  assert.equal(teamHost.jump_hosts[0].host, "10.99.0.10");
  assert.equal(teamHost.jump_hosts[0].port, 2222);
  assert.equal(teamHost.jump_hosts[0].known_hosts_matched, true);

  const sqliteHost = scanOut.candidates.find((c) => c.host === "172.31.0.8");
  assert.ok(sqliteHost);
  assert.equal(sqliteHost.port, 2200);
  assert.equal(sqliteHost.user, "sqliteuser");
  assert.equal(sqliteHost.cred_tag, teamHost.cred_tag, "Identical password across LevelDB & SQLite shares salted cred_tag");

  // Check software SSH ID host (`10.99.0.20`): empty encrypted label falls back to host, loopback proxy flagged!
  const softSshIdHost = scanOut.candidates.find((c) => c.host === "10.99.0.20");
  assert.ok(softSshIdHost);
  assert.equal(softSshIdHost.source_name, "10.99.0.20");
  assert.equal(softSshIdHost.authentication, "private_key");
  assert.equal(softSshIdHost.credential_state, "ready");
  assert.equal(softSshIdHost.proxy_url, "socks5://127.0.0.1:1080");
  assert.deepEqual(softSshIdHost.route_warnings, ["loopback_proxy"]);

  // Check hardware Touch ID host (`10.99.0.30`): flagged `hardware_key_unexportable` + `credential_state: "missing"`!
  const hwHost = scanOut.candidates.find((c) => c.host === "10.99.0.30");
  assert.ok(hwHost);
  assert.equal(hwHost.user, "secops");
  assert.equal(hwHost.authentication, "private_key");
  assert.equal(hwHost.credential_state, "missing");
  assert.deepEqual(hwHost.route_warnings, ["hardware_key_unexportable"]);

  // 5. Verify stage-time `extractTermiusLocatorSecret` recovers exact secrets (with trailing `\n` restored on PEM)!
  const stageCache = new Map();
  const bastionStored = snapshotObj.candidates[bastion.handle];
  const extractedKey = await extractTermiusLocatorSecret(
    bastionStored.locator,
    { localKey: localKeyB64 },
    stageCache,
  );
  assert.equal(extractedKey?.type, "keypair");
  assert.ok(extractedKey.private_key.endsWith("\n"));
  assert.equal(extractedKey.passphrase, keyPassphrase);

  const teamStored = snapshotObj.candidates[teamHost.handle];
  const extractedPw = await extractTermiusLocatorSecret(
    teamStored.locator,
    { localKey: localKeyB64 },
    stageCache,
  );
  assert.deepEqual(extractedPw, { type: "password", username: "teamadmin", password: teamSecretPw });

  const softStored = snapshotObj.candidates[softSshIdHost.handle];
  const extractedSshId = await extractTermiusLocatorSecret(
    softStored.locator,
    { localKey: localKeyB64 },
    stageCache,
  );
  assert.equal(extractedSshId?.type, "keypair");
  assert.equal(extractedSshId.public_key, sshIdPubLine);
});
