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
  decryptTabbyVault,
  decryptTShellSecret,
  inspectPrivateKeyText,
  matchKnownHosts,
  parseKnownHostsText,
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
