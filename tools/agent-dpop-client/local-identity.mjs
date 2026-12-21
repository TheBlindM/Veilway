// The identity is shared; runtime JWTs and protocol sessions are not persisted.
import {
  createHash,
  createPrivateKey,
  generateKeyPairSync,
  randomUUID,
  randomBytes,
} from "node:crypto";
import { constants } from "node:fs";
import { open, mkdir, lstat, rename, rmdir, unlink } from "node:fs/promises";
import { join, isAbsolute } from "node:path";
import { homedir } from "node:os";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import net from "node:net";
import { setTimeout as delay } from "node:timers/promises";
const execute = promisify(execFile);
const bad = () => {
  throw new Error(
    "Local device identity is unavailable. Run veilway login --force to register a new identity.",
  );
};

export function defaultStateDirectory() {
  if (process.env.VEILWAY_STATE_DIR) {
    if (!isAbsolute(process.env.VEILWAY_STATE_DIR))
      throw new Error("VEILWAY_STATE_DIR must be an absolute directory.");
    return process.env.VEILWAY_STATE_DIR;
  }
  if (process.platform === "win32")
    return join(
      process.env.LOCALAPPDATA || join(homedir(), "AppData", "Local"),
      "Veilway",
    );
  if (process.platform === "darwin")
    return join(homedir(), "Library", "Application Support", "Veilway");
  const root = process.env.XDG_STATE_HOME;
  return join(
    root && isAbsolute(root) ? root : join(homedir(), ".local", "state"),
    "veilway",
  );
}
export async function windowsAcl(path, create, isDirectory = true) {
  const script = create
    ? `
    $ErrorActionPreference='Stop'; $sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User;
    $acl=if($env:VEILWAY_SECURE_DIRECTORY -eq '1'){[System.IO.Directory]::GetAccessControl($env:VEILWAY_SECURE_PATH)}else{[System.IO.File]::GetAccessControl($env:VEILWAY_SECURE_PATH)};
    $acl.SetAccessRuleProtection($true,$false);
    foreach($rule in @($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))){[void]$acl.RemoveAccessRuleAll($rule)};
    $inheritance=if($env:VEILWAY_SECURE_DIRECTORY -eq '1'){'ContainerInherit, ObjectInherit'}else{'None'};
    $rule=New-Object System.Security.AccessControl.FileSystemAccessRule($sid,'FullControl',$inheritance,'None','Allow');
    $acl.AddAccessRule($rule);$acl.SetOwner($sid);
    if($env:VEILWAY_SECURE_DIRECTORY -eq '1'){[System.IO.Directory]::SetAccessControl($env:VEILWAY_SECURE_PATH,$acl)}else{[System.IO.File]::SetAccessControl($env:VEILWAY_SECURE_PATH,$acl)};
  `
    : `
    $ErrorActionPreference='Stop';$sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value;
    $attrs=[System.IO.File]::GetAttributes($env:VEILWAY_SECURE_PATH);
    if(($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Unsafe identity path'};
    $acl=if($env:VEILWAY_SECURE_DIRECTORY -eq '1'){[System.IO.Directory]::GetAccessControl($env:VEILWAY_SECURE_PATH)}else{[System.IO.File]::GetAccessControl($env:VEILWAY_SECURE_PATH)};
    if($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $sid -or -not $acl.AreAccessRulesProtected){throw 'Unsafe identity directory'};
    foreach($rule in $acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])){if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -ne $sid){throw 'Unsafe identity directory'}};
  `;
  await execute(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", script],
    {
      windowsHide: true,
      timeout: 10000,
      maxBuffer: 65536,
      env: {
        ...process.env,
        VEILWAY_SECURE_PATH: path,
        VEILWAY_SECURE_DIRECTORY: isDirectory ? "1" : "0",
      },
    },
  );
}
export function identityStore(
  origin,
  workspace,
  root = defaultStateDirectory(),
  userId,
) {
  const identity = JSON.stringify(userId ? [origin, "account", userId] : [origin, workspace]);
  const directory = join(
    root,
    createHash("sha256").update(identity).digest("hex"),
  );
  const path = join(directory, "identity.json");
  let ensuring;
  async function ensureImpl() {
    let info = await lstat(directory).catch((e) => {
      if (e.code === "ENOENT") return undefined;
      throw e;
    });
    let created = false;
    if (!info) {
      if (process.platform === "win32") {
        await mkdir(root, { recursive: true, mode: 0o700 });
        const staging = join(root, `.dir-${randomUUID()}`);
        await mkdir(staging, { mode: 0o700 });
        try {
          await windowsAcl(staging, true);
          await rename(staging, directory);
          created = true;
        } catch (e) {
          await rmdir(staging).catch(() => {});
          if (!["EEXIST", "EPERM", "EACCES", "ENOTEMPTY"].includes(e.code))
            throw e;
        }
      } else {
        try {
          await mkdir(directory, { mode: 0o700 });
          created = true;
        } catch (e) {
          if (e.code === "ENOENT") {
            await mkdir(root, { recursive: true, mode: 0o700 });
            try {
              await mkdir(directory, { mode: 0o700 });
              created = true;
            } catch (other) {
              if (other.code !== "EEXIST") throw other;
            }
          } else if (e.code !== "EEXIST") throw e;
        }
      }
      info = await lstat(directory);
    }
    if (!info.isDirectory() || info.isSymbolicLink()) bad();
    if (process.platform === "win32") {
      if (!created) await windowsAcl(directory, false);
    } else if (
      info.mode & 0o077 ||
      (process.getuid && info.uid !== process.getuid())
    )
      bad();
  }
  function ensure() {
    ensuring ??= ensureImpl().finally(() => {
      ensuring = undefined;
    });
    return ensuring;
  }
  async function read() {
    let handle;
    try {
      const link = await lstat(path);
      if (link.isSymbolicLink() || !link.isFile()) bad();
      if (process.platform === "win32") await windowsAcl(path, false, false);
      handle = await open(
        path,
        constants.O_RDONLY | (constants.O_NOFOLLOW || 0),
      );
      const info = await handle.stat();
      if (
        !info.isFile() ||
        info.size > 65536 ||
        (process.platform !== "win32" &&
          (info.mode & 0o077 ||
            (process.getuid && info.uid !== process.getuid())))
      )
        bad();
      const profile = JSON.parse(await handle.readFile("utf8"));
      if (
        profile.version !== 2 ||
        profile.identity !== identity ||
        !["pending", "active", "revoked", "expired"].includes(profile.phase)
      )
        bad();
      createPrivateKey(profile.private_key);
      return profile;
    } catch (e) {
      if (e.code === "ENOENT") return undefined;
      throw e;
    } finally {
      await handle?.close();
    }
  }
  async function write(profile) {
    const temporary = join(directory, `${randomUUID()}.tmp`);
    let handle;
    try {
      handle = await open(temporary, "wx", 0o600);
      if (process.platform === "win32")
        await windowsAcl(temporary, true, false);
      await handle.writeFile(JSON.stringify(profile));
      await handle.sync();
      await handle.close();
      handle = undefined;
      await rename(temporary, path);
      if (process.platform !== "win32") {
        const parent = await open(directory, constants.O_RDONLY);
        try {
          await parent.sync();
        } finally {
          await parent.close();
        }
      }
    } finally {
      await handle?.close();
      await unlink(temporary).catch(() => {});
    }
  }
  async function locked(action) {
    await ensure();
    const digest = createHash("sha256").update(directory).digest();
    const port = 10240 + (digest.readUInt32BE(0) % (65535 - 10240));
    const deadline = Date.now() + 35000;
    while (true) {
      const lock = net.createServer((socket) => socket.destroy());
      try {
        await new Promise((done, reject) => {
          lock.once("error", reject);
          lock.listen({ host: "127.0.0.1", port, exclusive: true }, done);
        });
      } catch (e) {
        if (e.code !== "EADDRINUSE" || Date.now() >= deadline)
          throw new Error(
            "Device identity is busy. Retry after the other process finishes setup.",
          );
        await delay(100);
        continue;
      }
      try {
        return await action({ read, write, directory });
      } finally {
        await new Promise((done) => lock.close(done));
      }
    }
  }
  function fresh() {
    const { privateKey } = generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
    });
    return {
      version: 2,
      identity,
      phase: "pending",
      private_key: privateKey.export({ format: "pem", type: "pkcs8" }),
      registration_id: randomUUID(),
      device_code: `vwd_${randomBytes(32).toString("hex")}`,
    };
  }
  return {
    locked,
    fresh,
    async inspect(action) {
      await ensure();
      return action(directory);
    },
    async snapshot() {
      await ensure();
      return read();
    },
    async clear() {
      return locked(async () => {
        await unlink(path).catch((e) => {
          if (e.code !== "ENOENT") throw e;
        });
      });
    },
  };
}
