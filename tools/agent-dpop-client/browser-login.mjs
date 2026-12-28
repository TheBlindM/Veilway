import { execFile } from "node:child_process";
import { promisify } from "node:util";
const execute = promisify(execFile);

// Launch only the trusted gateway's device or onboarding page. Never invoke a shell with a URL.
async function launchTrustedUrl(url) {
  let command, args;
  if (process.platform === "darwin") {
    command = "open";
    args = [url.href];
  } else if (process.platform === "linux") {
    command = "xdg-open";
    args = [url.href];
  } else if (process.platform === "win32") {
    command = "powershell.exe";
    args = [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      "$ErrorActionPreference='Stop'; Start-Process -FilePath $env:VEILWAY_PAIRING_URL",
    ];
  } else return false;
  await execute(command, args, {
    windowsHide: true,
    timeout: 3000,
    maxBuffer: 4096,
    env: { ...process.env, VEILWAY_PAIRING_URL: url.href },
  });
  return true;
}

export async function openPairingBrowser(address) {
  if (process.env.VEILWAY_OPEN_BROWSER === "0") return false;
  try {
    const url = new URL(address);
    const loopback = ["localhost", "127.0.0.1", "::1", "[::1]"].includes(
      url.hostname,
    );
    if (
      (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) ||
      url.username ||
      url.password ||
      url.pathname !== "/device" ||
      url.search ||
      !/^#code=[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(url.hash)
    )
      return false;
    return await launchTrustedUrl(url);
  } catch {
    return false;
  }
}

export async function openOnboardingBrowser(address, expectedOrigin) {
  if (process.env.VEILWAY_OPEN_BROWSER === "0") return false;
  try {
    const url = new URL(address);
    const loopback = ["localhost", "127.0.0.1", "::1", "[::1]"].includes(
      url.hostname,
    );
    if (
      (expectedOrigin && url.origin !== expectedOrigin) ||
      (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) ||
      url.username ||
      url.password ||
      url.search ||
      url.hash ||
      !/^\/onboard\/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(url.pathname)
    )
      return false;
    return await launchTrustedUrl(url);
  } catch {
    return false;
  }
}
