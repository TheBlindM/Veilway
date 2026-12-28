import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { diagnosticId } from "./client.mjs";
const execute = promisify(execFile);

// Launch only the trusted gateway's device, SSH verification or onboarding page. Never invoke a shell with a URL.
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

function isGateway(url) {
  const loopback = ["localhost", "127.0.0.1", "::1", "[::1]"].includes(url.hostname);
  return !url.username && !url.password &&
    (url.protocol === "https:" || (url.protocol === "http:" && loopback));
}

// Callers select a fixed page. Never pass a server-provided SSH URL to the OS.
async function openGatewayPage(address, page, fragment) {
  if (process.env.VEILWAY_OPEN_BROWSER === "0") return false;
  try {
    const url = new URL(address);
    if (
      !isGateway(url) ||
      url.pathname !== page ||
      url.search ||
      !fragment.test(url.hash)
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
    if (
      (expectedOrigin && url.origin !== expectedOrigin) ||
      !isGateway(url) ||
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

export function openPairingBrowser(address) {
  return openGatewayPage(address, "/device", /^#code=[A-Z0-9]{4}-[A-Z0-9]{4}$/);
}

let nextSshBrowserAt = 0;

export function notifySshVerification(publicOrigin, connectionId) {
  if (!diagnosticId(connectionId) || !URL.canParse(publicOrigin)) return;
  const url = new URL(publicOrigin);
  if (!isGateway(url) || url.origin !== publicOrigin) return;
  url.pathname = "/ssh-verification";
  url.hash = `connection=${connectionId}`;
  process.stderr.write(`Veilway: SSH sign-in may require your input. Review the connection in your browser at ${url.href}\n`);
  // The upgrade precedes local SSH authentication. A loopback connection alone
  // must not open an unlimited number of tabs, even if auto-open is enabled.
  if (process.env.VEILWAY_OPEN_BROWSER === "1" && performance.now() >= nextSshBrowserAt) {
    nextSshBrowserAt = performance.now() + 10000;
    void openGatewayPage(url, "/ssh-verification", /^#connection=[a-f0-9-]{36}$/i);
  }
}
