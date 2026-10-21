import { execFile } from "node:child_process";
import { promisify } from "node:util";
const execute = promisify(execFile);

// Launch only the trusted gateway's device page. Never invoke a shell with a URL.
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
  } catch {
    return false;
  }
}
