#!/usr/bin/env node
import { createAuthManager, publicSettings } from "./auth-manager.mjs";
import { runDeviceStdio } from "./stdio.mjs";
import { gatewayFailure } from "./client.mjs";
import { setTimeout as delay } from "node:timers/promises";

let auth;
try {
  const args = process.argv.slice(2),
    command = args.shift() || "connect";
  const isId = (value) => /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value);
  if (
    !["connect", "login", "status", "devices", "logout", "tunnel"].includes(command) ||
    (command === "tunnel"
      ? !isId(args[0]) || !(args.length === 1 || (args.length === 3 && args[1] === "--share" && isId(args[2])))
      : args.some((a) => a !== "--force") || (args.length && command !== "login"))
  )
    throw new Error(
      "Use connect, login [--force], status, devices, logout, or tunnel <application-id> [--share <share-id>].",
    );
  if (process.env.VEILWAY_CONNECTION_CONFIG)
    throw new Error(
      "Old installation-code configurations are no longer supported. Copy the public configuration from the console.",
    );
  auth = createAuthManager(publicSettings());
  if (command === "status")
    process.stdout.write(JSON.stringify(await auth.status()) + "\n");
  else if (command === "logout")
    process.stdout.write(JSON.stringify(await auth.logout()) + "\n");
  else if (command === "connect") await runDeviceStdio(auth);
  else if (command === "tunnel") {
    const { runTunnel } = await import("./tunnel.mjs");
    await runTunnel(auth, args[0], args[2]);
  } else if (command === "login") {
    let state = await auth.login({ force: args.includes("--force") });
    if (state.status === "ENROLLMENT_PENDING")
      process.stdout.write(
        `Veilway device login\n${state.browser_opened ? "Browser opened. Sign in if needed, then review this device." : "Could not open a browser automatically. Open the URL below."}\nOpen: ${state.verification_uri_complete}\nPairing code: ${state.user_code}\nOnly approve the request you just started. Waiting for approval…\n`,
      );
    while (state.status === "ENROLLMENT_PENDING") {
      await delay(1000);
      state = await auth.poll();
    }
    process.stdout.write(JSON.stringify(state) + "\n");
    if (state.status !== "ENROLLED") process.exitCode = 1;
  } else process.stdout.write(JSON.stringify(await auth.devices()) + "\n");
} catch (error) {
  // Filesystem/HTTP errors may contain protected paths or remote material.
  const failure = process.argv[2] === "tunnel" ? gatewayFailure(error) : undefined;
  process.stderr.write(
    failure ? failure.message + "\n" :
      error?.message?.startsWith("VEILWAY_") ||
      error?.message?.startsWith("Set VEILWAY_") ||
      error?.message?.startsWith("Use connect") ||
      error?.message?.startsWith("Old installation-code")
      ? error.message + "\n"
      : "Veilway could not complete this action. Check the gateway and run veilway status or veilway login --force.\n",
  );
  process.exitCode = 1;
} finally {
  auth?.close();
}
