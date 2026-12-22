#!/usr/bin/env node
import { createAuthManager, publicSettings } from "./auth-manager.mjs";
import { runDeviceStdio } from "./stdio.mjs";
import { gatewayFailure } from "./client.mjs";
import { isRuntimeDigest, managedRuntime } from "./runtime-update.mjs";
import { TtySessionError, runTtyAttach, runTtyExec, runTtyRevoke } from "./ssh-tty.mjs";
import { quotePosix } from "./terminal-launch.mjs";
import { setTimeout as delay } from "node:timers/promises";

function parseTtyArguments(args) {
  const [subcommand, flag, configPath, ...rest] = args;
  if (!["attach", "exec", "revoke"].includes(subcommand) || flag !== "--tty-config" || !configPath) {
    throw new Error(
      "Use tty attach --tty-config <path>, tty exec --tty-config <path> -- <command>, or tty revoke --tty-config <path>.",
    );
  }
  if (subcommand === "attach" || subcommand === "revoke") {
    if (rest.length) {
      throw new Error(
        `Use tty ${subcommand} --tty-config <path> without extra arguments.`,
      );
    }
    return { subcommand, configPath };
  }
  const tokens = rest[0] === "--" ? rest.slice(1) : rest;
  if (!tokens.length) {
    throw new Error("Use tty exec --tty-config <path> -- <command>.");
  }
  const commandText =
    tokens.length === 1
      ? tokens[0]
      : tokens
          .map((token) => (/^[A-Za-z0-9_./:@=+-]+$/.test(token) ? token : quotePosix(token)))
          .join(" ");
  return { subcommand, configPath, commandText };
}

let auth;
try {
  const args = process.argv.slice(2),
    command = args.shift() || "connect";
  const isId = (value) => /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value);
  if (command === "tty") {
    const parsed = parseTtyArguments(args);
    if (parsed.subcommand === "attach") {
      await runTtyAttach(parsed.configPath);
    } else if (parsed.subcommand === "revoke") {
      process.stdout.write(JSON.stringify(await runTtyRevoke(parsed.configPath)) + "\n");
    } else {
      const { exitCode } = await runTtyExec(parsed.configPath, parsed.commandText);
      process.exitCode = exitCode;
    }
  } else {
  if (
    !["connect", "login", "status", "devices", "logout", "tunnel"].includes(command) ||
    (command === "tunnel"
      ? !isId(args[0]) || !(args.length === 1 || (args.length === 3 && args[1] === "--share" && isId(args[2])))
      : args.some((a) => a !== "--force") || (args.length && command !== "login"))
  )
    throw new Error(
      "Use connect, login [--force], status, devices, logout, tunnel <application-id> [--share <share-id>], or tty <attach|exec|revoke> --tty-config <path>. Use the launcher for update and rollback.",
    );
  if (process.env.VEILWAY_CONNECTION_CONFIG)
    throw new Error(
      "Old installation-code configurations are no longer supported. Copy the public configuration from the console.",
    );
  const settings = publicSettings(process.env, { mode: command === "connect" ? "mcp" : "cli" });
  const digest = process.env.VEILWAY_RUNNING_AGENT_DIGEST;
  const updates = isRuntimeDigest(digest) ? managedRuntime(settings.origin, digest) : undefined;
  auth = createAuthManager(settings);
  if (command === "status") {
    const status = await auth.status();
    const update = await updates?.check().catch(() => undefined);
    process.stdout.write(JSON.stringify({ ...status, ...(update && { update }) }) + "\n");
  } else if (command === "logout")
    process.stdout.write(JSON.stringify(await auth.logout()) + "\n");
  else if (command === "connect") await runDeviceStdio(auth, updates);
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
  }
} catch (error) {
  // Filesystem/HTTP errors may contain protected paths or remote material.
  if (error instanceof TtySessionError) {
    process.stderr.write(error.message + "\n");
    process.exitCode = error.exitCode || 1;
  } else {
    const failure = process.argv[2] === "tunnel" ? gatewayFailure(error) : undefined;
    process.stderr.write(
      failure ? failure.message + "\n" :
        error?.message?.startsWith("VEILWAY_") ||
        error?.message?.startsWith("Set VEILWAY_") ||
        error?.message?.startsWith("Use ") ||
        error?.message?.startsWith("Old installation-code")
        ? error.message + "\n"
        : "Veilway could not complete this action. Check the gateway and run veilway status or veilway login --force.\n",
    );
    process.exitCode = 1;
  }
} finally {
  auth?.close();
}
