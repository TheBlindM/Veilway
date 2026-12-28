#!/usr/bin/env node
import { createAuthManager, publicSettings } from "./auth-manager.mjs";
import { runDeviceStdio } from "./stdio.mjs";
import { AssetSelectionError, isTunnelId, listAssets, runTunnel } from "./tunnel.mjs";
import { gatewayFailure } from "./client.mjs";
import { isRuntimeDigest, managedRuntime } from "./runtime-update.mjs";
import { TtySessionError, runTtyAttach, runTtyExec, runTtyRevoke } from "./ssh-tty.mjs";
import { OnboardError, runOnboardScan, runOnboardStage, runOnboardUnlockAttach } from "./onboard.mjs";
import { quotePosix } from "./terminal-launch.mjs";
import { readFile } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";

function applicationArguments(command, [id, ...args]) {
  const listing = command === "assets";
  const usage = listing
    ? "Use assets <application-id> [--q <query>] [--folder <absolute-path>] [--org-name <name>] [--offset <n>] [--limit <1-100>]."
    : "Use tunnel <application-id> [--share <share-id> | --asset <asset-id>].";
  const allowed = listing ? ["--q", "--folder", "--org-name", "--offset", "--limit"] : ["--share", "--asset"];
  if (!isTunnelId(id) || args.length % 2 || (!listing && args.length > 2)) throw new Error(usage);
  const options = {};
  for (let i = 0; i < args.length; i += 2) {
    const flag = args[i], value = args[i + 1];
    const key = flag === "--org-name" ? "org_name" : flag.slice(2);
    if (!allowed.includes(flag) || Object.hasOwn(options, key)) throw new Error(usage);
    if (key === "limit" || key === "offset") {
      if (!/^\d+$/.test(value)) throw new Error(usage);
      options[key] = Number(value);
    } else {
      if (!listing && !isTunnelId(value)) throw new Error(usage);
      options[key] = value;
    }
  }
  return options;
}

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
  } else if (command === "onboard") {
    const sub = args.shift();
    if (sub === "attach-unlock") {
      if (args[0] !== "--unlock-config" || !args[1] || args.length !== 2) {
        throw new OnboardError("USAGE", "Use onboard attach-unlock --unlock-config <path>.");
      }
      await runOnboardUnlockAttach(args[1]);
    } else if (sub === "scan") {
      if (args.some((a) => a !== "--json")) {
        throw new OnboardError("USAGE", "Use veilway onboard scan [--json].");
      }
      const settings = publicSettings(process.env, { mode: "cli" });
      process.stdout.write(JSON.stringify(await runOnboardScan(settings), null, 2) + "\n");
    } else if (sub === "stage") {
      let all = false,
        noWait = false,
        noUnlock = false,
        inputPath,
        inlineJson,
        useStdin = false;
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "--all") all = true;
        else if (a === "--no-wait") noWait = true;
        else if (a === "--no-unlock") noUnlock = true;
        else if (a === "--stdin") useStdin = true;
        else if (a === "--input" && args[i + 1]) inputPath = args[++i];
        else if (a === "--json" && args[i + 1]) inlineJson = args[++i];
        else {
          throw new OnboardError(
            "USAGE",
            "Use veilway onboard stage (--all | --input <file> | --json <json> | --stdin) [--no-wait] [--no-unlock].",
          );
        }
      }
      if (!all && !inputPath && !inlineJson && !useStdin) {
        throw new OnboardError(
          "USAGE",
          "Specify --all, --input <file>, --json <json>, or --stdin for veilway onboard stage.",
        );
      }
      let selectionInput;
      if (!all) {
        const rawText = inputPath
          ? await readFile(inputPath, "utf8")
          : inlineJson
            ? inlineJson
            : await new Promise((resolve, reject) => {
                const chunks = [];
                process.stdin.on("data", (c) => chunks.push(c));
                process.stdin.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
                process.stdin.on("error", reject);
              });
        try {
          selectionInput = JSON.parse(rawText);
        } catch {
          throw new OnboardError("INVALID_JSON", "Stage selection input is not valid JSON.");
        }
      }
      const settings = publicSettings(process.env, { mode: "cli" });
      auth = createAuthManager(settings);
      const outcome = await runOnboardStage(auth, settings, {
        all,
        noWait,
        noUnlock,
        selectionInput,
      });
      process.stdout.write(JSON.stringify(outcome, null, 2) + "\n");
      if (outcome.status === "discarded" || outcome.status === "expired") {
        process.exitCode = 1;
      }
    } else {
      throw new OnboardError(
        "USAGE",
        "Use veilway onboard scan or veilway onboard stage (--all | --input <file> | --json <json> | --stdin) [--no-wait] [--no-unlock].",
      );
    }
  } else {
  const options = ["assets", "tunnel"].includes(command) ? applicationArguments(command, args) : undefined;
  if (!options && (!["connect", "login", "status", "devices", "logout"].includes(command) ||
      args.some((a) => a !== "--force") || (args.length && command !== "login")))
    throw new Error(
      "Use connect, login [--force], status, devices, logout, assets <application-id>, tunnel <application-id> [--share <share-id> | --asset <asset-id>], tty <attach|exec|revoke> --tty-config <path>, or onboard <scan|stage>. Use the launcher for update and rollback.",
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
  else if (command === "assets") {
    process.stdout.write(JSON.stringify(await listAssets(auth, args[0], options)) + "\n");
  } else if (command === "tunnel") {
    await runTunnel(auth, args[0], options.share, options.asset);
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
  if (error instanceof TtySessionError || error instanceof OnboardError) {
    process.stderr.write(error.message + "\n");
    process.exitCode = error.exitCode || 1;
  } else {
    const failure = ["tunnel", "assets", "onboard"].includes(process.argv[2]) ? gatewayFailure(error) : undefined;
    process.stderr.write(
      failure ? failure.message + "\n" :
        error instanceof AssetSelectionError ||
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
