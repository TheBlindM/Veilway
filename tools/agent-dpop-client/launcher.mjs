#!/usr/bin/env node
import { pathToFileURL } from "node:url";
import { gatewayOrigin, isRuntimeDigest, managedRuntime } from "./runtime-update.mjs";

class MaintenanceError extends Error {}

try {
  const origin = gatewayOrigin(process.env.VEILWAY_URL);
  const runtime = managedRuntime(origin);
  const [command, approvedDigest, ...extra] = process.argv.slice(2);
  if (command === "update" || command === "rollback") {
    if (
      extra.length ||
      (command === "update"
        ? approvedDigest !== undefined && !isRuntimeDigest(approvedDigest)
        : approvedDigest !== undefined)
    ) {
      throw new MaintenanceError("Use update [release-digest] or rollback.");
    }
    try {
      const result = command === "update" ? await runtime.update(approvedDigest) : await runtime.rollback();
      process.stdout.write(JSON.stringify(result) + "\n");
    } catch {
      throw new MaintenanceError(command === "update"
        ? "The Agent update could not be installed. Check the release digest, gateway and local npm access."
        : "No previously started Agent release could be restored.");
    }
  } else {
    const { digest, entry } = await runtime.launch();
    process.env.VEILWAY_RUNNING_AGENT_DIGEST = digest;
    try {
      await import(pathToFileURL(entry));
    } catch (launchError) {
      const fallback = await runtime.recoverFailedLaunch(digest).catch(() => undefined);
      if (!fallback) throw launchError;
      process.env.VEILWAY_RUNNING_AGENT_DIGEST = fallback.digest;
      await import(pathToFileURL(fallback.entry));
    }
  }
} catch (error) {
  const message = error instanceof MaintenanceError ? error.message
    : "Veilway Agent could not start. Check the gateway, its certificate and local npm access. If a new release failed to start, run the launcher's rollback command in a terminal.";
  process.stderr.write(message + "\n");
  process.exitCode = 1;
}
