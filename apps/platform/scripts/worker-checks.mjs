import { setTimeout as delay } from "node:timers/promises";
import { bridge } from "../../../packages/wasm/bridge.mjs";

// Bind the verified Worker module to the release host's HTTP client. Blood
// checks the bindings and owns the list of probes and their response shapes.
export function workerChecks(module, version, viewer, admin) {
  const wasm = bridge(module);
  const plan = wasm.json("release_plan", viewer ?? "", admin ?? "");
  if (!plan) {
    throw new Error("Set PLATFORM_TOKEN to a random printable bearer token. The optional admin token must be distinct. Example values are refused.");
  }
  if (plan.version !== version) throw new Error("The Worker version differs from package.json.");

  function bindings(report, finalCheck) {
    const check = wasm.json("release_bindings", report, Number(plan.adminEnabled), Number(finalCheck));
    if (check.problem) throw new Error(check.problem);
    return check.removeAdmin;
  }

  async function probe(base, request) {
    for (const { path, viewer: authenticated } of plan.probes) {
      const target = new URL(path, base);
      if (target.origin !== base) throw new Error("Unexpected Worker probe origin.");
      const response = await request(target, {
        headers: authenticated ? { Authorization: "Bearer " + viewer } : {},
        redirect: "error",
        signal: AbortSignal.timeout(plan.timeoutMs),
      });
      if (!response.ok) throw new Error(path + " returned HTTP " + response.status);
      const bytes = new Uint8Array(await response.arrayBuffer());
      try {
        if (wasm.call("probe_ok", [path, bytes]) !== 1) throw new Error("Unexpected response from " + path);
      } finally {
        bytes.fill(0);
      }
    }
  }

  function deployment(report) {
    const url = wasm.json("release_origin", report);
    if (!url) throw new Error("Wrangler finished without reporting the Platform workers.dev hostname.");
    // Keep the viewer-bound HTTP client tied to the origin selected by Blood.
    async function verify(request = fetch, pause = delay) {
      for (let attempt = 1; ; attempt++) {
        try {
          await probe(url, request);
          return;
        } catch (error) {
          if (attempt >= plan.attempts) throw error;
          await pause(plan.retryMs);
        }
      }
    }
    return { url, verify };
  }

  return {
    database: plan.database,
    adminEnabled: plan.adminEnabled,
    removeAdmin: report => bindings(report, false),
    verifyBindings: report => bindings(report, true),
    deployment,
  };
}
