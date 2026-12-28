import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { workerEntry } from "./worker-entry.mjs";

const entry = workerEntry(process.argv.slice(2));
const { PLATFORM_TOKEN: viewer, PLATFORM_ADMIN_TOKEN: admin, ...deployEnv } = process.env;
// Same rules as the Worker: visible ASCII and never a published placeholder.
const unusable = value => /[^\x21-\x7e]/.test(value) || /^replace-with-|^change[-_]?me$/i.test(value);
if (!viewer || (admin && viewer === admin) || [viewer, admin].some(value => value && unusable(value))) {
  throw new Error("Set PLATFORM_TOKEN to a random printable bearer token (not an example value). The optional admin token must be distinct.");
}
const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

// Secret names bound to the deployed Worker (never values).
function boundSecrets() {
  const output = execFileSync("wrangler", ["secret", "list", "--format", "json"], {
    env: deployEnv,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
  });
  const start = output.indexOf("[");
  const end = output.lastIndexOf("]");
  if (start < 0 || end < start) throw new Error("Wrangler did not list the Worker's secret names.");
  return new Set(JSON.parse(output.slice(start, end + 1)).map(secret => secret.name));
}

async function verify(base) {
  for (const path of ["/health", "/v1/me", "/v1/status"]) {
    const response = await fetch(base + path, {
      headers: path === "/health" ? {} : { Authorization: "Bearer " + viewer },
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) throw new Error(path + " returned HTTP " + response.status);
    const data = await response.json();
    if (path === "/v1/me" ? data.role !== "viewer" : data.status !== "ok" || data.version !== pkg.version) {
      throw new Error("Unexpected response from " + path);
    }
  }
  // The vault registry is the D1-backed surface: prove the binding and the
  // migrated tables answer before calling the release verified.
  const vaults = await fetch(base + "/v1/vaults", {
    headers: { Authorization: "Bearer " + viewer },
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  });
  if (!vaults.ok) throw new Error("/v1/vaults returned HTTP " + vaults.status);
  const registry = await vaults.json();
  if (!Array.isArray(registry) || registry.some(vault => typeof vault?.name !== "string")) {
    throw new Error("Unexpected response from /v1/vaults");
  }
}

const work = mkdtempSync(join(tmpdir(), "vaultly-release-"));
try {
  const secrets = join(work, "secrets.json");
  const output = join(work, "deployment.jsonl");
  const bindings = { PLATFORM_TOKEN: viewer };
  if (admin) bindings.PLATFORM_ADMIN_TOKEN = admin;
  writeFileSync(secrets, JSON.stringify(bindings), { mode: 0o600 });
  // npm puts the repository's locked Wrangler on PATH for this script.
  execFileSync("wrangler", ["deploy", ...entry, "--secrets-file", secrets], {
    stdio: "inherit",
    env: { ...deployEnv, WRANGLER_OUTPUT_FILE_PATH: output },
  });
  rmSync(secrets);
  // The deploy provisions the D1 database from the binding name on first run.
  // Apply the Drizzle-generated migrations before verifying the new Worker.
  console.log("Applying D1 migrations to vaultly-platform.");
  execFileSync("wrangler", ["d1", "migrations", "apply", "vaultly-platform", "--remote"], {
    env: deployEnv,
    // Non-interactive stdin lets Wrangler confirm the migration itself.
    stdio: ["ignore", "inherit", "inherit"],
  });
  // `wrangler deploy --secrets-file` keeps secrets the file omits, so an admin
  // token removed from the release environment must be deleted explicitly.
  if (!admin && boundSecrets().has("PLATFORM_ADMIN_TOKEN")) {
    console.log("PLATFORM_ADMIN_TOKEN is unset: deleting the admin token still bound to the Worker.");
    // Non-interactive stdin makes Wrangler confirm the deletion itself.
    execFileSync("wrangler", ["secret", "delete", "PLATFORM_ADMIN_TOKEN"], {
      env: deployEnv,
      stdio: ["ignore", "inherit", "inherit"],
    });
  }
  const bound = boundSecrets();
  if (!bound.has("PLATFORM_TOKEN")) throw new Error("PLATFORM_TOKEN is not bound to the deployed Worker.");
  if (bound.has("PLATFORM_ADMIN_TOKEN") !== Boolean(admin)) {
    throw new Error(admin
      ? "PLATFORM_ADMIN_TOKEN is not bound to the deployed Worker."
      : "PLATFORM_ADMIN_TOKEN is still bound to the Worker; admin access was not revoked.");
  }
  const entries = readFileSync(output, "utf8").trim().split("\n").map(line => JSON.parse(line));
  const deployed = entries.findLast(item => item.type === "deploy" && item.worker_name === "vaultly-platform");
  const url = deployed?.targets.find(target => /^https:\/\/vaultly-platform\.[a-z0-9-]+\.workers\.dev$/.test(target));
  if (!url) throw new Error("Wrangler finished without reporting the Platform workers.dev hostname.");
  console.log("Deployed " + url + ". Checking viewer access.");
  for (let attempt = 1; ; attempt++) {
    try {
      await verify(url);
      break;
    } catch (error) {
      if (attempt === 6) throw error;
      await delay(3000);
    }
  }
  console.log("Verified health, viewer identity, authenticated status, and the D1 vault registry at " + url +
    (admin ? "; admin endpoints enabled." : "; admin endpoints disabled."));
} finally {
  rmSync(work, { recursive: true, force: true });
}
