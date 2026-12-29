import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { workerChecks } from "./worker-checks.mjs";
import { workerEntry } from "./worker-entry.mjs";

const entry = workerEntry(process.argv.slice(2));
const { PLATFORM_TOKEN: viewer, PLATFORM_ADMIN_TOKEN: admin, ...deployEnv } = process.env;
const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const module = new WebAssembly.Module(readFileSync(new URL("../target/blood/worker.wasm", import.meta.url)));
const checks = workerChecks(module, pkg.version, viewer, admin);

// Secret names bound to the deployed Worker (never values).
function boundSecrets() {
  return execFileSync("wrangler", ["secret", "list", "--format", "json"], {
    env: deployEnv,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
  });
}

const work = mkdtempSync(join(tmpdir(), "vaultly-release-"));
try {
  const secrets = join(work, "secrets.json");
  const output = join(work, "deployment.jsonl");
  const bindings = { PLATFORM_TOKEN: viewer };
  if (checks.adminEnabled) bindings.PLATFORM_ADMIN_TOKEN = admin;
  writeFileSync(secrets, JSON.stringify(bindings), { mode: 0o600 });
  // npm puts the repository's locked Wrangler on PATH for this script.
  execFileSync("wrangler", ["deploy", ...entry, "--secrets-file", secrets], {
    stdio: "inherit",
    env: { ...deployEnv, WRANGLER_OUTPUT_FILE_PATH: output },
  });
  rmSync(secrets);
  // The deploy provisions the D1 database from the binding name on first run.
  // Apply the Drizzle-generated migrations before verifying the new Worker.
  console.log("Applying D1 migrations to " + checks.database + ".");
  execFileSync("wrangler", ["d1", "migrations", "apply", checks.database, "--remote"], {
    env: deployEnv,
    // Non-interactive stdin lets Wrangler confirm the migration itself.
    stdio: ["ignore", "inherit", "inherit"],
  });
  // `wrangler deploy --secrets-file` keeps secrets the file omits, so an admin
  // token removed from the release environment must be deleted explicitly.
  if (!checks.adminEnabled && checks.removeAdmin(boundSecrets())) {
    console.log("Removing the unused PLATFORM_ADMIN_TOKEN binding.");
    // Non-interactive stdin makes Wrangler confirm the deletion itself.
    execFileSync("wrangler", ["secret", "delete", "PLATFORM_ADMIN_TOKEN"], {
      env: deployEnv,
      stdio: ["ignore", "inherit", "inherit"],
    });
  }
  checks.verifyBindings(boundSecrets());
  const { url, verify } = checks.deployment(readFileSync(output, "utf8"));
  console.log("Deployed " + url + ". Checking viewer access.");
  await verify();
  console.log("Verified health, viewer identity, authenticated status, and the D1 vault registry at " + url +
    (checks.adminEnabled ? ". Admin endpoints enabled." : ". Admin endpoints disabled."));
} finally {
  rmSync(work, { recursive: true, force: true });
}
