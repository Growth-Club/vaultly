import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const { PLATFORM_TOKEN: viewer, PLATFORM_ADMIN_TOKEN: admin, ...deployEnv } = process.env;
if (!viewer || (admin && viewer === admin) || [viewer, admin].some(value => value && /[^\x21-\x7e]/.test(value))) {
  throw new Error("Set PLATFORM_TOKEN to a printable bearer token. The optional admin token must be distinct.");
}
const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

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
}

const work = mkdtempSync(join(tmpdir(), "vaultly-release-"));
try {
  const secrets = join(work, "secrets.json");
  const output = join(work, "deployment.jsonl");
  const bindings = { PLATFORM_TOKEN: viewer };
  if (admin) bindings.PLATFORM_ADMIN_TOKEN = admin;
  writeFileSync(secrets, JSON.stringify(bindings), { mode: 0o600 });
  // npm puts the repository's locked Wrangler on PATH for this script.
  execFileSync("wrangler", ["deploy", "--secrets-file", secrets], {
    stdio: "inherit",
    env: { ...deployEnv, WRANGLER_OUTPUT_FILE_PATH: output },
  });
  rmSync(secrets);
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
  console.log("Verified health, viewer identity, and authenticated status at " + url);
} finally {
  rmSync(work, { recursive: true, force: true });
}
