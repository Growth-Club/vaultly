// Keep Wrangler's local workspace independent of developer logins, .env and
// .dev.vars files. This helper is only for local tests and offline packaging.
import { cpSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { bloodEntry } from "./worker-entry.mjs";

export function stageWorker(scratch, blood) {
  const root = resolve(fileURLToPath(import.meta.url), "../..");
  const wrangler = join(root, "node_modules/.bin/wrangler");
  const cwd = join(scratch, "apps/platform");
  const config = JSON.parse(readFileSync(join(root, "wrangler.jsonc"), "utf8"));
  const files = ["package.json", "../../packages/db/migrations"];
  if (blood) {
    if (config.main !== bloodEntry) throw new Error("The Wrangler entry differs from the Blood build");
    files.push(config.main, "target/blood/worker.wasm", "../../packages/wasm/bridge.mjs");
  } else {
    // Only the disposable parity project contains these archived sources.
    config.main = "cloudflare/worker.ts";
    files.push(config.main, "cloudflare/registry.ts");
  }
  for (const file of files) cpSync(join(root, file), join(cwd, file), { recursive: true });
  writeFileSync(join(cwd, "wrangler.jsonc"), JSON.stringify(config));
  writeFileSync(join(scratch, "cf.json"), "{}");
  const env = {
    PATH: process.env.PATH, HOME: scratch, XDG_CONFIG_HOME: scratch, CI: "true",
    WRANGLER_SEND_METRICS: "false", WRANGLER_SEND_ERROR_REPORTS: "false",
    WRANGLER_LOG_PATH: join(scratch, "logs"), CLOUDFLARE_CF_FETCH_PATH: join(scratch, "cf.json"),
  };
  return { wrangler, cwd, env };
}
