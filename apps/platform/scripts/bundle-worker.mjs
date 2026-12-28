// Produce local Wrangler modules in a new directory without access to a
// developer's Cloudflare profile or a live deployment. Ship no source maps.
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { stageWorker } from "./stage-worker.mjs";
import { workerEntry } from "./worker-entry.mjs";

if (process.argv.length !== 3) throw new Error("usage: node scripts/bundle-worker.mjs NEW_DIRECTORY");
const target = resolve(process.argv[2]);
const scratch = mkdtempSync(join(tmpdir(), "vaultly-worker-"));
try {
  const { wrangler, cwd, env } = stageWorker(scratch, true);
  const out = join(scratch, "bundle");
  execFileSync(wrangler, ["deploy", ...workerEntry(["--blood"]), "--dry-run", "--outdir", out],
    { cwd, env, stdio: "inherit" });
  const files = readdirSync(out);
  const modules = files.filter((f) => /^[a-f0-9]+-worker\.wasm$/.test(f));
  const source = readFileSync(join(out, "blood.js"), "utf8");
  if (modules.length !== 1 || !source.includes(`"./${modules[0]}"`)) throw new Error("Unexpected Worker import");
  const wasm = readFileSync(join(cwd, "target/blood/worker.wasm"));
  if (!wasm.equals(readFileSync(join(out, modules[0])))) throw new Error("Worker WASM changed in packaging");
  if (files.some((name) => !["README.md", "blood.js", "blood.js.map", ...modules].includes(name))) {
    throw new Error("Unexpected bundled Worker dependency");
  }
  mkdirSync(target);
  for (const name of ["blood.js", ...modules]) copyFileSync(join(out, name), join(target, name));
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
