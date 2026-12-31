// Exercise the shared bridge with the bundled module, without invoking Wrangler.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { bridge } from "../../../../packages/wasm/bridge.mjs";

const module = new WebAssembly.Module(readFileSync(process.argv[2]));
// The website supplies exports through a loader. A failed constructor or
// an invalid output must not poison the next call through the shared bridge.
let loads = 0;
const binding = bridge(() => {
  if (++loads === 1) return { __wasm_call_ctors() { throw new Error("initialization failed"); } };
  return new WebAssembly.Instance(module).exports;
});
assert.throws(() => binding.json("settings"), /initialization failed/);
assert.equal(binding.json("settings").auditName, "platform");
assert.throws(() => binding.call("settings", [], 1), /Invalid WebAssembly response/);
assert.equal(binding.json("settings").auditName, "platform");
assert.equal(loads, 3);
console.log("Verified the WebAssembly bridge with the Worker module.");
