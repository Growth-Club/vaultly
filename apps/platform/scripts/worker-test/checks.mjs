// Exercise the bundled module with simulated responses, without invoking Wrangler.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { bridge } from "../../../../packages/wasm/bridge.mjs";
import { workerChecks } from "../worker-checks.mjs";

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

const { version } = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8"));
const base = "https://vaultly-platform.simulated.workers.dev";
const report = JSON.stringify({ type: "deploy", worker_name: "vaultly-platform", targets: [base] });
const viewer = "simulated-viewer";
const admin = "simulated-admin";
for (const invalid of [undefined, "", "not printable", "replace-with-a-value", "CHANGEME"]) {
  assert.throws(() => workerChecks(module, version, invalid, admin), /PLATFORM_TOKEN/);
}
for (const invalid of [viewer, "change-me", "with space"]) {
  assert.throws(() => workerChecks(module, version, viewer, invalid), /PLATFORM_TOKEN/);
}
assert.throws(() => workerChecks(module, "wrong", viewer), /version/);

const ok = { status: "ok", version };
const expected = new Map([
  ["/health", ok],
  ["/v1/me", { role: "viewer" }],
  ["/v1/status", ok],
  ["/v1/vaults", [{ name: "sample" }]],
]);
for (const optional of [undefined, "", admin]) {
  const visited = [];
  const checks = workerChecks(module, version, viewer, optional);
  assert.equal(checks.database, "vaultly-platform");
  assert.equal(checks.adminEnabled, Boolean(optional));
  const names = JSON.stringify([{ name: "PLATFORM_TOKEN" }]);
  const both = JSON.stringify([{ name: "PLATFORM_TOKEN" }, { name: "PLATFORM_ADMIN_TOKEN" }]);
  assert.equal(checks.removeAdmin(names), false);
  assert.equal(checks.removeAdmin("Wrangler\n" + both + "\n"), !optional);
  assert.doesNotThrow(() => checks.verifyBindings(optional ? both : names));
  assert.throws(() => checks.verifyBindings(optional ? names : both), /PLATFORM_ADMIN_TOKEN/);
  assert.throws(() => checks.verifyBindings("[]"), /PLATFORM_TOKEN/);
  assert.throws(() => checks.removeAdmin("[{}]"), /secret names/);
  assert.throws(() => checks.deployment(report + "\n" + report.replace(base, "https://example.invalid")), /hostname/);
  const deployment = checks.deployment(report);
  assert.equal(deployment.url, base);
  await deployment.verify(async (url, options) => {
    assert.equal(url.origin, base);
    assert.equal(options.redirect, "error");
    assert.equal(Boolean(options.headers.Authorization), url.pathname !== "/health");
    visited.push(url.pathname);
    return Response.json(expected.get(url.pathname));
  }, async () => assert.fail("No retries expected"));
  assert.deepEqual(visited, [...expected.keys()]);
}

const { verify } = workerChecks(module, version, viewer).deployment(report);
const responseAt = (path, reply) => verify(async url =>
  url.pathname === path ? reply.clone() : Response.json(expected.get(url.pathname)), async () => {});
let attempts = 0;
const pauses = [];
await assert.rejects(verify(async () => {
  attempts++;
  return new Response(null, { status: 503 });
}, async ms => pauses.push(ms)), /HTTP 503/);
assert.equal(attempts, 6);
assert.deepEqual(pauses, [3000, 3000, 3000, 3000, 3000]);
// The registry response can be larger than the Worker's request limit.
// A malformed final item must still fail verification.
const registry = Array.from({ length: 1500 }, (_, id) => ({ name: "example-" + id, teamId: "self-hosted", id }));
assert.ok(JSON.stringify(registry).length > 65536);
await responseAt("/v1/vaults", Response.json(registry));
for (const [path, reply] of [
  ["/health", Response.json({ status: "ok", version: "wrong" })],
  ["/v1/me", Response.json({ role: "admin" })],
  ["/v1/status", Response.json({ status: "down", version })],
  ["/v1/vaults", Response.json({})],
  ["/v1/vaults", Response.json([...registry, { name: null }])],
  ["/v1/vaults", new Response("invalid JSON")],
  ["/v1/vaults", new Response(null, { status: 503 })],
]) {
  const message = reply.ok ? "Unexpected response from " + path : path + " returned HTTP 503";
  await assert.rejects(responseAt(path, reply), { message });
}
console.log("Verified Blood release checks against simulated Worker responses.");
