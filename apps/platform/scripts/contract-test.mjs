// One list of HTTP cases for every implementation of the Platform API. Each run
// starts its own throwaway instance on the loopback interface, with random
// tokens and empty storage, and removes it again.
//
//   node scripts/contract-test.mjs binary [path]     the native service
//   node scripts/contract-test.mjs image [tag]       the container image
//   node scripts/contract-test.mjs worker            the Blood Worker with local D1
//   node scripts/contract-test.mjs worker typescript the archived Worker in the comparison project
//   node scripts/contract-test.mjs worker typescript-to-blood    upgrade on the same storage
//   node scripts/contract-test.mjs worker blood-to-typescript    rollback on the same storage
//
// --json prints a summary with timings instead of text.
import { execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { stageWorker } from "./stage-worker.mjs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as wait } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const root = resolve(fileURLToPath(import.meta.url), "../..");
const args = process.argv.slice(2).filter((arg) => arg !== "--json");
const json = process.argv.includes("--json");
const [kind, what] = args;

const viewer = randomBytes(24).toString("hex");
const admin = randomBytes(24).toString("hex");
const scratch = mkdtempSync(join(tmpdir(), "vaultly-platform-contract-"));
const { version } = JSON.parse(await import("node:fs/promises").then((fs) => fs.readFile(join(root, "package.json"), "utf8")));

// Every name that may appear in an answer. Anything else is a new kind of data
// and needs a decision, not a passing test.
const allowedFields = new Set([
  "status", "version", "persistence", "user", "plan", "role", // service and caller
  "id", "ts", "label", // audit events
  "recorded", "known", // how many sent receipts were new
  "vault", "name", "teamId", "createdAt", "updatedAt", // vault names
]);
const securityHeaders = {
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
};

let checks = 0;
const timings = {};
function check(condition, message) {
  checks += 1;
  if (!condition) throw new Error(message);
}

// Keep the data directory across restarts and use a fresh origin for each
// process. Node's fetch pool can reuse a socket from the previous server
// before the close notification arrives.
const usedPorts = new Set();
async function freePort() {
  const probe = createServer().listen(0, "127.0.0.1");
  await new Promise((ready) => probe.once("listening", ready));
  const { port } = probe.address();
  await new Promise((closed) => probe.close(closed));
  if (usedPorts.has(port)) return freePort();
  usedPorts.add(port);
  return port;
}

function serve(command, commandArgs, env, cwd = root) {
  const child = spawn(command, commandArgs, { cwd, env, stdio: ["ignore", "pipe", "pipe"] });
  let output = "";
  for (const stream of [child.stdout, child.stderr]) stream.on("data", (data) => (output += data));
  const exited = new Promise((done) => child.once("exit", done));
  return {
    output: () => output,
    running: () => child.exitCode === null && child.signalCode === null,
    stop: async () => {
      child.kill("SIGTERM");
      await Promise.race([exited, wait(10_000, undefined, { ref: false }).then(() => child.kill("SIGKILL"))]);
      await exited;
    },
  };
}

// How to start each implementation twice on the same storage.
const implementations = {
  async binary() {
    const binary = resolve(what ?? join(root, "target/blood/vaultly-platform"));
    if (!existsSync(binary)) {
      const hint = what ? "Check the supplied binary path." : "Run npm run build:native in apps/platform first.";
      throw new Error(`${binary} does not exist. ${hint}`);
    }
    const start = async () => {
      const port = await freePort();
      const env = {
        PATH: process.env.PATH, PLATFORM_TOKEN: viewer, PLATFORM_ADMIN_TOKEN: admin,
        PLATFORM_PORT: String(port), PLATFORM_DATA_DIR: join(scratch, "data"),
      };
      return { base: `http://127.0.0.1:${port}`, ...serve(binary, [], env) };
    };
    return { vaults: false, start };
  },
  async image() {
    const name = `vaultly-platform-contract-${process.pid}`;
    const docker = (...command) => run("docker", command);
    return {
      vaults: false,
      start: async () => {
        await docker("run", "-d", "--name", name, "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL",
          "--security-opt", "no-new-privileges:true", "-v", `${name}:/data`, "-p", "127.0.0.1::8080",
          "-e", `PLATFORM_TOKEN=${viewer}`, "-e", `PLATFORM_ADMIN_TOKEN=${admin}`, what ?? "vaultly-platform:ci");
        const { stdout } = await docker("port", name, "8080/tcp");
        return {
          base: `http://${stdout.split("\n")[0].trim()}`,
          output: () => "see docker logs",
          running: () => true,
          stop: async () => void (await docker("rm", "-f", name)),
        };
      },
      cleanup: async () => void (await docker("volume", "rm", "-f", name)),
    };
  },
  async worker() {
    const variant = what ?? "blood";
    if (args.length > 2 || !["typescript", "blood", "typescript-to-blood", "blood-to-typescript"].includes(variant)) {
      throw new Error("usage: contract-test.mjs worker [typescript|blood|typescript-to-blood|blood-to-typescript]");
    }
    const [initial, next = initial] = variant.split("-to-");
    const state = join(scratch, "state");
    const first = stageWorker(scratch, initial === "blood");
    // The second project gets a separate bundle and configuration. Both
    // processes use the same D1 and Durable Object files, migrated only once.
    const second = initial === next ? first : stageWorker(join(scratch, "restart"), next === "blood");
    await run(first.wrangler, ["d1", "migrations", "apply", "vaultly-platform", "--local", "--persist-to", state],
      { cwd: first.cwd, env: first.env });
    const start = async ({ wrangler, cwd, env }) => {
      const port = await freePort();
      const options = ["dev", "--local", "--ip", "127.0.0.1", "--port", String(port), "--inspector-port", String(await freePort()),
        "--persist-to", state, "--var", `PLATFORM_TOKEN:${viewer}`, "--var", `PLATFORM_ADMIN_TOKEN:${admin}`,
        "--show-interactive-dev-session=false"];
      return { base: `http://127.0.0.1:${port}`, ...serve(wrangler, options, env, cwd) };
    };
    // What the Worker wrote to D1, read from the file after it has stopped.
    const mirrored = async () => {
      const { DatabaseSync } = await import("node:sqlite");
      const files = readdirSync(state, { recursive: true }).filter((file) => /D1DatabaseObject.[0-9a-f]+\.sqlite$/.test(file));
      check(files.length === 1, `D1 files: ${files}`);
      return new DatabaseSync(join(state, files[0])).prepare("SELECT event_id AS id, ts, label FROM audit_events ORDER BY event_id").all();
    };
    return { vaults: true, mirrored, start: () => start(first), restart: () => start(second) };
  },
};

function fieldsOf(value, found = new Set()) {
  if (Array.isArray(value)) for (const item of value) fieldsOf(item, found);
  else if (value && typeof value === "object") {
    for (const [name, inner] of Object.entries(value)) fieldsOf(inner, found.add(name));
  }
  return found;
}

function client(base) {
  return async function call(path, { token, authorization, method = "GET", body, label } = {}) {
    const headers = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    if (authorization !== undefined) headers.Authorization = authorization;
    if (label !== undefined) body = JSON.stringify({ label });
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const started = performance.now();
    let response, text;
    try {
      response = await fetch(base + path, { method, headers, body });
      text = await response.text();
    } catch (error) {
      const code = error.cause?.code ?? "incomplete response";
      throw new Error(`${method} ${path}, request #${checks} (${body?.length ?? 0} characters): ${code}`);
    }
    (timings[`${method} ${path.split("?")[0]}`] ??= []).push(performance.now() - started);
    const where = `${method} ${path}`;
    for (const [name, expected] of Object.entries(securityHeaders)) {
      check(response.headers.get(name) === expected, `${where}: ${name} is ${response.headers.get(name)}`);
    }
    check(!text.includes(viewer) && !text.includes(admin), `${where}: the answer contains a token`);
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      data = undefined;
    }
    const unknown = [...fieldsOf(data)].filter((name) => !allowedFields.has(name));
    check(unknown.length === 0, `${where}: unexpected fields ${unknown}`);
    return {
      status: response.status, text, data, headers: response.headers,
      is(status, expectedText) {
        check(response.status === status, `${where}: ${response.status}, expected ${status} (${text.slice(0, 200)})`);
        if (expectedText !== undefined) check(text === expectedText, `${where}: "${text}", expected "${expectedText}"`);
        return this;
      },
    };
  };
}

async function contract(call, vaults) {
  // Service and methods.
  const health = (await call("/health")).is(200);
  check(health.data.status === "ok" && health.data.version === version, `health: ${health.text}`);
  (await call("/health", { method: "HEAD" })).is(200, "");
  for (const [path, method, allow] of [["/health", "POST", "GET,HEAD"], ["/v1/admin/record", "GET", "POST"]]) {
    const refused = (await call(path, { method, token: admin })).is(405);
    check(refused.headers.get("allow")?.replaceAll(" ", "") === allow, `${method} ${path}: Allow ${refused.headers.get("allow")}`);
  }
  (await call("/nope", { token: viewer })).is(404);

  // Who may do what.
  for (const authorization of [undefined, "", "Bearer", "Bearer ", "Bearer wrong", `Basic ${btoa(viewer)}`, viewer]) {
    for (const path of ["/v1/me", "/v1/status", "/v1/admin/events", "/v1/admin/events?limit=x"]) {
      const refused = (await call(path, { authorization })).is(401, "Unauthorized");
      check(refused.headers.get("www-authenticate") === "Bearer", `${path}: no Bearer challenge`);
    }
  }
  for (const [token, role] of [[viewer, "viewer"], [admin, "admin"]]) {
    const me = (await call("/v1/me", { token })).is(200);
    check(JSON.stringify(me.data) === JSON.stringify({ user: "self-hosted", plan: "community", role }), `me: ${me.text}`);
    (await call("/v1/me", { authorization: `bearer ${token}` })).is(200);
  }
  (await call("/v1/admin/events", { token: viewer })).is(403, "Admin access required");
  (await call("/v1/admin/events?limit=x", { token: viewer })).is(403, "Admin access required");
  (await call("/v1/admin/record", { token: viewer, method: "POST", label: "viewer" })).is(403, "Admin access required");

  // Audit events: what is accepted, how it is stored and paged.
  const status = async () => (await call("/v1/status", { token: viewer })).is(200).data;
  check((await status()).persistence === false, "a new instance has no events");
  const record = (options) => call("/v1/admin/record", { token: admin, method: "POST", ...options });
  for (const body of ["", "{not json", "{}", '{"label":""}', '{"label":42}', '{"label":null}']) (await record({ body })).is(400);
  for (const label of ["two\nlines", "é".repeat(129)]) (await record({ label })).is(400, "invalid label");
  (await record({ label: "a".repeat(65536) })).is(413, "request body too large");
  const before = Math.floor(Date.now() / 1000);
  for (const label of ["first", "é".repeat(128)]) (await record({ label })).is(201, "recorded");
  const burst = await Promise.all(Array.from({ length: 20 }, (_, index) => record({ label: `burst-${index}` })));
  for (const answer of burst) answer.is(201);
  check((await status()).persistence === true, "events are reported as stored");
  const events = async (query) => (await call(`/v1/admin/events?${query}`, { token: admin })).is(200).data;
  const all = await events("limit=1000");
  check(all.length === 22 && all[0].label === "first", `events: ${all.length}`);
  check(all.every((event, index) => index === 0 || event.id > all[index - 1].id), "ids grow");
  check(all.every((event) => event.ts >= before - 1 && event.ts <= Date.now() / 1000 + 1), "times are in seconds");
  check(JSON.stringify(await events(`after=${all[19].id}&limit=5`)) === JSON.stringify(all.slice(20)), "after");
  check((await events(`after=${all[21].id}`)).length === 0, "nothing after the last event");
  check(JSON.stringify(await events("offset=1&limit=2")) === JSON.stringify(all.slice(1, 3)), "offset");
  check((await events("limit=0")).length === 1, "limit is at least 1");
  for (const query of ["limit=-1", "limit=", "limit=1&limit=2", "offset=1&after=1", "offset=1000001", "after=9007199254740992"]) {
    (await call(`/v1/admin/events?${query}`, { token: admin })).is(400, "Invalid pagination");
  }

  // Receipts from a CLI: a fixed set of fields, and each id once.
  const receipt = (id, more = {}) => ({ id, ts: 1_700_000_000, label: "owner: deploy site in cf-example: succeeded", ...more });
  const send = (body, token = admin) => call("/v1/admin/receipts", { token, method: "POST", body: typeof body === "string" ? body : JSON.stringify(body) });
  (await send({ events: [receipt("op_00000001")] }, viewer)).is(403, "Admin access required");
  (await send({ events: [receipt("op_00000001")] }, "wrong")).is(401, "Unauthorized");
  (await call("/v1/admin/receipts", { token: admin })).is(405);
  for (const body of ["", "{not json"]) (await send(body)).is(400, "invalid JSON body");
  (await send(`"${"a".repeat(65536)}"`)).is(413, "request body too large");
  for (const event of [
    {}, null, "op_00000001", receipt("short"), receipt("a".repeat(65)), receipt("op 0000001"), receipt("op_0000001\n"), receipt(12345678),
    receipt("op_00000001", { ts: -1 }), receipt("op_00000001", { ts: 1.5 }), receipt("op_00000001", { ts: "1" }), receipt("op_00000001", { ts: 2 ** 53 }),
    receipt("op_00000001", { label: "" }), receipt("op_00000001", { label: "two\nlines" }), receipt("op_00000001", { label: "é".repeat(129) }),
    receipt("op_00000001", { value: "x" }), { id: "op_00000001", ts: 1 },
  ]) (await send({ events: [receipt("op_00000009"), event] })).is(400, "invalid events");
  const many = (count) => ({ events: Array.from({ length: count }, (_, index) => receipt(`op_many_${1000 + index}`)) });
  for (const body of [{}, [], { events: [] }, { events: {} }, { events: [receipt("op_00000001")], value: "x" }, many(101)]) (await send(body)).is(400, "invalid events");
  check((await events("limit=1000")).length === 22, "a refused receipt leaves nothing behind");
  const counts = async (body) => JSON.stringify((await send(body)).is(200).data);
  check((await counts(many(100))) === '{"recorded":100,"known":0}', "a full request of receipts");
  check((await counts(many(100))) === '{"recorded":0,"known":100}', "the same receipts again");
  check((await counts({ events: [receipt("op_many_1099"), receipt("op_00000001"), receipt("op_00000001")] })) === '{"recorded":1,"known":2}', "one new receipt");
  const race = await Promise.all(Array.from({ length: 5 }, () => send({ events: [receipt("op_00000002")] })));
  check(race.reduce((sum, answer) => sum + answer.is(200).data.recorded, 0) === 1, "a receipt sent five times at once is recorded once");
  const received = await events(`after=${all[21].id}&limit=1000`);
  check(received.length === 102 && received.every((event) => event.ts === 1_700_000_000), `receipts: ${received.length}`);
  const snapshot = { events: [...all, ...received] };

  // Vault names exist only where there is a D1 database.
  const register = (name, token = admin) => call("/v1/admin/vaults", { token, method: "PUT", body: JSON.stringify({ name }) });
  if (!vaults) {
    (await call("/v1/vaults", { token: viewer })).is(404);
    (await register("cf-example")).is(404);
    return snapshot;
  }
  check((await call("/v1/vaults", { token: viewer })).is(200).data.length === 0, "no vault names yet");
  (await register("cf-example", viewer)).is(403, "Admin access required");
  (await call("/v1/vaults")).is(401, "Unauthorized");
  for (const name of ["", "has space", "../escape", "a".repeat(65), 42]) (await register(name)).is(400, "invalid vault name");
  const { vault } = (await register("cf-example")).is(200).data;
  check((await register("cf-example")).is(200).data.vault.id === vault.id, "registering again keeps the id");
  const listed = (await call("/v1/vaults", { token: viewer })).is(200).data;
  check(listed.length === 1 && listed[0].name === "cf-example", `vaults: ${JSON.stringify(listed)}`);
  return { ...snapshot, vaults: listed };
}

async function ready(instance) {
  for (let attempt = 0; attempt < 150; attempt += 1) {
    if (!instance.running()) break;
    try {
      const response = await fetch(`${instance.base}/health`);
      await response.arrayBuffer();
      if (response.ok) return;
    } catch {
      // not listening yet
    }
    await wait(200);
  }
  throw new Error(`the service did not start:\n${instance.output()}`);
}

let implementation;
let instance;
try {
  if (!Object.hasOwn(implementations, kind ?? "")) throw new Error("usage: contract-test.mjs binary|image|worker [path or tag] [--json]");
  implementation = await implementations[kind]();
  const launched = performance.now();
  instance = await implementation.start();
  await ready(instance);
  const startMs = performance.now() - launched;
  const snapshot = await contract(client(instance.base), implementation.vaults);

  // The same storage after a restart: nothing lost, nothing repeated.
  await instance.stop();
  instance = await (implementation.restart ?? implementation.start)();
  await ready(instance);
  const call = client(instance.base);
  const kept = (await call("/v1/admin/events?limit=1000", { token: admin })).is(200).data;
  check(kept.length === 124 && JSON.stringify(kept) === JSON.stringify(snapshot.events),
    `after a restart: expected the same 124 events, received ${kept.length}`);
  (await call("/v1/admin/record", { token: admin, method: "POST", label: "after restart" })).is(201);
  const repeated = await call("/v1/admin/receipts", { token: admin, method: "POST", body: '{"events":[{"id":"op_00000001","ts":1,"label":"again"}]}' });
  check(repeated.is(200).data.known === 1, "a receipt from before the restart is known");
  const last = (await call(`/v1/admin/events?after=${kept[123].id}`, { token: admin })).is(200).data;
  check(last.length === 1 && last[0].label === "after restart", "ids continue after a restart");
  if (implementation.vaults) {
    const listed = await call("/v1/vaults", { token: viewer });
    check(listed.status === 200 && JSON.stringify(listed.data) === JSON.stringify(snapshot.vaults),
      "vault names, IDs, team and timestamps are kept");
  }
  if (implementation.mirrored) {
    await instance.stop();
    const rows = await implementation.mirrored();
    check(JSON.stringify(rows) === JSON.stringify([...kept, ...last]), `D1 mirrors ${rows.length} of ${kept.length + 1} events`);
  }

  if (json) {
    const median = (values) => values.toSorted((a, b) => a - b)[Math.floor(values.length / 2)];
    const requests = Object.fromEntries(Object.entries(timings).map(([name, values]) => [name, { count: values.length, medianMs: Number(median(values).toFixed(2)) }]));
    console.log(JSON.stringify({ implementation: kind, version, checks, startMs: Math.round(startMs), vaultNames: implementation.vaults, requests }, null, 2));
  } else {
    console.log(`Platform contract holds for ${kind} (${checks} checks, restart included)`);
  }
} catch (error) {
  const message = error.message.replaceAll(admin, "[redacted]").replaceAll(viewer, "[redacted]");
  console.error(`Platform contract (${kind}): ${message}`);
  process.exitCode = 1;
} finally {
  await instance?.stop();
  await implementation?.cleanup?.();
  rmSync(scratch, { recursive: true, force: true });
}
