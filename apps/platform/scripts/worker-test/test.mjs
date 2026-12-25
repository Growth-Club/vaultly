import api from "./cloudflare/worker.mjs";
export { AuditLog } from "./cloudflare/worker.mjs";

function check(condition, message) {
  if (!condition) throw new Error(message);
}

// Minimal D1 stand-in for the metadata plane. It implements only the queries
// in cloudflare/registry.mjs; the Drizzle migration test covers real SQLite.
function fakeD1() {
  const teams = new Map();
  const vaults = new Map();
  const audit = [];
  const now = () => Math.floor(Date.now() / 1000);
  return {
    _vaults: vaults,
    _audit: audit,
    prepare(sql) {
      let args = [];
      const statement = {
        bind(...values) {
          args = values;
          return statement;
        },
        async run() {
          if (sql.startsWith("INSERT INTO teams")) {
            if (!teams.has(args[0])) teams.set(args[0], { id: args[0], name: args[1] });
            return { success: true, meta: { changes: 1 } };
          }
          if (sql.startsWith("INSERT INTO vaults")) {
            const [id, teamId, name] = args;
            const existing = [...vaults.values()].find((vault) => vault.teamId === teamId && vault.name === name);
            if (existing) {
              existing.updatedAt = now();
            } else {
              vaults.set(id, { id, teamId, name, createdAt: now(), updatedAt: now() });
            }
            return { success: true, meta: { changes: 1 } };
          }
          if (sql.startsWith("INSERT INTO audit_events")) {
            for (const { id: eventId, ts, label } of JSON.parse(args[0])) {
              if (!audit.some((event) => event.eventId === eventId)) audit.push({ eventId, ts, label });
            }
            return { success: true, meta: { changes: 1 } };
          }
          throw new Error("unexpected D1 run: " + sql);
        },
        async all() {
          if (sql.includes("FROM vaults")) {
            return { results: [...vaults.values()].sort((a, b) => a.name.localeCompare(b.name)) };
          }
          throw new Error("unexpected D1 all: " + sql);
        },
        async first() {
          if (sql.includes("FROM vaults")) {
            return [...vaults.values()].find((vault) => vault.teamId === args[0] && vault.name === args[1]) ?? null;
          }
          throw new Error("unexpected D1 first: " + sql);
        },
      };
      return statement;
    },
  };
}

const securityHeaders = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
};

export default {
  async test(_controller, env) {
    function call(path, token, options = {}, config = env) {
      const headers = token ? { Authorization: "Bearer " + token } : {};
      return api.fetch(new Request("https://example.test" + path, { headers, ...options }), config);
    }
    function raw(path, authorization, options = {}) {
      const headers = authorization === undefined ? {} : { Authorization: authorization };
      return api.fetch(new Request("https://example.test" + path, { headers, ...options }), env);
    }
    const viewer = env.PLATFORM_TOKEN;
    const admin = env.PLATFORM_ADMIN_TOKEN;
    const health = await call("/health");
    check(health.status === 200 && (await health.json()).status === "ok", "health");
    const unauthorized = await call("/v1/me", "invalid");
    check(unauthorized.status === 401 && unauthorized.headers.get("WWW-Authenticate") === "Bearer", "unauthorized");
    check(unauthorized.headers.get("Cache-Control") === "no-store", "cache headers");
    for (const [token, role] of [[viewer, "viewer"], [admin, "admin"]]) {
      check((await (await call("/v1/me", token)).json()).role === role, role);
    }
    check((await call("/v1/admin/events", viewer)).status === 403, "admin only");
    check((await call("/v1/admin/events", admin, {}, { ...env, PLATFORM_ADMIN_TOKEN: undefined })).status === 401, "disabled admin");
    check((await call("/v1/me", viewer, {}, { ...env, PLATFORM_ADMIN_TOKEN: viewer })).status === 503, "identical tokens");
    check((await call("/v1/status", undefined)).status === 401, "status requires auth");
    check((await (await call("/v1/status", viewer)).json()).persistence === false, "empty log");
    const record = (label, token, config = env) => call("/v1/admin/record", token, { method: "POST", body: JSON.stringify({ label }) }, config);
    check((await record("forbidden", viewer)).status === 403, "viewer write");
    check((await record("a".repeat(65536), admin)).status === 413, "oversize body");
    check((await record("invalid\nlabel", admin)).status === 400, "control character");
    check((await record("é".repeat(129), admin)).status === 400, "byte limit");
    for (const label of ["first", "second"]) check((await record(label, admin)).status === 201, "append");
    const events = await (await call("/v1/admin/events?limit=1&offset=1", admin)).json();
    check(events.length === 1 && events[0].label === "second" && Number.isInteger(events[0].ts), "persisted page");
    check((await (await call("/v1/status", viewer)).json()).persistence, "persisted status");
    check((await call("/v1/admin/events?limit=-3", admin)).status === 400, "invalid pagination");
    check((await call("/health", undefined, { method: "POST" })).status === 405, "method");

    // Configuration: published placeholders and unprintable tokens never serve.
    for (const config of [
      { ...env, PLATFORM_TOKEN: "replace-with-a-long-random-viewer-token" },
      { ...env, PLATFORM_ADMIN_TOKEN: "replace-with-a-different-long-random-admin-token" },
      { ...env, PLATFORM_ADMIN_TOKEN: "" },
      { ...env, PLATFORM_TOKEN: "has space" },
      { ...env, PLATFORM_TOKEN: undefined },
    ]) {
      check((await call("/health", undefined, {}, config)).status === 503, "unsafe configuration");
    }

    // Routing, methods and the full security-header set.
    const missing = await call("/nope", viewer);
    check(missing.status === 404, "unknown route");
    const notAllowed = await call("/v1/admin/record", admin);
    check(notAllowed.status === 405 && notAllowed.headers.get("Allow") === "POST", "405 Allow for POST route");
    check((await call("/health", undefined, { method: "DELETE" })).headers.get("Allow") === "GET, HEAD", "405 Allow for GET route");
    for (const response of [health, unauthorized, missing, notAllowed, await call("/v1/me", viewer)]) {
      for (const [name, value] of Object.entries(securityHeaders)) {
        check(response.headers.get(name) === value, "security header " + name);
      }
    }
    const head = await call("/health", undefined, { method: "HEAD" });
    check(head.status === 200 && (await head.text()) === "", "HEAD /health");

    // Authorization header parsing.
    for (const authorization of [undefined, "", "Basic " + btoa(viewer), "Bearer", "Bearer ", viewer]) {
      const response = await raw("/v1/me", authorization);
      check(response.status === 401 && response.headers.get("WWW-Authenticate") === "Bearer", "rejected authorization " + authorization);
    }
    for (const scheme of ["bearer", "BEARER", "BeArEr"]) {
      check((await raw("/v1/me", scheme + " " + viewer)).status === 200, "case-insensitive scheme " + scheme);
    }

    // Record body validation.
    const post = body => call("/v1/admin/record", admin, { method: "POST", body });
    check((await post("{not json")).status === 400, "invalid JSON");
    check((await post("")).status === 400, "empty body");
    check((await post(new Uint8Array([0x7b, 0xff, 0x7d]))).status === 400, "invalid UTF-8");
    for (const body of ['{"label":42}', '{"label":""}', '{"label":null}', "{}", '{"label":"\\ud800"}']) {
      check((await post(body)).status === 400, "invalid label " + body);
    }

    // Concurrent appends all land, each with its own id.
    const burst = await Promise.all(Array.from({ length: 20 }, (_, index) => record("burst-" + index, admin)));
    check(burst.every(response => response.status === 201), "concurrent appends");
    const all = await (await call("/v1/admin/events?limit=1000", admin)).json();
    check(all.length === 22 && new Set(all.map(event => event.id)).size === 22, "concurrent appends persisted");
    check(all.every((event, index) => event.id === index + 1), "ids are sequential");

    // Pagination: offsets past the end, cursors, caps and duplicates.
    const page = async query => {
      const response = await call("/v1/admin/events?" + query, admin);
      return { status: response.status, body: response.status === 200 ? await response.json() : await response.text() };
    };
    check((await page("offset=500")).body.length === 0, "offset past the end");
    check((await page("offset=1000000")).status === 200, "offset at the cap");
    const cursor = await page("after=20&limit=5");
    check(cursor.body.length === 2 && cursor.body[0].id === 21, "after cursor");
    check((await page("after=22")).body.length === 0, "cursor at the end");
    for (const query of ["offset=1000001", "offset=1&after=1", "limit=1&limit=2", "after=-1", "limit=", "offset=9007199254740992"]) {
      const response = await page(query);
      check(response.status === 400 && response.body === "Invalid pagination", "rejected pagination " + query);
    }
    check((await page("limit=0")).body.length === 1, "limit clamps up to 1");
    const audit = env.AUDIT.getByName("platform");
    for (let index = 0; index < 1000; index++) await audit.append("bulk-" + index);
    check((await page("limit=5000")).body.length === 1000, "limit clamps down to 1000");

    // D1 metadata plane. The fake records the exact statements used by
    // cloudflare/registry.mjs; packages/db tests the generated SQL itself.
    const db = fakeD1();
    const withDb = { ...env, DB: db };
    check((await call("/v1/vaults", viewer)).status === 503, "vault registry requires D1");
    const empty = await call("/v1/vaults", viewer, {}, withDb);
    check(empty.status === 200 && (await empty.json()).length === 0, "empty vault registry");
    const register = (name, token = admin, config = withDb) =>
      call("/v1/admin/vaults", token, { method: "PUT", body: JSON.stringify({ name }) }, config);
    check((await register("cf-production", viewer)).status === 403, "viewer cannot register a vault");
    const created = await register("cf-production");
    const createdVault = await created.json();
    check(
      created.status === 200 &&
        createdVault.vault.name === "cf-production" &&
        typeof createdVault.vault.id === "string" &&
        typeof createdVault.vault.createdAt === "number",
      "register vault",
    );
    const listed = await (await call("/v1/vaults", viewer, {}, withDb)).json();
    check(listed.length === 1 && listed[0].name === "cf-production", "list vaults");
    const repeated = await (await register("cf-production")).json();
    check(repeated.vault.id === createdVault.vault.id, "vault registration is idempotent");
    for (const name of ["", "has space", "../escape", "a".repeat(65), " vault"]) {
      check((await register(name)).status === 400, "rejected vault name " + JSON.stringify(name));
    }
    check((await register(42)).status === 400, "rejected non-string vault name");
    check((await call("/v1/admin/vaults", admin, { method: "PUT", body: "{}" }, withDb)).status === 400, "missing vault name");
    check((await call("/v1/admin/vaults", admin, { method: "PUT", body: "{not json" }, withDb)).status === 400, "invalid vault JSON");
    check((await call("/v1/admin/vaults", admin, {}, withDb)).status === 405, "vault registration requires PUT");

    check((await record("indexed", admin, withDb)).status === 201, "record with D1 index");
    check(
      db._audit.length === 1 &&
        db._audit[0].label === "indexed" &&
        Number.isInteger(db._audit[0].eventId) &&
        Number.isInteger(db._audit[0].ts),
      "audit event mirrored to D1",
    );

    // Receipts that a CLI sends: each id counts once, and D1 gets the new ones.
    const receipt = (id) => ({ id, ts: 1_700_000_000, label: "owner: deploy" });
    const send = async (...ids) => {
      const body = JSON.stringify({ events: ids.map(receipt) });
      const response = await call("/v1/admin/receipts", admin, { method: "POST", body }, withDb);
      check(response.status === 200, "receipts");
      return JSON.stringify(await response.json());
    };
    check((await send("op_00000001", "op_00000002")) === '{"recorded":2,"known":0}', "new receipts");
    check((await send("op_00000002", "op_00000003", "op_00000003")) === '{"recorded":1,"known":2}', "repeated receipts");
    check(db._audit.length === 4 && db._audit[3].ts === 1_700_000_000, "only new receipts mirrored to D1");
  },
};
