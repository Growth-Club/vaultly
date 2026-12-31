import migrations from "./migrations.sql";
import api from "./cloudflare/worker.js";
export { AuditLog } from "./cloudflare/worker.js";

function check(condition, message) {
  if (!condition) throw new Error(message);
}

async function checkReceiptRollback(audit) {
  // A null label fails the event insert. A null ID fails the following
  // receipt insert, after the event rows have already been written.
  const batch = [{ id: "rollback-1", ts: 1, label: "first" }, { id: "rollback-2", ts: 2, label: "second" }];
  for (const field of ["label", "id"]) {
    let failed = false;
    try {
      await audit.appendSent([batch[0], { ...batch[1], [field]: null }]);
    } catch {
      failed = true;
    }
    check(failed, "invalid receipt aborts the storage transaction");
    check((await audit.list(10, { offset: 0 })).length === 0, "failed batch leaves the log empty");
    check(!await audit.hasEvents(), "status ignores rolled back appends");
  }
  const added = await audit.appendSent([batch[1], batch[0], { ...batch[1], label: "duplicate" }]);
  check(added.length === 2 && added[0].id === 1 && await audit.hasEvents(), "retry reuses both receipt ids");
  check(added[0].label === "second" && added[1].label === "first", "first occurrence wins in request order");
  check((await audit.appendSent(batch)).length === 0, "committed IDs survive a replay");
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
    // Work that the Worker continues after its response. Tests wait for it.
    const pending = [];
    const ctx = { waitUntil: (work) => void pending.push(work) };
    function call(path, token, options = {}, config = env) {
      const headers = token ? { Authorization: "Bearer " + token } : {};
      return api.fetch(new Request("https://example.test" + path, { headers, ...options }), config, ctx);
    }
    function raw(path, authorization, options = {}) {
      const headers = authorization === undefined ? {} : { Authorization: authorization };
      return api.fetch(new Request("https://example.test" + path, { headers, ...options }), env, ctx);
    }
    const viewer = env.PLATFORM_TOKEN;
    const admin = env.PLATFORM_ADMIN_TOKEN;
    const health = await call("/health");
    check(health.status === 200 && (await health.json()).status === "ok", "health");
    const unauthorized = await call("/v1/me", "invalid");
    check(unauthorized.status === 401 && unauthorized.headers.get("WWW-Authenticate") === "Bearer", "unauthorized");
    check(unauthorized.headers.get("Cache-Control") === "no-store", "cache headers");
    for (const [token, role] of [[viewer, "viewer"], [admin, "admin"]]) {
      const identity = await (await call("/v1/me", token)).json();
      check(identity.role === role && identity.user === "self-hosted", role);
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
      check(response.status === 401 && response.headers.get("WWW-Authenticate") === "Bearer", "rejected authorization");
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
    check((await page("after=4294967296")).body.length === 0, "cursor retains its upper bits");
    for (const query of ["offset=1000001", "offset=1&after=1", "limit=1&limit=2", "after=-1", "limit=", "offset=9007199254740992"]) {
      const response = await page(query);
      check(response.status === 400 && response.body === "Invalid pagination", "rejected pagination " + query);
    }
    check((await page("limit=0")).body.length === 1, "limit clamps up to 1");
    const audit = env.AUDIT.getByName("platform");
    for (let index = 0; index < 1000; index++) await audit.append("bulk-" + index + "x".repeat(64));
    const largePage = (await page("limit=5000")).body;
    check(largePage.length === 1000 && JSON.stringify(largePage).length > 65536,
      "the page cap is independent of the 64 KiB request limit");

    // Exercise the same D1 API and SQL as the deployed Worker, without a listener.
    const db = env.TEST_DB;
    const queries = migrations.split("--> statement-breakpoint").map(t => t.trim()).filter(Boolean);
    await db.batch(queries.map(sql => db.prepare(sql)));
    const indexed = async () => {
      await Promise.all(pending.splice(0));
      const { results } = await db.prepare("SELECT event_id AS eventId, ts, label FROM audit_events ORDER BY event_id").all();
      return results;
    };
    const withDb = { ...env, DB: db };
    check((await call("/v1/vaults", viewer)).status === 503, "vault registry requires D1");
    const offline = { ...env, DB: { prepare() { throw new Error("database offline"); } } };
    const failedHead = await call("/v1/vaults", viewer, { method: "HEAD" }, offline);
    check(failedHead.status === 503 && (await failedHead.text()) === "", "HEAD has no body on backend error");
    const failedRead = await call("/v1/vaults", viewer, {}, offline);
    check(failedRead.status === 503 && (await failedRead.text()) === "Platform temporarily unavailable",
      "database errors are not returned to the client");
    const empty = await call("/v1/vaults", viewer, {}, withDb);
    check(empty.status === 200 && (await empty.json()).length === 0, "empty vault registry");
    // The instance tokens represent only the self-hosted team. Even a name
    // collision with a different team's vault must not expose or modify it.
    await db.prepare("INSERT INTO teams (id, name) VALUES (?, ?)").bind("other", "Other").run();
    await db.prepare("INSERT INTO vaults (id, team_id, name) VALUES (?, ?, ?)")
      .bind("other-vault", "other", "cf-production").run();
    for (const token of [viewer, admin]) {
      const response = await call("/v1/vaults", token, {}, withDb);
      check(response.status === 200 && (await response.json()).length === 0, "list scoped to self-hosted team");
    }
    const register = (name, token = admin, config = withDb) =>
      call("/v1/admin/vaults", token, { method: "PUT", body: JSON.stringify({ name }) }, config);
    check((await register("cf-production", viewer)).status === 403, "viewer cannot register a vault");
    if (env.CHECK_ROLLBACK) {
      await checkReceiptRollback(env.AUDIT.getByName("rollback"));
      // Force a conflict with the other team's row during the first registration.
      await db.prepare("CREATE UNIQUE INDEX test_conflict ON vaults(name)").run();
      check((await register("cf-production")).status === 503, "failed registration reports unavailability");
      await db.prepare("DROP INDEX test_conflict").run();
      const team = await db.prepare("SELECT id FROM teams WHERE id = ?").bind("self-hosted").first();
      check(!team, "failed registration rolls back team creation");
    }
    const created = await register("cf-production");
    const createdVault = await created.json();
    check(
      created.status === 200 &&
        createdVault.vault.name === "cf-production" &&
        createdVault.vault.teamId === "self-hosted" &&
        typeof createdVault.vault.id === "string" &&
        Number.isInteger(createdVault.vault.createdAt) &&
        Number.isInteger(createdVault.vault.updatedAt),
      "register vault",
    );
    const listed = await (await call("/v1/vaults", viewer, {}, withDb)).json();
    check(listed.length === 1 && listed[0].name === "cf-production" && listed[0].teamId === "self-hosted", "list vaults");
    check(Object.keys(listed[0]).every(key => listed[0][key] === createdVault.vault[key]),
      "registration returns the stored vault fields");
    // Move the timestamp back so an update within the same second is observable.
    await db.prepare("UPDATE vaults SET updated_at = 1 WHERE id = ?").bind(listed[0].id).run();
    const repeated = await (await register("cf-production")).json();
    check(repeated.vault.id === listed[0].id && repeated.vault.createdAt === listed[0].createdAt &&
      repeated.vault.updatedAt > 1, "repeat registration refreshes the existing row");
    const other = await db.prepare("SELECT id, name FROM vaults WHERE team_id = ?").bind("other").first();
    check(other.id === "other-vault" && other.name === "cf-production", "the other team's row is unchanged");
    const attemptedTeamSwitch = await call("/v1/vaults?teamId=other", admin, {}, withDb);
    const own = await attemptedTeamSwitch.json();
    check(own.length === 1 && own[0].id === createdVault.vault.id, "request parameters do not change team scope");
    const parallel = await Promise.all(Array.from({ length: 4 }, () => register("aa-example").then(r => r.json())));
    check(parallel.every(({ vault }) => vault.id === parallel[0].vault.id), "concurrent registrations reuse one row");
    const sorted = await (await call("/v1/vaults", admin, {}, withDb)).json();
    check(sorted.map(vault => vault.name).join(",") === "aa-example,cf-production", "ordered scoped listing");
    for (const name of ["", "has space", "../escape", "a".repeat(65), " vault"]) {
      check((await register(name)).status === 400, "rejected vault name " + JSON.stringify(name));
    }
    check((await register(42)).status === 400, "rejected non-string vault name");
    check((await call("/v1/admin/vaults", admin, { method: "PUT", body: "{}" }, withDb)).status === 400, "missing vault name");
    check((await call("/v1/admin/vaults", admin, { method: "PUT", body: "{not json" }, withDb)).status === 400, "invalid vault JSON");
    check((await call("/v1/admin/vaults", admin, {}, withDb)).status === 405, "vault registration requires PUT");

    check((await record("indexed", admin, withDb)).status === 201, "record with D1 index");
    const everything = async () => {
      const rows = [];
      for (;;) {
        const { body } = await page("limit=1000&after=" + (rows.at(-1)?.id ?? 0));
        rows.push(...body);
        if (body.length < 1000) return rows;
      }
    };
    const same = (log, index) => log.length === index.length &&
      log.every(({ id, ts, label }, i) => id === index[i].eventId && ts === index[i].ts && label === index[i].label);
    const mirror = await indexed();
    const start = mirror.length;
    if (env.CHECK_INDEX_CATCHUP) {
      // Events recorded before the index existed are copied as well.
      check(start > 1000 && mirror.at(-1).label === "indexed" && same(await everything(), mirror),
        "the whole log is mirrored to D1");
    }

    // Receipts that a CLI sends: each id counts once, and D1 gets the new ones.
    const receipt = (id) => ({ id, ts: 1_700_000_000, label: "owner: deploy" });
    const valid = receipt("op_00000001");
    check((await call("/v1/admin/receipts", viewer, {
      method: "POST", body: JSON.stringify({ events: [valid] }),
    }, withDb)).status === 403, "viewer cannot ingest receipts");
    for (const events of [
      [],
      [null],
      [valid, { ...receipt("op_00000002"), ts: "123" }],
      [{ ...valid, extra: "unexpected" }],
      [{ ...valid, ts: -1 }],
      [Array.from(Object.values(valid))],
      Array.from({ length: 101 }, (_, i) => receipt("bulk_test_" + i)),
    ]) {
      const rejected = await call("/v1/admin/receipts", admin, {
        method: "POST", body: JSON.stringify({ events }),
      }, withDb);
      check(rejected.status === 400, "reject the entire malformed batch");
    }
    check((await indexed()).length === start, "invalid batches leave the D1 mirror unchanged");
    const send = async (...ids) => {
      const body = JSON.stringify({ events: ids.map(receipt) });
      const response = await call("/v1/admin/receipts", admin, { method: "POST", body }, withDb);
      check(response.status === 200, "receipts");
      return JSON.stringify(await response.json());
    };
    check((await send("op_00000001", "op_00000002")) === '{"recorded":2,"known":0}', "new receipts");
    check((await send("op_00000002", "op_00000003", "op_00000003")) === '{"recorded":1,"known":2}', "repeated receipts");
    for (const body of [
      '{"events":[],"events":[{"id":"op_00000001","ts":1,"label":"one","label":"two"}]}',
      '{"events":[{"id":"op_00000001","ts":1e2,"label":"valid integer"}]}',
      '{"events":[{"id":"op_00000001","ts":10.0,"label":"valid integer"}]}',
    ]) {
      const replay = await call("/v1/admin/receipts", admin, { method: "POST", body }, withDb);
      check(replay.status === 200 && (await replay.json()).known === 1, "JSON receipt replay");
    }
    const rows = await indexed();
    check(rows.length === start + 3 && rows.at(-1).ts === 1_700_000_000, "only new receipts mirrored to D1");
    const batch = Array.from({ length: 100 }, (_, i) => "bulk_test_" + i);
    const concurrent = await Promise.all([send(...batch), send(...batch)]);
    check(concurrent.includes('{"recorded":100,"known":0}') && concurrent.includes('{"recorded":0,"known":100}'),
      "concurrent receipt replay is idempotent");
    const persisted = await indexed();
    const log = await everything();
    check(persisted.length === start + 103, "receipts are mirrored to D1 after concurrent replay");
    if (env.CHECK_INDEX_CATCHUP) {
      check(same(log, persisted),
        "the Durable Object and SQLite index agree after concurrent replay");
    }

    check((await record("index offline", admin, offline)).status === 201, "append survives an index outage");
    const next = (await page("after=" + log.at(-1).id)).body;
    check(next.length === 1 && next[0].label === "index offline", "committed events remain readable");
    check((await indexed()).length === persisted.length, "an outage leaves the index behind");
    check((await record("index back", admin, withDb)).status === 201, "record after the outage");
    if (env.CHECK_INDEX_CATCHUP) {
      check(same(await everything(), await indexed()), "the next write brings in the events that an outage left out");
    }
  },
};
