// Cloudflare bindings for the Blood router. All request parsing, validation,
// authorization decisions and SQL definitions live in the Blood workspace.
import { DurableObject } from "cloudflare:workers";
import code from "../target/blood/worker.wasm";
import { bridge } from "../../../packages/wasm/bridge.mjs";

const wasm = bridge(code);
const { headers, unavailable, pageKeys, auditName, maxBody, ...sql } = wasm.json("settings");

export class AuditLog extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.db = ctx.storage.sql;
    this.db.exec(sql.createEvents);
    this.db.exec(sql.createSentIds);
    this.present = false;
  }
  hasEvents() {
    this.present ||= Boolean(this.db.exec(sql.hasEvents).one().present);
    return this.present;
  }
  list(limit, { offset, after }) {
    return (after === undefined
      ? this.db.exec(sql.offset, limit, offset)
      : this.db.exec(sql.after, after, limit)).toArray();
  }
  #insert(label, ts) {
    return this.db.exec(sql.insert, ts, label).one();
  }
  append(label, ts = Math.floor(Date.now() / 1000)) {
    const event = this.#insert(label, ts);
    this.present = true;
    return event;
  }
  appendSent(events) {
    const added = this.ctx.storage.transactionSync(() => events
      .filter(({ id }) => this.db.exec(sql.sent, id).toArray().length === 1)
      .map(({ label, ts }) => this.#insert(label, ts)));
    // SQLite can roll back the rows, but it cannot roll back the in-memory flag.
    this.present ||= added.length > 0;
    return added;
  }
}

function complete(action, total = 0, added = 0) {
  return wasm.json("complete", action, total, added);
}

function respond({ status, allow, challenge, text, json }) {
  const extra = {};
  if (allow) extra.Allow = allow;
  if (challenge) extra["WWW-Authenticate"] = challenge;
  return reply(json ? JSON.parse(text) : text, status, extra);
}

function reply(body, status = 200, extra = {}) {
  const options = { status, headers: { ...headers, ...extra } };
  return typeof body === "string" ? new Response(body, options) : Response.json(body, options);
}

async function read(request, action) {
  const reader = request.body?.getReader();
  if (!reader) return complete("malformed");
  const bytes = new Uint8Array(maxBody);
  let n = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (n + value.length > bytes.length) {
        await reader.cancel();
        return complete("oversize");
      }
      bytes.set(value, n);
      n += value.length;
    }
    return wasm.json("body", action, bytes.subarray(0, n));
  } catch {
    return complete("malformed");
  } finally {
    bytes.fill(0);
    reader.releaseLock();
  }
}

async function mirror(db, events) {
  if (!db || !events.length) return;
  try {
    await db.prepare(sql.indexEvents).bind(JSON.stringify(events)).run();
  } catch {
    console.error("audit index write failed");
  }
}

async function dispatch(request, env) {
  const url = new URL(request.url);
  const query = new URLSearchParams();
  for (const key of pageKeys) {
    for (const value of url.searchParams.getAll(key)) query.append(key, value);
  }
  let decision = wasm.json("plan", JSON.stringify({
    method: request.method, path: url.pathname, query: query.toString(),
    hasAdmin: env.PLATFORM_ADMIN_TOKEN !== undefined, database: Boolean(env.DB),
  }), request.headers.get("Authorization") ?? "",
  typeof env.PLATFORM_TOKEN === "string" ? env.PLATFORM_TOKEN : "",
  typeof env.PLATFORM_ADMIN_TOKEN === "string" ? env.PLATFORM_ADMIN_TOKEN : "");
  if (decision.readBody) decision = await read(request, decision.action);
  const { action, text, page, events } = decision;
  const db = env.DB;
  switch (action) {
    case "reply": return respond(decision);
    case "vaults":
      return reply((await db.prepare(sql.listVaults).bind(sql.teamId).all()).results);
    case "register": {
      const [, registration] = await db.batch([
        db.prepare(sql.ensureTeam).bind(sql.teamId, sql.teamName),
        db.prepare(sql.upsertVault).bind(crypto.randomUUID(), sql.teamId, text),
      ]);
      if (registration.results.length !== 1) throw new Error("Expected one registered vault");
      return reply({ vault: registration.results[0] });
    }
  }
  const audit = env.AUDIT.getByName(auditName);
  switch (action) {
    case "status":
      return respond(complete(action, 0, Number(await audit.hasEvents())));
    case "list":
      return reply(await audit.list(page.limit, page));
    case "record":
      await mirror(db, [await audit.append(text)]);
      return respond(complete(action));
    case "receipts": {
      const added = await audit.appendSent(events);
      await mirror(db, added);
      return respond(complete(action, events.length, added.length));
    }
    default: throw new Error("Unknown Platform action");
  }
}

export default {
  async fetch(request, env) {
    let response;
    try {
      response = await dispatch(request, env);
    } catch {
      console.error("platform request failed");
      response = respond(unavailable);
    }
    return request.method === "HEAD" ? new Response(null, response) : response;
  },
};
