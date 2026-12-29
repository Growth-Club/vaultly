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
  }
  hasEvents() {
    return Boolean(this.db.exec(sql.hasEvents).one().present);
  }
  list(limit, { offset = 0, after = 0 }) {
    return this.db.exec(sql.page, after, limit, offset).toArray();
  }
  append(label, ts = Math.floor(Date.now() / 1000)) {
    return this.db.exec(sql.insert, ts, label).one();
  }
  appendSent(events) {
    const batch = JSON.stringify(events);
    return this.ctx.storage.transactionSync(() => {
      const added = this.db.exec(sql.appendSent, batch).toArray();
      this.db.exec(sql.rememberSent, batch);
      return added;
    });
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

// The Durable Object log is authoritative; the D1 audit_events table is a
// derived index. Copying runs after the response, so D1 can neither fail nor
// delay a request whose event is already committed. Each copy continues from
// the last indexed id, which also brings in events that an earlier D1 outage
// left out. A long backlog is finished by later writes.
const indexPage = 1000;
const indexPages = 5;

async function copyEvents(db, audit) {
  for (let pages = 0; pages < indexPages; pages++) {
    const { id } = await db.prepare(sql.indexedThrough).first();
    const events = await audit.list(indexPage, { after: id });
    if (events.length) await db.prepare(sql.indexEvents).bind(JSON.stringify(events)).run();
    if (events.length < indexPage) return;
  }
}

async function mirror(db, audit) {
  for (const delay of [0, 50, 150]) {
    if (delay) await new Promise((resolve) => setTimeout(resolve, delay));
    try {
      return await copyEvents(db, audit);
    } catch {
      // Retry; reported once below if all attempts fail.
    }
  }
  console.error("audit index is behind; the next write continues it");
}

async function dispatch(request, env, ctx) {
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
  const prepare = ({ sql, params }) => db.prepare(sql).bind(...params);
  switch (action) {
    case "reply": return respond(decision);
    case "vaults":
      return reply((await prepare(sql.listVaults).all()).results);
    case "register": {
      const batch = wasm.json("register", text, crypto.randomUUID());
      const results = await db.batch(batch.map(prepare));
      return respond(wasm.json("registered", text, JSON.stringify(results.at(-1).results)));
    }
  }
  const audit = env.AUDIT.getByName(auditName);
  switch (action) {
    case "status":
      return respond(complete(action, 0, Number(await audit.hasEvents())));
    case "list":
      return reply(await audit.list(page.limit, page));
    case "record":
      await audit.append(text);
      if (db) ctx.waitUntil(mirror(db, audit));
      return respond(complete(action));
    case "receipts": {
      const added = await audit.appendSent(events);
      if (db && added.length) ctx.waitUntil(mirror(db, audit));
      return respond(complete(action, events.length, added.length));
    }
    default: throw new Error("Unknown Platform action");
  }
}

export default {
  async fetch(request, env, ctx) {
    let response;
    try {
      response = await dispatch(request, env, ctx);
    } catch {
      console.error("platform request failed");
      response = respond(unavailable);
    }
    return request.method === "HEAD" ? new Response(null, response) : response;
  },
};
