import { DurableObject } from "cloudflare:workers";
import pkg from "../package.json";
import { indexAuditEvent, listVaults, upsertVault } from "./registry.mjs";

const encoder = new TextEncoder();
const maxBody = 64 * 1024;
// Offsets scan rows inside the single Durable Object; larger ones are rejected
// (use the `after` cursor instead). Matches the Rust service.
const maxOffset = 1_000_000;
const routes = new Map([
  ["/health", "GET"],
  ["/v1/me", "GET"],
  ["/v1/status", "GET"],
  ["/v1/vaults", "GET"],
  ["/v1/admin/vaults", "PUT"],
  ["/v1/admin/events", "GET"],
  ["/v1/admin/record", "POST"],
]);

export class AuditLog extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, label TEXT NOT NULL)");
  }

  hasEvents() {
    // Events are never deleted, so remember a positive answer.
    this.present ||= Boolean(this.sql.exec("SELECT EXISTS(SELECT 1 FROM events) AS present").one().present);
    return this.present;
  }

  // Keyset pagination: `after` is the id of the last event already seen.
  list(limit, { offset, after }) {
    if (after !== undefined) {
      return this.sql.exec("SELECT id, ts, label FROM events WHERE id > ? ORDER BY id LIMIT ?", after, limit).toArray();
    }
    return this.sql.exec("SELECT id, ts, label FROM events ORDER BY id LIMIT ? OFFSET ?", limit, offset).toArray();
  }

  append(label) {
    const ts = Math.floor(Date.now() / 1000);
    this.sql.exec("INSERT INTO events (ts, label) VALUES (?, ?)", ts, label);
    const { id } = this.sql.exec("SELECT last_insert_rowid() AS id").one();
    this.present = true;
    return { id: Number(id), ts, label };
  }
}

function reply(body, status = 200, extraHeaders = {}) {
  const headers = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    ...extraHeaders,
  };
  if (typeof body === "string") return new Response(body, { status, headers });
  return Response.json(body, { status, headers });
}

// Published example values (.env.example) and similar well-known placeholders.
function tokenIsUsable(token) {
  return /^[\x21-\x7e]+$/.test(token) && !/^replace-with-|^change[-_]?me$/i.test(token);
}

function configurationIsValid(viewer, admin) {
  if (typeof viewer !== "string" || !tokenIsUsable(viewer)) return false;
  if (admin === undefined) return true;
  return typeof admin === "string" && tokenIsUsable(admin) && admin !== viewer;
}

// Same rules as the Rust service: non-negative safe integers, each at most
// once; `offset` capped and exclusive with `after`; `limit` clamped to 1-1000.
function parsePage(searchParams) {
  const values = {};
  for (const name of ["limit", "offset", "after"]) {
    const all = searchParams.getAll(name);
    if (all.length > 1) return null;
    if (all.length === 0) continue;
    if (!/^\d+$/.test(all[0]) || !Number.isSafeInteger(Number(all[0]))) return null;
    values[name] = Number(all[0]);
  }
  if ((values.offset !== undefined && values.after !== undefined) || values.offset > maxOffset) return null;
  return {
    limit: Math.max(1, Math.min(1000, values.limit ?? 100)),
    offset: values.offset ?? 0,
    after: values.after,
  };
}

function tokenMatches(provided, expected) {
  const a = encoder.encode(provided);
  const b = encoder.encode(expected);
  return a.length === b.length && crypto.subtle.timingSafeEqual(a, b);
}

async function readJson(request) {
  const reader = request.body?.getReader();
  if (!reader) return reply("invalid JSON body", 400);
  const chunks = [];
  let length = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > maxBody) {
        await reader.cancel();
        return reply("request body too large", 413);
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(length);
    let position = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, position);
      position += chunk.byteLength;
    }
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return reply("invalid JSON body", 400);
  } finally {
    reader.releaseLock();
  }
}

async function readLabel(request) {
  const body = await readJson(request);
  if (body instanceof Response) return body;
  const label = body?.label;
  if (typeof label !== "string" || !label || encoder.encode(label).length > 256 || /\p{Cc}|\p{Cs}/u.test(label)) {
    return reply("invalid label", 400);
  }
  return label;
}

// Vault names are metadata keys, not paths. Keep them predictable so they can
// be used in URLs and CLI arguments without escaping surprises.
async function readVaultName(request) {
  const body = await readJson(request);
  if (body instanceof Response) return body;
  const name = body?.name;
  if (typeof name !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name)) {
    return reply("invalid vault name", 400);
  }
  return name;
}

async function route(request, env) {
  const { pathname, searchParams } = new URL(request.url);
  const method = routes.get(pathname);
  if (!method) return reply("Not found", 404);
  if (method !== request.method && !(method === "GET" && request.method === "HEAD")) {
    return reply("Method not allowed", 405, { Allow: method === "GET" ? "GET, HEAD" : method });
  }
  const viewer = env.PLATFORM_TOKEN;
  const admin = env.PLATFORM_ADMIN_TOKEN;
  // /health stays behind this check on purpose: a Worker that cannot
  // authenticate anyone must not look healthy to an uptime monitor.
  if (!configurationIsValid(viewer, admin)) return reply("Platform configuration incomplete", 503);
  const health = { status: "ok", version: pkg.version };
  if (pathname === "/health") return reply(health);
  const token = /^Bearer (.+)$/i.exec(request.headers.get("Authorization") ?? "")?.[1];
  let role;
  if (token && admin && tokenMatches(token, admin)) role = "admin";
  else if (token && tokenMatches(token, viewer)) role = "viewer";
  else return reply("Unauthorized", 401, { "WWW-Authenticate": "Bearer" });

  if (pathname === "/v1/me") return reply({ user: "self-hosted", plan: "community", role });
  if (pathname === "/v1/vaults") {
    if (!env.DB) return reply("Platform database not configured", 503);
    return reply(await listVaults(env.DB));
  }
  const audit = env.AUDIT.getByName("platform");
  if (pathname === "/v1/status") return reply({ ...health, persistence: await audit.hasEvents() });
  if (role !== "admin") return reply("Admin access required", 403);
  if (pathname === "/v1/admin/vaults") {
    if (!env.DB) return reply("Platform database not configured", 503);
    const name = await readVaultName(request);
    if (name instanceof Response) return name;
    return reply({ vault: await upsertVault(env.DB, name) });
  }
  if (pathname === "/v1/admin/events") {
    const page = parsePage(searchParams);
    if (!page) return reply("Invalid pagination", 400);
    return reply(await audit.list(page.limit, page));
  }
  const label = await readLabel(request);
  if (label instanceof Response) return label;
  const event = await audit.append(label);
  // D1 is a queryable mirror, not the source of truth. A failed index write
  // must not turn a recorded audit event into a client error.
  if (env.DB) {
    try {
      await indexAuditEvent(env.DB, event);
    } catch (error) {
      console.error("audit index write failed", error?.name, error?.message);
    }
  }
  return reply("recorded", 201);
}

export default {
  async fetch(request, env) {
    try {
      const response = await route(request, env);
      return request.method === "HEAD" ? new Response(null, response) : response;
    } catch (error) {
      // Never log request headers or bodies: they carry bearer tokens and labels.
      console.error("platform request failed", error?.name, error?.message, error?.stack);
      return reply("Platform temporarily unavailable", 503);
    }
  },
};
