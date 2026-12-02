import api from "./cloudflare/worker.mjs";
export { AuditLog } from "./cloudflare/worker.mjs";

function check(condition, message) {
  if (!condition) throw new Error(message);
}

export default {
  async test(_controller, env) {
    function call(path, token, options = {}, config = env) {
      const headers = token ? { Authorization: "Bearer " + token } : {};
      return api.fetch(new Request("https://example.test" + path, { headers, ...options }), config);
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
    const record = (label, token) => call("/v1/admin/record", token, { method: "POST", body: JSON.stringify({ label }) });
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
  },
};
