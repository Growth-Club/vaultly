using Workerd = import "/workerd/workerd.capnp";
const test :Workerd.Config = (
  services = [(name = "platform", worker = (
    compatibilityDate = "2026-11-01",
    modules = [
      (name = "test.mjs", esModule = embed "test.mjs"),
      (name = "cloudflare/worker.mjs", esModule = embed "../../cloudflare/worker.mjs"),
      (name = "cloudflare/registry.mjs", esModule = embed "../../cloudflare/registry.mjs"),
      (name = "package.json", json = embed "../../package.json")
    ],
    bindings = [
      (name = "AUDIT", durableObjectNamespace = (className = "AuditLog")),
      (name = "PLATFORM_TOKEN", text = "test-viewer"),
      (name = "PLATFORM_ADMIN_TOKEN", text = "test-admin")
    ],
    durableObjectNamespaces = [(className = "AuditLog", uniqueKey = "test-events", enableSql = true)],
    durableObjectStorage = (localDisk = "test-data")
  )), (name = "test-data", disk = (writable = true))]
);
