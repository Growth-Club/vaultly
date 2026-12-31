using Workerd = import "/workerd/workerd.capnp";
const test :Workerd.Config = (
  # Use the D1 binding and service modules from Wrangler’s pinned Miniflare.
  # The database service uses Miniflare’s own compatibility flags and date.
  extensions = [(modules = [
    (name = "miniflare:shared", esModule = embed "index.worker.js"),
    (name = "miniflare:zod", esModule = embed "zod.worker.js")
  ])],
  services = [
    (name = "d1-entry", worker = (
      compatibilityDate = "COMPAT_DATE",
      modules = [(name = "entry.worker.js", esModule = embed "entry.worker.js")],
      bindings = [
        (name = "MINIFLARE_NAMESPACE", text = "synthetic"),
        (name = "MINIFLARE_OBJECT", durableObjectNamespace = (serviceName = "d1-database", className = "D1DatabaseObject"))
      ]
    )),
    (name = "d1-database", worker = (
      compatibilityDate = "2023-07-24",
      compatibilityFlags = ["nodejs_compat", "experimental"],
      modules = [(name = "database.worker.js", esModule = embed "database.worker.js")],
      bindings = [(name = "MINIFLARE_BLOBS", service = "test-data")],
      durableObjectNamespaces = [(className = "D1DatabaseObject", uniqueKey = "test-d1")],
      durableObjectStorage = (localDisk = "test-data")
    )),
    (name = "platform", worker = (
      compatibilityDate = "COMPAT_DATE",
      modules = [
        (name = "test.mjs", esModule = embed "test.mjs"),
        (name = "migrations.sql", text = embed "migrations.sql"),
        (name = "target/blood/worker.wasm", wasm = embed "worker.wasm"), # blood
        (name = "cloudflare/worker.js", esModule = embed "cloudflare/worker.js"),
        (name = "cloudflare/registry.js", esModule = embed "cloudflare/registry.js"), # unbundled
        (name = "package.json", json = embed "package.json") # unbundled
      ],
      bindings = [
        (name = "AUDIT", durableObjectNamespace = (className = "AuditLog")),
        (name = "CHECK_ROLLBACK", text = "1"), # blood
        (name = "CHECK_INDEX_CATCHUP", text = "1"), # blood
        (name = "TEST_DB", wrapped = (
          moduleName = "cloudflare-internal:d1-api",
          innerBindings = [(name = "fetcher", service = "d1-entry")]
        )),
        (name = "PLATFORM_TOKEN", text = "test-viewer"),
        (name = "PLATFORM_ADMIN_TOKEN", text = "test-admin")
      ],
      durableObjectNamespaces = [
        (className = "AuditLog", uniqueKey = "test-events", enableSql = true)
      ],
      durableObjectStorage = (localDisk = "test-data")
    )),
    (name = "test-data", disk = (writable = true))
  ]
);
