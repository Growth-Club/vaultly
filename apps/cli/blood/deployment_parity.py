"""Cross-check local deployments with synthetic stores, programs and loopback providers."""
import argparse
import base64
import json
from pathlib import Path
import secrets
import subprocess
import tempfile

from fixture import fresh_store
from mcp_parity import assert_private, call, compare, exchange, normalize, verify_audit
from provider_parity import normalized_durations, provider, test_binary


def blake3(data):
    return subprocess.run(["b3sum"], input=data, capture_output=True, check=True).stdout.split()[0].decode()


def scope(target, script=None, *, handover=False):
    record = json.dumps({**target, "created_at": ""}, ensure_ascii=False, separators=(",", ":"))
    provider_name = target["provider"]
    params = {
        "account": target["account_id"], "directory": target["project_dir"],
        "project": target["project"], "targetMetadata": blake3(record.encode())[:16],
        "provider": "netlify" if provider_name == "netlify" else "cloudflare-" + provider_name,
    }
    if script:
        params["script"] = script
    else:
        params["command"] = target["build_command"]
    if handover:
        params["builtBy"] = "agent"
    if target.get("branch"):
        params["branch"] = target["branch"]
    if target.get("site_id"):
        params["site"] = target["site_id"]
    if target.get("allow_create"):
        params["mayCreateResources"] = "true"
    return {"operation": "run" if script else "deploy", "vault": target["vault"], "target": target["id"],
            "params": dict(sorted(params.items()))}


class Project:
    def __init__(self, root, kind, mode="ready"):
        self.kind = kind
        self.mode = mode
        self.calls = []
        self.account = "team-1" if kind == "netlify" else "abcd1234" * 4
        self.token = secrets.token_hex(32)
        self.private = [self.token]
        self.repo = root / "repository"
        self.repo.mkdir()
        (self.repo / ".git").mkdir()
        self.programs = root / "programs"
        self.programs.mkdir()
        self.npm = self.programs / "npm"
        self.npm.write_text("#!/usr/bin/python3\nraise SystemExit(93)\n")
        self.npm.chmod(0o700)
        self.package = self.repo / "package.json"
        scripts = {"build": "make-build", "deploy": "publish", "migrate:apply": "migrate",
                   "backup:d1": "save", "backup:verify": "verify", "watchdog": "health",
                   "wrangler:pages-deploy": "deploy", "check:migrations": "check", "precheck:migrations": "prepare", "postcheck:migrations": "verify"}
        self.package.write_text(json.dumps({"scripts": scripts}))
        self.migrations = self.repo / "migrations"
        self.migrations.mkdir()
        (self.migrations / "001_base.sql").write_text("CREATE TABLE app(id integer);")
        db = {"binding": "DB", "database_name": "data", "database_id": "db-1"}
        if mode in ("placeholder", "create", "create-r2"):
            db["database_id"] = "placeholder"
        if mode == "pending":
            (self.migrations / "002_safe.sql").write_text("ALTER TABLE app ADD COLUMN name text;")
            (self.migrations / "003_drop.sql").write_text("DROP TABLE app;")
        if mode == "unclassified":
            (self.migrations / "other.SQL").write_text("select 1;")
        if mode == "requirements":
            (self.repo / "vaultly.json").write_text(json.dumps({
                "project": "Fixture", "required": ["A", "B"],
                "environments": {"prod": {"vault": "app", "targets": ["site"]}},
            }))
        self.config = self.repo / ("netlify.toml" if kind == "netlify" else "wrangler.jsonc")
        spec = {"name": "demo", "d1_databases": [db]}
        if kind == "worker":
            spec.update(main="worker.js", secrets={"required": ["THING"]})
        else:
            spec["pages_build_output_dir"] = "dist"
        if kind == "netlify":
            self.config.write_text("[build]\ncommand='npm run build'\npublish='dist'\n[build.environment]\nMODE='release'\n")
        else:
            self.config.write_text(json.dumps(spec))
        self.target = self.registered()
        if mode == "config_changed":
            with self.config.open("a") as f:
                f.write("\n")
        if mode == "pin_changed":
            (self.repo / ".npmrc").write_text("audit=true\n")

    def registered(self):
        target = {"id": "site", "provider": self.kind, "vault": "app", "account_id": self.account, "project": "demo"}
        if self.kind == "netlify":
            target["site_id"] = "site-1"
        target.update(project_dir=str(self.repo), build_command="npm run build",
                      output_dir="." if self.kind == "worker" else "dist")
        if self.mode == "preview":
            target["branch"] = "testing"
        target.update(worker_package_deploy=self.kind == "worker",
                      config_path=str(self.config), config_digest=blake3(self.config.read_bytes()))
        if self.mode in ("create", "create-r2"):
            target["allow_create"] = True
        target.update(pinned_files=[{"path": str(self.package), "digest": blake3(self.package.read_bytes())},
                                    {"path": str(self.repo / ".npmrc")}],
                      publish_source_maps=False, created_at="2026-01-01T00:00:00.000Z")
        return target

    def __call__(self, method, path, headers, body):
        authorized = headers.get("Authorization") == "Bearer " + self.token
        self.calls.append((method, path, authorized))
        if not authorized:
            return 401, {"message": "authentication failed"}
        route = path.removeprefix("/accounts/" + self.account)
        if method == "GET":
            if route == "/pages/projects/demo":
                if self.mode == "absent":
                    return 404, {"success": False}
                if self.mode == "denied":
                    return 403, {"errors": [{"message": "missing permission"}]}
                return 200, {"result": {"name": "demo", "production_branch": "main"}}
            if route == "/workers/scripts":
                return 200, {"result": [] if self.mode == "absent" else [{"id": "demo"}]}
            if route == "/workers/scripts/demo/secrets":
                return 200, {"result": [] if self.mode == "missing" else [{"name": "THING"}]}
            if route == "/d1/database/db-1":
                return 200, {"result": {"uuid": "db-1", "name": "data"}}
            if route == "/api/v1/sites/site-1":
                return 200, {"name": "moved" if self.mode == "renamed" else "demo", "id": "site-1",
                             "account_id": self.account, "ssl_url": "https://demo.example.invalid",
                             "published_deploy": {"id": "deploy-1", "locked": self.mode == "locked"},
                             "prevent_non_git_prod_deploys": self.mode == "git-only"}
            if route == "/api/v1/accounts":
                return 200, [{"id": self.account}]
        if method == "POST" and route == "/d1/database/db-1/query":
            if json.loads(body) != {"sql": 'SELECT name FROM "d1_migrations"'}:
                return 400, {"success": False}
            if self.mode == "incomplete":
                return 200, {"result": [{}]}
            names = [{"name": "001_base.sql"}]
            if self.mode == "lost":
                names.append({"name": "old.sql"})
            return 200, {"success": True, "result": [{"success": True, "results": names}]}
        return self.change(method, route, headers, body)

    def change(self, method, route, headers, body):
        return 418, {"message": "unexpected request"}

    def setup(self):
        key = "NETLIFY_AUTH_TOKEN" if self.kind == "netlify" else "CLOUDFLARE_API_TOKEN"
        token = {"vaultName": "app", "key": key, "value": self.token}
        if self.mode == "expired":
            token["expiresAt"] = "2020-01-01T00:00:00Z"
        rows = [call(0, "vault_add", token)]
        if self.kind != "netlify":
            rows.append(call(1, "vault_add", {"vaultName": "app", "key": "CLOUDFLARE_ACCOUNT_ID", "value": self.account}))
        return rows

    def run(self, exe, rows, approvals=None, pins=()):
        test_binary(exe)
        self.calls = []
        if approvals is None:
            approvals = [scope(self.target)]
        with tempfile.TemporaryDirectory(prefix="vaultly-deploy-store-") as d, provider(self) as url:
            home = Path(d)
            env = fresh_store(home, approvals=approvals, pins=pins, targets=[self.target])
            env.update(VAULTLY_TEST_PROVIDER=url, VAULTLY_TEST_PROGRAMS=str(self.programs))
            out = exchange(exe, self.repo, env, [*self.setup(), *rows], self.private)
            verify_audit(env)
            for file in (home / "store").rglob("*"):
                if file.is_file():
                    assert_private(file.read_bytes(), (*self.private, env["VAULTLY_MASTER_PASSWORD"]))
            return normalized_durations(normalize(out, str(home / "store"))), list(self.calls)


def preview_rows():
    return [call(2, "deploy_targets"), call(3, "deploy_target_preflight", {"targetId": "site"}),
            call(4, "approval_list"), call(5, "receipt_list")]


CASES = {
    "pages": ("ready", "preview", "absent", "pending", "unclassified", "lost", "expired", "config_changed",
              "placeholder", "create", "requirements", "incomplete", "denied"),
    "worker": ("ready", "missing", "absent", "pin_changed"),
    "netlify": ("ready", "locked", "renamed", "git-only", "pin_changed", "expired"),
}


def preflight_tests(rust, blood, cases=CASES):
    for kind, modes in cases.items():
        for mode in modes:
            with tempfile.TemporaryDirectory(prefix="vaultly-preflight-") as d:
                site = Project(Path(d), kind, mode)
                a, sent = site.run(rust, preview_rows())
                b, received = site.run(blood, preview_rows())
                label = f"Preflight {kind} {mode}"
                compare(sent, received, label + " HTTP")
                compare(a, b, label + " MCP")
                result = b[-3]["result"]
                report = result["preflight"]
                if mode in ("expired", "config_changed", "incomplete", "denied"):
                    assert result["code"] == "preflight_incomplete" and not report["complete"]
                elif mode in ("ready", "preview"):
                    assert report["readiness"] == "ready" and report["complete"]
                else:
                    assert report["readiness"] != "ready"
                assert b[-2]["result"]["structuredContent"]["requests"][0]["status"] == "approved"
                if mode == "expired":
                    assert not received


class Maintenance(Project):
    def __init__(self, root, kind, mode, script):
        super().__init__(root, kind, mode)
        self.script = script
        self.backup = secrets.token_hex(25)
        self.private.append(self.backup)
        self.marker = self.repo / "ran"
        self.npm.write_text("""#!/usr/bin/python3
import os
from pathlib import Path
import sys
if sys.argv[1:] != ["run", "--script-shell=/bin/sh", SCRIPT]: sys.exit(80)
if not os.getenv("CLOUDFLARE_API_TOKEN") or not os.getenv("CLOUDFLARE_ACCOUNT_ID"): sys.exit(81)
if any(k in os.environ for k in ["VAULTLY_MASTER_PASSWORD", "UNRELATED", "CLOUDFLARE_API_KEY"]): sys.exit(82)
if ("D1_BACKUP_PASSPHRASE" in os.environ) != BACKUP: sys.exit(83)
Path("ran").write_text("ok")
if SHOULD_FAIL:
    print("synthetic rejection", file=sys.stderr)
    print("synthetic response")
    sys.exit(7)
""".replace("SCRIPT", repr(script)).replace("!= BACKUP", "!= " + repr(script in
            ("backup:d1", "migrate:apply", "backup:verify", "watchdog"))).replace("SHOULD_FAIL", repr(mode == "failure")))
        if script == "wrangler:pages-deploy":
            output = self.repo / "dist"
            output.mkdir()
            (output / "index.html").write_text("Hello")
            (output / "index.html.map.gz").write_bytes(b"not compressed")
            if mode == "bad-asset":
                (output / "other.gz").write_bytes(b"not compressed")
            if mode == "flagged":
                (output / "private.txt").write_text(self.token)
        if mode == "no-db":
            self.config.write_text(json.dumps({"name": "demo", "pages_build_output_dir": "dist"}))
            self.target = self.registered()

    def setup(self):
        rows = super().setup()
        for key in ("D1_BACKUP_PASSPHRASE", "UNRELATED", "CLOUDFLARE_API_KEY"):
            rows.append(call(len(rows), "vault_add", {"vaultName": "app", "key": key, "value": self.backup}))
        return rows

    def execute(self, exe):
        self.marker.unlink(missing_ok=True)
        args = {"targetId": "site", "script": self.script}
        confirm = {"backup:d1": "BACKUP", "migrate:apply": "APPLY", "purge:test-accounts": "PURGE",
                   "wrangler:pages-deploy": "DEPLOY"}.get(self.script)
        if confirm and self.mode != "confirm":
            args["confirm"] = confirm
        requested = [] if self.mode == "no-approval" else [scope(self.target, self.script)]
        rows = [call(20, "deploy_target_exec", args), call(21, "receipt_list"), call(22, "approval_list")]
        out, sent = self.run(exe, rows, approvals=requested)
        return out, sent, self.marker.is_file()


SCRIPTS = [
    ("pages", "check:migrations", ("ready", "failure", "pin_changed", "config_changed", "no-approval")),
    ("worker", "check:migrations", ("ready",)),
    ("pages", "migrate:apply", ("ready", "confirm", "pending", "lost", "unclassified", "incomplete", "no-db")),
    ("pages", "backup:d1", ("ready",)), ("pages", "backup:verify", ("ready",)),
    ("pages", "watchdog", ("ready",)), ("pages", "smoke", ("missing-script",)),
    ("pages", "purge:test-accounts", ("missing-script",)),
    ("pages", "wrangler:pages-deploy", ("ready", "bad-asset", "flagged")),
    ("worker", "wrangler:pages-deploy", ("wrong-kind",)),
    ("netlify", "check:migrations", ("wrong-kind",)),
]


def script_tests(rust, blood, cases=SCRIPTS):
    for kind, script, modes in cases:
        for mode in modes:
            with tempfile.TemporaryDirectory(prefix="vaultly-scripts-") as d:
                site = Maintenance(Path(d), kind, mode, script)
                a, sent, ran_a = site.execute(rust)
                b, received, ran_b = site.execute(blood)
                label = f"Maintenance {kind} {script} {mode}"
                compare(sent, received, label + " HTTP")
                compare(a, b, label + " MCP")
                assert ran_a == ran_b == (mode in ("ready", "failure"))
                result = b[-3]["result"]
                if mode == "ready":
                    assert result["execution"]["status"] == "success"
                    assert result["structuredContent"]["receipt"]["verification"] == "exit_code_only"
                else:
                    assert result["isError"]
                if mode == "flagged":
                    assert "private.txt" not in json.dumps(result)


class Publication(Project):
    def __init__(self, root, kind, mode):
        super().__init__(root, kind, mode)
        self.marker = self.repo / "built"
        self.published = self.repo / "published"
        self.package_before = self.package.read_bytes()
        self.config_before = self.config.read_bytes()
        self.output = self.repo / "dist"
        self.output.mkdir()
        self.assets = {"index.html": b"static site", "assets/some file.js": b"console.log(1)"}
        if kind == "netlify" and mode == "ready":
            # 70,000 x bytes. Scan past the first 64 KiB, but keep the
            # compressed bytes in the manifest even for a cached asset.
            self.assets["assets/large.txt.br"] = base64.b64decode("W28RgV8CLx4LBFISAgA=")
        if mode == "many":
            self.assets.update({f"file-{i}.txt": str(i).encode() for i in range(100)})
        for name, content in self.assets.items():
            path = self.output / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        (self.output / "maps.js.map.br").write_bytes(b"invalid")
        (self.output / ".env").write_text("ignore")
        if mode == "flagged":
            import gzip
            (self.output / "bad.tgz").write_bytes(gzip.compress(self.token.encode()))
        if mode == "invalid":
            (self.output / "bad.br").write_bytes(b"")
        if mode == "symlink":
            (self.output / "link").symlink_to(self.output / "index.html")
        self.npm.write_text("""#!/usr/bin/python3
from pathlib import Path
import os, sys
if 'VAULTLY_MASTER_PASSWORD' in os.environ: sys.exit(80)
if sys.argv[1:] == ["run", "build"]:
    if any(k.startswith(("NETLIFY_", "CLOUDFLARE_", "D1_")) for k in os.environ): sys.exit(81)
    if PROVIDER == 'netlify' and os.getenv('MODE') != 'release': sys.exit(82)
    Path('built').write_text('done')
    if MODE_NAME == 'build-fail':
        print('synthetic rejection', file=sys.stderr)
        sys.exit(8)
    if MODE_NAME == 'config-drift':
        with Path(CONFIG_NAME).open('a') as f: f.write('\\n')
    if MODE_NAME == 'package-drift':
        with Path('package.json').open('a') as f: f.write('\\n')
elif PROVIDER == 'worker' and sys.argv[1:] == ["run", "--script-shell=/bin/sh", "deploy"]:
    if not os.getenv('CLOUDFLARE_API_TOKEN') or not os.getenv('CLOUDFLARE_ACCOUNT_ID'): sys.exit(83)
    if not Path('built').exists(): sys.exit(84)
    Path('published').write_text('done')
    if MODE_NAME == 'publish-fail': sys.exit(7)
else:
    sys.exit(85)
""".replace("PROVIDER", repr(kind)).replace("MODE_NAME", repr(mode)).replace("CONFIG_NAME", repr(self.config.name)))

    def execute(self, exe):
        self.marker.unlink(missing_ok=True)
        self.published.unlink(missing_ok=True)
        self.package.write_bytes(self.package_before)
        self.config.write_bytes(self.config_before)
        self.uploaded = []
        self.created = 0
        self.polls = 0
        self.invalid_call = False
        rows = [call(10, "deploy_target", {"targetId": "site"}), call(11, "receipt_list"), call(12, "approval_list")]
        out, sent = self.run(exe, rows)
        assert not self.invalid_call
        return out, sent, self.marker.is_file(), self.published.is_file()


class Netlify(Publication):
    def __init__(self, root, mode):
        import hashlib
        super().__init__(root, "netlify", mode)
        self.digests = {"/" + name: hashlib.sha1(data, usedforsecurity=False).hexdigest()
                        for name, data in self.assets.items()}
        self.requested = [self.digests["/index.html"], self.digests["/assets/some file.js"]]

    def __call__(self, method, path, headers, body):
        status, data = super().__call__(method, path, headers, body)
        if method == "GET" and path == "/api/v1/sites/site-1" and self.created:
            if self.mode == "unverified":
                return 403, {}
            if self.mode == "locked":
                data["published_deploy"]["id"] = "previous"
        return status, data

    def change(self, method, path, headers, body):
        from urllib.parse import unquote
        if method == "POST" and path == "/api/v1/sites/site-1/deploys":
            self.created += 1
            if self.created != 1 or json.loads(body) != {
                "files": self.digests, "draft": False, "async": self.mode == "many",
            }:
                self.invalid_call = True
                return 400, {}
            if self.mode == "lost":
                return 500, {}
            if self.mode == "refused":
                return 403, {"message": "no permission"}
            if self.mode == "unknown-file":
                return 201, {"id": "deploy-1", "required": ["unexpected"]}
            return 201, {"id": "deploy-1", "required": self.requested}
        if method == "PUT" and path.startswith("/api/v1/deploys/deploy-1/files/"):
            name = unquote(path.split("/files/")[1])
            if self.assets.get(name) != body or headers.get("Content-Type") != "application/octet-stream":
                self.invalid_call = True
                return 400, {}
            if self.mode == "throttled" and self.calls.count(self.calls[-1]) == 1:
                return 429, {}
            self.uploaded.append(name)
            if self.mode == "upload-fail" and name.endswith(".js"):
                return 503, {}
            return 200, {}
        if method == "GET" and path == "/api/v1/sites/site-1/deploys/deploy-1":
            self.polls += 1
            if self.mode == "many" and self.polls == 1:
                return 200, {"state": "prepared", "required": self.requested}
            state = {"pending": "processing", "failed": "error"}.get(self.mode, "ready")
            return 200, {"state": state, "error_message": "synthetic failure",
                         "deploy_ssl_url": "https://deploy.example.invalid"}
        self.invalid_call = True
        return 418, {}


NETLIFY_CASES = ("ready", "pending", "failed", "locked", "unverified", "lost", "refused", "unknown-file", "many",
                 "upload-fail", "throttled", "build-fail", "config-drift", "package-drift", "pin_changed",
                 "expired", "invalid", "flagged", "symlink", "git-only", "renamed")


def publish_tests(rust, blood, fixture=Netlify, modes=NETLIFY_CASES):
    for mode in modes:
        with tempfile.TemporaryDirectory(prefix="vaultly-publish-") as d:
            site = fixture(Path(d), mode)
            a, sent, ran_a, changed_a = site.execute(rust)
            b, received, ran_b, changed_b = site.execute(blood)
            label = f"Publish {site.kind} {mode}"
            compare(sent, received, label + " HTTP")
            compare(a, b, label + " MCP")
            assert (ran_a, changed_a) == (ran_b, changed_b)
            result = b[-3]["result"]
            if mode in ("ready", "pending", "locked", "unverified", "many", "throttled", "create", "create-r2", "reuse",
                         "preview", "direct", "unreadable", "bound", "auto", "incomplete", "worker", "bundle", "cached"):
                assert ran_b
                receipt = result["structuredContent"]["receipt"]
                expected = {"pending": "submitted", "locked": "submitted", "unverified": "unverified",
                            "unreadable": "submitted", "incomplete": "unverified"}
                assert receipt["state"] == expected.get(mode, "succeeded")
                if site.kind == "netlify":
                    assert site.uploaded == ["index.html", "assets/some file.js"]
                if site.kind == "pages":
                    assert site.uploaded == ([] if mode == "cached" else ["icons/title.SVG", "index.html"])
                    assert site.created == 1
            else:
                assert result["isError"]
                if mode in ("flagged", "invalid", "symlink", "expired", "pin_changed", "build-fail"):
                    assert not received
                if mode == "lost":
                    assert site.created == 1 and result["receipt"]["retry"] == "check_first"


class Worker(Publication):
    def __init__(self, root, mode):
        super().__init__(root, "worker", mode)
        spec = json.loads(self.config_before)
        spec["route"] = {"pattern": "site.example.test", "custom_domain": True}
        spec["routes"] = ["*.api.example.test/*",
                          {"pattern": "admin.example.test/*", "zone_id": "zone-1"}]
        if mode in ("create-r2", "r2-missing", "jurisdiction"):
            spec["r2_buckets"] = [{"binding": "R2", "bucket_name": "bucket-1", "preview_bucket_name": "bucket-2",
                                   "jurisdiction": "invalid" if mode == "jurisdiction" else "eu"}]
        if mode == "reuse":
            spec["d1_databases"][0]["database_id"] = "placeholder"
        self.config_before = json.dumps(spec).encode()
        self.config.write_bytes(self.config_before)
        self.target = self.registered()
        if mode == "reuse":
            # Preserve the record field order used to sign the adoption metadata.
            fields = {}
            for key, value in self.target.items():
                fields[key] = value
                if key == "config_digest":
                    fields["allow_create"] = True
            self.target = fields

    def __call__(self, method, path, headers, body):
        status, data = super().__call__(method, path, headers, body)
        if path.endswith("/d1/database/db-1"):
            if self.mode == "db-missing":
                return 404, {}
            if self.mode == "db-mismatch":
                data["result"]["name"] = "other"
        if path.endswith("/workers/scripts"):
            if self.mode == "unverified":
                return 403, {}
            for item in data["result"]:
                item["modified_on"] = "2020-01-01T00:00:00Z" if self.mode == "stale" else "2098-12-12T01:02:03Z"
        return status, data

    def change(self, method, path, headers, body):
        if path == "/d1/database?name=data&per_page=100&page=1":
            return 200, {"result": [{"name": "data", "uuid": "db-2"}] if self.mode == "reuse" else []}
        if path == "/d1/database" and method == "POST" and json.loads(body) == {"name": "data"}:
            return 200, {"result": {"uuid": "db-2"}}
        if path.startswith("/r2/buckets") and headers.get("cf-r2-jurisdiction") == "eu":
            if method == "GET":
                return 404, {}
            if method == "POST" and json.loads(body)["name"] in ("bucket-1", "bucket-2"):
                return 201, {}
        if path == "/workers/domains?service=demo":
            return 200, {"result": [{"hostname": "SITE.example.test",
                                     "service": "other" if self.mode == "domain" else "demo"}]}
        if path == "/zones?name=api.example.test":
            return 200, {"result": []}
        if path == "/zones?name=example.test":
            return 200, {"result": [{"name": "example.test", "id": "zone-1"}]}
        if path == "/zones/zone-1/workers/routes":
            return 200, {"result": [{"pattern": "*.api.example.test/*", "script": "demo"},
                                    {"pattern": "admin.example.test/*", "script": "other" if self.mode == "route" else "demo"}]}
        self.invalid_call = True
        return 418, {}

    def execute(self, exe):
        result = super().execute(exe)
        if self.mode in ("create", "create-r2", "reuse"):
            assert json.loads(self.config.read_bytes())["d1_databases"][0]["database_id"] == "db-2"
        return result


WORKER_CASES = ("ready", "unverified", "stale", "absent", "domain", "route", "publish-fail", "db-missing",
                "db-mismatch", "placeholder", "create", "reuse", "create-r2", "r2-missing", "jurisdiction",
                "pin_changed", "package-drift", "config-drift", "build-fail", "expired")


class Pages(Publication):
    def __init__(self, root, mode):
        import base64
        super().__init__(root, "pages", mode)
        self.jwt = secrets.token_hex(21)
        self.private.append(self.jwt)
        self.stage = "preview" if mode == "preview" else "production"
        spec = json.loads(self.config_before)
        if mode == "preview":
            spec["env"] = {"preview": {"d1_databases": [{"database_id": "db-2", "binding": "DB"}]}}
        if mode == "unverified":
            spec["vars"] = {"FEATURE": "yes"}
        if mode == "incomplete":
            spec["d1_databases"].append({"binding": "incomplete", "database_name": "additional"})
        if mode in ("direct", "functions"):
            spec.pop("d1_databases")
        self.config_before = json.dumps(spec).encode()
        self.config.write_bytes(self.config_before)
        self.target = self.registered()
        self.assets["icons/title.SVG"] = b"<svg/>"
        (self.output / "icons").mkdir()
        (self.output / "icons" / "title.SVG").write_bytes(self.assets["icons/title.SVG"])
        self.digests = {"/" + name: blake3(base64.b64encode(data) + Path(name).suffix[1:].encode())[:32]
                        for name, data in sorted(self.assets.items())}
        self.worker = b"export default {fetch(){return new Response('sample')}}"
        if mode in ("unverified", "bundle", "ambiguous", "worker"):
            if mode == "bundle":
                (self.output / "_worker.js").mkdir()
            else:
                (self.output / "_worker.js").write_bytes(self.worker)
            if mode in ("bundle", "ambiguous"):
                (self.output / "worker.bundle.js").write_bytes(self.worker)
        if mode == "functions":
            (self.repo / "functions").mkdir()
        if mode == "invalid-rule":
            (self.output / "_headers").write_bytes(b"\xc0")
        else:
            (self.output / "_headers").write_bytes(b"/*\n  X-Test: ok\n")
        (self.output / "_routes.json").write_bytes(b'{"version":1}')
        (self.output / "_redirects").write_bytes(b"/a /b 302\n")
        self.bindings = {"OTHER": {"id": "db-old"}}
        if mode == "bound":
            self.bindings["DB"] = {"id": "db-1"}
        self.bound = {**self.bindings, "DB": {"id": "db-2" if mode == "preview" else "db-1"}}

    def __call__(self, method, path, headers, body):
        if path.startswith("/pages/assets/"):
            valid = headers.get("Authorization") == "Bearer " + self.jwt
            self.calls.append((method, path, valid))
            if not valid or method != "POST" or headers.get_content_type() != "application/json":
                return self.invalid()
            return self.assets_call(path, json.loads(body))
        status, data = super().__call__(method, path, headers, body)
        if method == "GET" and path.endswith("/pages/projects/demo") and status == 200:
            data["result"]["deployment_configs"] = {
                self.stage: {"d1_databases": self.bindings, "wrangler_config_hash": "keep-this"},
                "other": {"d1_databases": {"IGNORE": {"id": "unknown"}}}}
        return status, data

    def invalid(self):
        self.invalid_call = True
        return 418, {}

    def assets_call(self, path, data):
        import base64
        if path == "/pages/assets/upload":
            if self.mode == "upload-fail":
                return 403, {}
            for item in data:
                name = next((k[1:] for k, v in self.digests.items() if v == item.get("key")), None)
                if name not in self.assets or not item.get("base64"):
                    return self.invalid()
                if base64.b64decode(item["value"], validate=True) != self.assets[name]:
                    return self.invalid()
                mime = {".html": "text/html", ".js": "text/javascript", ".SVG": "image/svg+xml"}
                if item["metadata"]["contentType"] != mime[Path(name).suffix] + "; charset=utf-8":
                    return self.invalid()
                self.uploaded.append(name)
            return 200, {}
        if data != {"hashes": list(self.digests.values())}:
            return self.invalid()
        if path == "/pages/assets/check-missing":
            if self.mode == "check-fail":
                return 400, {}
            return 200, {"result": [] if self.mode == "cached" else list(self.digests.values())[1:]}
        if path == "/pages/assets/upsert-hashes":
            return (403 if self.mode == "upsert-fail" else 200), {}
        return self.invalid()

    def valid_form(self, headers, body):
        from email import policy
        from email.parser import BytesParser
        raw = b"Content-Type: " + headers["Content-Type"].encode() + b"\r\n\r\n" + body
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        parts = {p.get_param("name", header="content-disposition"): p for p in msg.iter_parts()}
        if json.loads(parts.pop("manifest").get_payload(decode=True)) != self.digests:
            return False
        if parts.pop("pages_build_output_dir").get_payload(decode=True) != b"dist":
            return False
        if self.mode == "preview" and parts.pop("branch").get_payload(decode=True) != b"testing":
            return False
        for name in ("_headers", "_routes.json", "_redirects"):
            part = parts.pop(name)
            if part.get_filename() != name or part.get_payload(decode=True) != (self.output / name).read_bytes():
                return False
        if self.mode in ("bundle", "worker", "unverified"):
            bundle = parts.pop("_worker.bundle")
            if bundle.get_filename() != "worker.bundle":
                return False
            meta, script = list(bundle.iter_parts())
            if json.loads(meta.get_payload(decode=True)) != {
                "main_module": "index.js", "compatibility_date": "2024-01-01", "compatibility_flags": [],
            }:
                return False
            if script.get_filename() != "index.js" or script.get_payload(decode=True) != self.worker:
                return False
        return not parts

    def change(self, method, path, headers, body):
        errors = {"errors": [{"message": "synthetic issue", "code": 24}, {"message": "another"}]}
        if method == "GET" and path == "/pages/projects/demo/upload-token":
            if self.mode in ("auto", "auto-fail") and self.calls.count(self.calls[-1]) == 1:
                return 404, {}
            if self.mode == "missing-jwt":
                return 200, {}
            if self.mode == "token-fail":
                return 403, {}
            return 200, {"result": {"jwt": self.jwt}}
        if method == "POST" and path == "/pages/projects":
            if json.loads(body) != {"name": "demo", "production_branch": "main"}:
                return self.invalid()
            return (403, errors) if self.mode == "auto-fail" else (200, {})
        if method == "PATCH" and path == "/pages/projects/demo":
            if json.loads(body) != {"deployment_configs": {
                self.stage: {"wrangler_config_hash": "keep-this", "d1_databases": self.bound},
            }}:
                return self.invalid()
            return (403, errors) if self.mode == "patch-fail" else (200, {})
        if method == "POST" and path == "/pages/projects/demo/deployments":
            self.created += 1
            if self.created != 1 or not self.valid_form(headers, body):
                return self.invalid()
            if self.mode == "failed":
                return 500, errors
            if self.mode == "no-result":
                return 200, {}
            if self.mode == "skipped":
                return 200, {"result": {"id": "demo-1", "is_skipped": True}}
            if self.mode == "direct":
                return 200, {"result": {"aliases": ["https://demo.example.invalid"],
                                        "latest_stage": {"name": "deploy", "status": "success"}}}
            return 200, {"result": {"id": "demo-1", "environment": self.stage,
                                    "latest_stage": {"name": "build", "status": "success"}}}
        if method == "GET" and path == "/pages/projects/demo/deployments/demo-1":
            self.polls += 1
            if self.mode == "unreadable":
                return 403, {}
            status = {"pending": "active", "canceled": "canceled"}.get(self.mode, "success")
            return 200, {"result": {"id": "demo-1", "environment": self.stage, "url": "https://demo.example.invalid",
                                    "latest_stage": {"name": "deploy", "status": status}}}
        return self.invalid()


PAGES_CASES = ("ready", "preview", "pending", "unverified", "direct", "unreadable", "skipped", "canceled",
               "no-result", "failed", "bound", "auto", "auto-fail", "missing-jwt", "token-fail", "incomplete",
               "worker", "bundle", "ambiguous", "functions", "cached", "check-fail", "upload-fail",
               "upsert-fail", "patch-fail", "invalid-rule", "invalid", "flagged", "symlink", "config-drift")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("blood", type=Path)
    opts = parser.parse_args()
    rust, blood = opts.rust.resolve(strict=True), opts.blood.resolve(strict=True)
    preflight_tests(rust, blood)
    script_tests(rust, blood)
    publish_tests(rust, blood)
    publish_tests(rust, blood, Worker, WORKER_CASES)
    publish_tests(rust, blood, Pages, PAGES_CASES)


if __name__ == "__main__":
    main()
