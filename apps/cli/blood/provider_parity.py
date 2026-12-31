"""Exercise only the simulator builds against an isolated loopback HTTP fixture."""
import argparse
from contextlib import contextmanager
import json
import mmap
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
import tempfile
import threading

from fixture import fresh_store
from mcp_parity import assert_private, call, compare, exchange, normalize, verify_audit


def test_binary(exe):
    """Decline a release executable before starting any provider scenario."""
    with exe.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as content:
        if content.find(b"VAULTLY_TEST_PROVIDER") < 0:
            raise AssertionError("Build the reference with --features test-hooks and Blood with simulator.main")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def handle_call(self):
        size = int(self.headers.get("Content-Length", 0))
        if size > 64 * 1024 * 1024:
            self.send_error(413)
            return
        body = self.rfile.read(size)
        status, data = self.server.fixture(self.command, self.path, self.headers, body)
        if status == 0:
            self.close_connection = True
            return
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/unexpected")
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = handle_call


@contextmanager
def provider(remote):
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as http:
        http.fixture = remote
        server = threading.Thread(target=http.serve_forever, args=(0.05,), daemon=True)
        server.start()
        try:
            yield "http://127.0.0.1:" + str(http.server_port)
        finally:
            http.shutdown()
            server.join()


class Cloud:
    def __init__(self):
        self.token = secrets.token_hex(24)
        self.legacy = secrets.token_hex(20)
        self.email = secrets.token_hex(12) + "@example.invalid"
        self.submitted = secrets.token_hex(24)
        self.calls = []
        self.private = [self.token, self.legacy, self.email, self.submitted]

    def __call__(self, verb, path, headers, body):
        valid = headers.get("Authorization") == "Bearer " + self.token
        legacy = headers.get("X-Auth-Key") == self.legacy and headers.get("X-Auth-Email") == self.email
        self.calls.append((verb, path, valid, legacy))
        if not (valid or legacy):
            return 403, {"errors": [{"message": "bad authentication"}]}
        if path == "/accounts/acct" or path == "/user":
            return 200, {"result": {"status": "active"}}
        if path == "/zones?per_page=1":
            return 403, {"errors": [{"message": "no zone scope"}]}
        if path == "/user/tokens/verify":
            return 200, {"result": {"status": "disabled"}}
        if path.startswith("/zones?per_page=50"):
            if self.calls.count(self.calls[-1]) == 1:
                return 503, {}
            page = int(path.split("page=")[-1])
            return 200, {"result": [{"id": f"z{page}", "name": f"zone{page}.invalid", "status": "active"}],
                         "result_info": {"total_pages": 2}}
        if path == "/zones/z1/dns_records?per_page=100&page=1":
            return 200, {"result": [
                {"id": "r1", "type": "A", "name": "host", "content": "192.0.2.1", "proxied": True},
                {"id": "r2", "type": "TXT", "name": "a", "content": self.token}, {}]}
        if path == "/accounts/acct/pages/projects?per_page=10&page=1":
            return 200, {"result": [{"name": "hello"}, {}]}
        if path == "/accounts/acct/workers/scripts":
            return 200, {"result": [{"id": "hello"}, {}, {"id": "test-api"}]}
        if path == "/accounts/acct/workers/scripts/hello/versions?per_page=50":
            return 200, {"result": {"items": [
                {"id": "ver1", "created_on": "earlier", "author_email": "a@example.invalid"},
                {"id": "ver2", "createdOn": "later", "authorEmail": "b@example.invalid"}, {}]}}
        if path == "/accounts/acct/workers/scripts/hello/secrets":
            return 200, {"result": [{"name": "API_TOKEN", "text": self.token}, {}, {"name": "OTHER"}]}
        if path == "/accounts/acct/workers/scripts/fail/secrets":
            return 403, {"errors": [{"message": self.token}]}
        if path == "/accounts/acct/d1/database?per_page=100&page=1":
            return 200, {"result": {"databases": [{"name": "store", "uuid": "uuid1"}, {"id": "no-name"}]}}
        if path == "/accounts/acct/r2/buckets?per_page=100":
            return 200, {"result": {"buckets": [{"name": "images"}]}, "result_info": {"cursor": "é#!?"}}
        if path == "/accounts/acct/r2/buckets?per_page=100&cursor=%C3%A9%23%21%3F":
            return 200, {"result": {"buckets": [{"name": "public"}]}, "result_info": {"cursor": "é#!?"}}
        if path == "/accounts/acct/storage/kv/namespaces?per_page=100&page=1":
            return 200, {"result": {"namespaces": [{"title": "data", "namespace_id": "kv1"}]}}
        if path.startswith("/zones/unknown/"):
            return 400, {"errors": [{"message": "denied"}, {"message": self.token}]}
        if path.startswith("/zones/plain/"):
            return 404, b"not found"
        if path.startswith("/zones/truncated/"):
            return 200, {"result": [{"name": "item"}], "result_info": {"total_pages": 500}}
        return 418, {"errors": [{"message": "unexpected path"}]}

    def scenario(self):
        v = {"vaultName": "cf"}
        w = {**v, "scriptName": "hello"}
        token = {"key": "CLOUDFLARE_API_TOKEN", "value": self.token}
        rows = [
            ("cf_accounts", {}), ("cf_health", v), ("cf_zones", v), ("cf_workers_list", v),
            ("vault_add", {**v, **token}), ("cf_health", v),
            ("vault_add", {**v, "key": "CLOUDFLARE_ACCOUNT_ID", "value": "acct"}),
            ("cf_account_label", {**v, "label": "Development"}), ("cf_health", v),
            ("cf_zones", v), ("cf_dns_list", {**v, "zoneId": " z1 "}), ("cf_pages_projects", v),
            ("cf_workers_list", v), ("cf_worker_versions", w), ("cf_secrets", {**w, "action": "list"}),
            ("cf_d1_list", v), ("cf_r2_list", v), ("cf_kv_list", v),
            ("cf_dns_list", {**v, "zoneId": "unknown"}), ("cf_dns_list", {**v, "zoneId": "plain"}),
            ("cf_dns_list", {**v, "zoneId": "truncated"}), ("cf_dns_list", {**v, "zoneId": "../bad"}),
            ("cf_secrets", {**w, "action": "list", "scriptName": "fail"}),
            ("cf_worker_versions", {**w, "scriptName": "not valid"}),
            ("cf_secrets", {**w, "action": "set"}), ("cf_secrets", {**w, "action": "set", "name": "KEY"}),
            ("cf_secrets", {**w, "action": "set", "name": "KEY", "value": self.submitted}),
            ("cf_secrets", {**w, "action": "delete", "name": "KEY"}),
            ("vault_add", {"vaultName": "legacy", "key": "CLOUDFLARE_EMAIL", "value": self.email}),
            ("cf_zones", {"vaultName": "legacy"}),
            ("vault_add", {"vaultName": "legacy", "key": "CLOUDFLARE_API_KEY", "value": self.legacy}),
            ("vault_add", {"vaultName": "expired", **token, "expiresAt": "2001-01-01T00:00:00Z"}),
            ("vault_add", {"vaultName": "invalid", **token, "value": self.token + "\r\n"}),
            ("cf_accounts", {}), ("cf_accounts", {"health": True}), ("cf_health", {"vaultName": "expired"}),
            ("cf_zones", {"vaultName": "invalid"}),
        ]
        return [call(i, name, args) for i, (name, args) in enumerate(rows)]


def run(exe, remote):
    test_binary(exe)
    with tempfile.TemporaryDirectory(prefix="vaultly-provider-") as d, provider(remote) as url:
        home = Path(d)
        env = {**fresh_store(home, approvals=getattr(remote, "approvals", ())), "VAULTLY_TEST_PROVIDER": url}
        result = exchange(exe, home, env, remote.scenario(), remote.private)
        verify_audit(env)
        for path in (home / "store").rglob("*"):
            if path.is_file():
                assert_private(path.read_bytes(), (*remote.private, env["VAULTLY_MASTER_PASSWORD"]))
        return normalize(result, str(home / "store"))


def approved(operation, **params):
    return {"operation": operation, "vault": "app", "params": dict(sorted(params.items()))}


class Writes:
    def __init__(self):
        self.tokens = {name: secrets.token_hex(24) for name in
                       ("CLOUDFLARE_API_TOKEN", "GITLAB_TOKEN", "RENDER_API_KEY", "SUPABASE_ACCESS_TOKEN",
                        "VERCEL_TOKEN")}
        self.value = secrets.token_hex(32) + ' "_\\\n' + secrets.token_hex(16)
        self.private = [*self.tokens.values(), self.value, self.value[:64]]
        self.calls = []
        self.approvals = [
            approved("cf_write", action=action, destination="cloudflare-worker:worker", name="NAME")
            for action in ("set", "delete")
        ] + [
            approved("secret_sync", key="SOURCE", destination="gitlab:fakes/site", name="SOURCE", environment="*"),
            approved("secret_sync", key="SOURCE", destination="render:srv-hello", name="RENAMED"),
            approved("secret_sync", key="SOURCE", destination="supabase:abcdefghijklmnopqrst", name="SOURCE"),
            approved("secret_sync", key="SOURCE", destination="vercel:site", name="SOURCE",
                     environment="preview", team="demo"),
            approved("secret_sync", key="SOURCE", destination="vercel:site", name="FAIL", environment="production"),
            approved("secret_sync", key="SOURCE", destination="render:srv-refuse", name="SOURCE"),
        ]

    def __call__(self, verb, path, headers, body):
        data = json.loads(body) if body else None
        expected = {
            ("PUT", "/accounts/acct/workers/scripts/worker/secrets"):
                ("CLOUDFLARE_API_TOKEN", {"name": "NAME", "text": self.value, "type": "secret_text"}),
            ("DELETE", "/accounts/acct/workers/scripts/worker/secrets/NAME"):
                ("CLOUDFLARE_API_TOKEN", None),
            ("PUT", "/api/v4/projects/fakes%2Fsite/variables/SOURCE"):
                ("GITLAB_TOKEN", {"filter": {"environment_scope": "*"}, "raw": True, "value": self.value}),
            ("POST", "/api/v4/projects/fakes%2Fsite/variables"):
                ("GITLAB_TOKEN", {"environment_scope": "*", "key": "SOURCE", "masked_and_hidden": True,
                                  "protected": True, "raw": True, "value": self.value}),
            ("PUT", "/v1/services/srv-hello/env-vars/RENAMED"): ("RENDER_API_KEY", {"value": self.value}),
            ("PUT", "/v1/services/srv-refuse/env-vars/SOURCE"): ("RENDER_API_KEY", {"value": self.value}),
            ("POST", "/v1/projects/abcdefghijklmnopqrst/secrets"):
                ("SUPABASE_ACCESS_TOKEN", [{"name": "SOURCE", "value": self.value}]),
            ("POST", "/v10/projects/site/env?upsert=true&teamId=demo"):
                ("VERCEL_TOKEN", {"key": "SOURCE", "value": self.value, "type": "encrypted", "target": ["preview"]}),
            ("POST", "/v10/projects/site/env?upsert=true"):
                ("VERCEL_TOKEN", {"key": "FAIL", "value": self.value, "type": "encrypted", "target": ["production"]}),
        }
        key, want = expected.get((verb, path), (None, None))
        valid = (key is not None and data == want and
                 headers.get("Authorization") == "Bearer " + self.tokens[key] and
                 (not body or headers.get("Content-Type") == "application/json"))
        self.calls.append((verb, path, valid))
        if not valid:
            return 400, {}
        if path.startswith("/api/v4/") and verb == "PUT":
            return 404, {}
        if path.endswith("?upsert=true"):
            return 200, {"failed": [self.value, self.tokens[key]]}
        if "refuse" in path:
            return 403, {"message": self.value, "token": self.tokens[key]}
        return 200, {"success": True, "echo": self.value}

    def scenario(self):
        base = {"sourceVault": "app", "sourceKey": "SOURCE"}
        worker = {"vaultName": "app", "scriptName": "worker", "name": "NAME"}
        rows = [
            ("vault_import", {"vaultName": "app", "entriesJson": json.dumps(
                {**self.tokens, "CLOUDFLARE_ACCOUNT_ID": "acct", "SOURCE": self.value})}),
            ("cf_secrets", {**worker, "action": "set", "value": self.value}),
            ("cf_secrets", {**worker, "action": "delete"}),
            ("cf_secrets", {**worker, "action": "delete"}),
            ("secret_copy", {**base, "destination": "gitlab:fakes/site", "environment": "*"}),
            ("secret_copy", {**base, "destination": "render:srv-hello", "name": "RENAMED"}),
            ("secret_copy", {**base, "destination": "supabase:abcdefghijklmnopqrst"}),
            ("vercel_env_sync", {**base, "project": "site", "target": "preview", "teamId": "demo"}),
            ("vercel_env_sync", {**base, "project": "site", "target": "production", "env": "FAIL"}),
            ("secret_copy", {**base, "destination": "render:srv-refuse"}),
            ("secret_copy", {**base, "destination": "render:srv-hello", "name": "RENAMED"}),
            ("receipt_list", {}), ("approval_list", {}),
        ]
        return [call(i, name, args) for i, (name, args) in enumerate(rows)]


def normalized_durations(obj):
    if isinstance(obj, list):
        return [normalized_durations(v) for v in obj]
    if isinstance(obj, dict):
        result = {}
        for key, value in obj.items():
            if key == "durationMs":
                if type(value) is not int or value < 0:
                    raise AssertionError("invalid operation duration")
                value = 0
            result[key] = normalized_durations(value)
        return result
    return obj


def write_tests(rust, blood):
    a, b = Writes(), Writes()
    reference, candidate = run(rust, a), run(blood, b)
    if len(a.calls) != 9 or not all(ok for _, _, ok in a.calls):
        raise AssertionError(f"expected nine valid synthetic writes, saw {len(a.calls)}")
    compare(a.calls, b.calls, "Provider requests")
    compare(normalized_durations(reference), normalized_durations(candidate), "Provider receipts")


class Rotation:
    role = "neon:test-project/br-development/application"

    def __init__(self, mode):
        self.mode = mode
        self.token = secrets.token_hex(24)
        self.service = secrets.token_hex(24)
        self.old = secrets.token_hex(20)
        self.new = secrets.token_hex(22) + "/@=:"
        self.private = [self.old, self.new[:-4], self.token, self.service]
        self.calls = []
        self.approvals = [
            approved("secret_sync", key="DATABASE_URL", destination="render:srv-before", name="DATABASE_URL"),
            approved("provider_rotate", destination=self.role, key="DATABASE_URL, PASSWORD"),
            approved("secret_sync", key="DATABASE_URL", destination="render:srv-after", name="DATABASE_URL"),
            approved("secret_sync", key="PASSWORD", destination="render:srv-after", name="PASSWORD"),
        ]

    def address(self, password):
        from urllib.parse import quote
        host = "ep-db" if self.mode != "mismatch" else "ep-other"
        return f"postgresql+asyncpg://application:{quote(password, safe='')}@{host}-pooler.test.invalid:5432/db?sslmode=require"

    def __call__(self, verb, path, headers, body):
        action = path.split("/")[-1]
        token = self.token
        if verb == "PUT" and path.startswith("/v1/services/"):
            token = self.service
            changed = self.mode in ("complete", "pending", "failed", "lost-after", "busy")
            password = self.new if changed and "srv-after/" in path else self.old
            match = json.loads(body) == {"value": self.address(password) if action == "DATABASE_URL" else password}
        else:
            match = not body
        valid = headers.get("Authorization") == "Bearer " + token and match
        self.calls.append((verb, path, valid))
        if not valid:
            return 400, {}
        if verb == "PUT":
            return 200, {}
        operation = {"id": "operation-123", "action": "apply_config", "status": "running"}
        if action == "endpoints":
            return 200, {"endpoints": [{"id": "ep-db"}]}
        if action == "reset_password":
            if self.mode == "refuse":
                return 403, {"message": "denied " + self.old + " " + self.token + "."}
            if self.mode.startswith("lost-"):
                return 0, {}
            if self.mode == "busy" and self.calls.count(self.calls[-1]) == 1:
                return 423, {}
            return 200, {"role": {"password": self.new}, "operations": [operation]}
        if action == "reveal_password":
            if self.mode == "lost-unknown":
                return 403, {}
            return 200, {"password": self.new if self.mode == "lost-after" else self.old}
        if action == "operation-123":
            return 200, {"operation": {**operation, "status": {"pending": "running", "failed": "failed"}.get(
                self.mode, "finished")}}
        return 418, {}

    def scenario(self):
        v = {"vaultName": "app"}
        after = {"sourceVault": "app", "destination": "render:srv-after"}
        rows = [
            ("vault_import", {**v, "entriesJson": json.dumps({"DATABASE_URL": self.address(self.old),
                "PASSWORD": self.old, "NEON_API_KEY": self.token, "RENDER_API_KEY": self.service})}),
            ("secret_copy", {"sourceVault": "app", "sourceKey": "DATABASE_URL", "destination": "render:srv-before"}),
            ("secret_rotate_provider", {**v, "role": self.role, "keys": ["PASSWORD", "DATABASE_URL", "PASSWORD"]}),
            ("vault_history", {**v, "key": "DATABASE_URL"}),
            ("vault_history", {**v, "key": "PASSWORD"}),
            ("secret_copy", {**after, "sourceKey": "DATABASE_URL"}),
            ("secret_copy", {**after, "sourceKey": "PASSWORD"}),
            ("receipt_list", {}), ("approval_list", {}),
        ]
        return [call(i, name, args) for i, (name, args) in enumerate(rows)]


def rotation_tests(rust, blood, modes=("complete", "pending", "failed", "mismatch", "refuse",
                                        "lost-after", "lost-before", "lost-unknown", "busy")):
    for mode in modes:
        left, right = Rotation(mode), Rotation(mode)
        a, b = run(rust, left), run(blood, right)
        resets = 0 if mode == "mismatch" else 2 if mode == "busy" else 1
        if (not all(ok for _, _, ok in left.calls) or sum(verb == "POST" for verb, _, _ in left.calls) != resets
                or sum(verb == "PUT" for verb, _, _ in left.calls) != 3):
            raise AssertionError(f"{mode} reference simulation did not exercise the expected rotation")
        compare(left.calls, right.calls, "Neon " + mode)
        compare(normalized_durations(a), normalized_durations(b), "Rotation " + mode)


def github_tests(rust, blood):
    import hashlib
    test_binary(rust)
    test_binary(blood)
    # A stale reference built with the unpatched core may contain the test
    # provider URL hook but still resolve gh configuration in the real home.
    for exe in (rust, blood):
        with exe.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as content:
            if content.find(b".owner-home") < 0:
                raise AssertionError("GitHub simulator has no isolated home. Rebuild the provider probes.")
    with tempfile.TemporaryDirectory(prefix="vaultly-gh-") as d:
        programs = Path(d)
        gh = programs / "gh"
        value = secrets.token_hex(32)
        gh.write_text("""#!/usr/bin/python3
import hashlib
import os
from pathlib import Path
import sys
if sys.argv[1:] not in (['secret','set','DEMO','--repo','demo/example','--env','staging'],
                        ['secret','set','FAIL','--repo','demo/example']): sys.exit(87)
if hashlib.sha256(sys.stdin.buffer.read()).hexdigest() != 'EXPECTED': sys.exit(88)
if 'VAULTLY_MASTER_PASSWORD' in os.environ or 'GH_TOKEN' in os.environ: sys.exit(89)
if Path(os.environ['GH_CONFIG_DIR']) != Path.cwd()/'store/.owner-home/.config/gh': sys.exit(90)
Path('call').write_text('received')
if sys.argv[3] == 'FAIL':
    print('synthetic rejection', file=sys.stderr)
    print('synthetic response')
    sys.exit(7)
""".replace("EXPECTED", hashlib.sha256(value.encode()).hexdigest()))
        gh.chmod(0o700)
        for mode in ("unpinned", "pinned", "mismatch", "invalid", "host", "socket", "failure"):
            pins = [{"command": "gh", "path": str(gh.resolve()), "sha256": hashlib.sha256(gh.read_bytes()).hexdigest(),
                     "pinned_at": "2026-01-01T00:00:00Z"}]
            if mode == "mismatch":
                pins[0]["sha256"] = "0" * 64
            if mode == "unpinned":
                pins = []
            name = "FAIL" if mode == "failure" else "DEMO"
            env = {} if mode == "failure" else {"environment": "staging"}
            scope = approved("github_sync", destination="github:demo/example", key="SOURCE", name=name, **env)
            rows = [
                call(0, "vault_add", {"vaultName": "app", "key": "SOURCE", "value": value}),
                call(1, "github_secret_sync", {"sourceVault": "app", "sourceKey": "SOURCE",
                                               "repo": "demo/example", "secretName": name, **env}),
                call(2, "receipt_list", {}), call(3, "approval_list", {}),
                call(4, "vault_rotate", {"vaultName": "app", "key": "SOURCE"}),
            ]
            results = []
            for exe in (rust, blood):
                with tempfile.TemporaryDirectory(prefix="vaultly-gh-store-") as directory:
                    home = Path(directory)
                    settings = fresh_store(home, approvals=[scope], pins=pins)
                    settings.update({"VAULTLY_TEST_PROVIDER": "http://127.0.0.1:1",
                                     "VAULTLY_TEST_PROGRAMS": str(programs), "GH_TOKEN": secrets.token_hex(24)})
                    root = Path(settings["VAULTLY_DIR"])
                    if mode == "invalid":
                        (root / "executable-pins.json").write_bytes(b"{}")
                    config = root / ".owner-home" / ".config" / "gh"
                    config.mkdir(parents=True)
                    (config / "hosts.yml").write_text("other.invalid:\n" if mode == "host" else "github.com:\n")
                    if mode == "socket":
                        (config / "config.yml").write_text("http_unix_socket: /nonexistent\n")
                    got = exchange(exe, home, settings, rows, [value, settings["GH_TOKEN"]])
                    verify_audit(settings)
                    if (home / "call").exists() != (mode in ("unpinned", "pinned", "failure")):
                        raise AssertionError(f"{mode}: unexpected program invocation for {exe.name}")
                    for file in root.rglob("*"):
                        if file.is_file():
                            assert_private(file.read_bytes(), [value, settings["GH_TOKEN"], settings["VAULTLY_MASTER_PASSWORD"]])
                    results.append(normalized_durations(normalize(got, str(home))))
            compare(*results, "GitHub " + mode)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("blood", type=Path)
    args = parser.parse_args()
    reference, candidate = Cloud(), Cloud()
    rust = run(args.rust.resolve(strict=True), reference)
    blood = run(args.blood.resolve(strict=True), candidate)
    if len(reference.calls) < 70 or not all(valid != legacy and verb == "GET"
                                           for verb, _, valid, legacy in reference.calls):
        raise AssertionError("expected authenticated reads, with both auth paths exercised")
    compare(reference.calls, candidate.calls, "Cloudflare HTTP")
    compare(rust, blood, "Cloudflare MCP")
    write_tests(args.rust.resolve(strict=True), args.blood.resolve(strict=True))
    rotation_tests(args.rust.resolve(strict=True), args.blood.resolve(strict=True))
    github_tests(args.rust.resolve(strict=True), args.blood.resolve(strict=True))


if __name__ == "__main__":
    main()
