"""Protocol and disk interoperability tests. Never inherit a login or credential store."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
from urllib.parse import quote

from fixture import fresh_store
from parity import invocation


META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}}


def message(i, method, params=None):
    return {"jsonrpc": "2.0", "id": i, "method": method, "params": params}


def call(i, name, args=None, *, stateless=False):
    params = {"name": name, "arguments": args}
    if stateless:
        params["_meta"] = META
    return message(i, "tools/call", params)


def encode(row):
    if isinstance(row, bytes):
        return row
    return json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode()


def assert_private(data, private):
    for s in private:
        raw = s.encode()
        for marker in (raw, quote(s).encode(), base64.b64encode(raw).rstrip(b"="), raw.hex().encode()):
            if marker and marker in data:
                raise AssertionError("private fixture data appeared outside the store")


def exchange(exe, home, env, rows, private=(), flags=(), *, newline=True):
    body = b"\n".join(encode(row) for row in rows)
    run = subprocess.run([*invocation(exe), *flags], cwd=home, env=env, capture_output=True,
                         timeout=90, input=body + (b"\n" if newline else b""))
    assert_private(run.stdout + run.stderr, (*private, env["VAULTLY_MASTER_PASSWORD"]))
    if run.returncode:
        raise AssertionError(f"{exe.name} failed with code {run.returncode}")
    return [json.loads(line) for line in run.stdout.splitlines()]


def verify_audit(env):
    import hmac
    root = Path(env["VAULTLY_DIR"])
    prev = "0" * 64
    last = None
    for file in [*(root / f"audit.log.{i}" for i in range(5, 0, -1)), root / "audit.log"]:
        if not file.is_file():
            continue
        for line in file.read_bytes().splitlines():
            entry = json.loads(line)
            if entry.get("prevHash") != prev:
                raise AssertionError("audit link mismatch")
            prev = hashlib.sha256(line).hexdigest()
            if entry.get("anchored"):
                last = prev
    if last is not None:
        config = json.loads((root / "config.json").read_bytes())
        key = hashlib.pbkdf2_hmac("sha256", env["VAULTLY_MASTER_PASSWORD"].encode(),
                                  bytes.fromhex(config["salt"]), 600_000)
        signing = hmac.digest(key, b"vaultly-audit-anchor-key-v1", "sha256")
        expected = hmac.digest(signing, ("head:" + last).encode(), "sha256").hex()
        anchor = json.loads((root / "audit.anchor").read_bytes())
        if anchor != {"head": last, "version": 1, "mac": expected}:
            raise AssertionError("audit anchor mismatch")


def fresh(exe, rows, private=(), flags=(), **kwargs):
    with tempfile.TemporaryDirectory(prefix="vaultly-mcp-") as d:
        home = Path(d)
        env = fresh_store(home)
        result = exchange(exe, home, env, rows, private, flags, **kwargs)
        verify_audit(env)
        for f in (home / "store").rglob("*"):
            if f.is_file():
                assert_private(f.read_bytes(), (*private, env["VAULTLY_MASTER_PASSWORD"]))
        return normalize(result, str(home / "store"))


def normalize(data, path):
    if isinstance(data, dict):
        return {key: ("<previous>" if key == "prevHash" and re.fullmatch(r"[a-f0-9]{64}", value) else normalize(value, path))
                for key, value in data.items()}
    if isinstance(data, list):
        return [normalize(value, path) for value in data]
    if not isinstance(data, str):
        return data
    data = data.replace(path, "<test-store>")
    data = re.sub(r'("prevHash":")[a-f0-9]{64}(")', r'\1<previous>\2', data)
    # A styled ID immediately follows the terminal escape's final "m".
    # Preserve the styling while normalizing each independently assigned ID.
    data = re.sub(r"(\x1b\[[0-9;]*m|\b)(?:apr|op)_[a-zA-Z0-9-]+\b", r"\1<id>", data)
    return re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|\+00:00)", "<timestamp>", data)


def differences(a, b, path=""):
    if type(a) is not type(b):
        yield path + " (type)"
    elif isinstance(a, dict):
        for name in sorted(set(a) | set(b)):
            if name not in a or name not in b:
                yield path + "/" + name + (" (extra)" if name not in a else " (missing)")
            else:
                yield from differences(a[name], b[name], path + "/" + name)
    elif isinstance(a, list):
        if len(a) != len(b):
            yield f"{path} (length {len(a)} vs {len(b)})"
        for i, (x, y) in enumerate(zip(a, b)):
            yield from differences(x, y, f"{path}/{i}")
    elif a != b:
        yield path


def compare(left, right, label):
    diffs = list(differences(left, right))
    if diffs:
        print(f"{label}: {len(diffs)} differences, first paths")
        for path in diffs[:25]:
            print("  ", path)
        raise AssertionError(f"{label} parity failed")
    print(f"{label} passed ({len(left)} responses)")


def protocol():
    return [
        b" ", b"\xff", b"{", b"null", b"[]", b"{}", b'{"jsonrpc":"2.0","id":3,"result":{}}',
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "1.0", "id": 10, "method": "ping"}, message(11, None),
        message(None, "ping"), message(True, "ping"), message(1.5, "ping"),
        message(12, "ping", 1), message(13, "nonesuch"),
        message(14, "tools/call"), message(15, "tools/call", {"name": 14}),
        call(16, "no_such_method"), call(17, "vault_list", []),
        message(18, "server/discover"), message(19, "ping", {"_meta": {}}),
        message(20, "server/discover", {"_meta": META}),
        message(21, "ping", {"_meta": META}),
        message(22, "tools/list", {"_meta": {**META, "io.modelcontextprotocol/protocolVersion": "other"}}),
        message(23, "tools/list", {"_meta": {"io.modelcontextprotocol/protocolVersion": None}}),
        *[message(i + 24, "initialize", {"protocolVersion": v})
          for i, v in enumerate(("2024-11-05", "2025-06-18", "2025-11-25", "unknown"))],
        message(28, "tools/list"), message(29, "tools/list", {"_meta": META}),
        message("30", "resources/list"), message(-31, "resources/templates/list"),
        message(32, "resources/read", {"uri": "vaultly://policy"}),
        message(33, "resources/read", {"uri": "vaultly://status", "_meta": META}),
        message(34, "resources/read", {"uri": "unknown"}),
        message(35, "resources/read", {"uri": "unknown", "_meta": META}),
        message(36, "resources/read", {}), message(37, "ping"), message(2**64 - 1, "ping"),
        message("🚣", "ping"), call(39, "vault_list", {}, stateless=True),
        call(40, "vault_run"), call(41, "cf_deploy"), call(42, "cf_pages_deploy"),
        {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "vault_list"}},
        b'{"jsonrpc":"2.0","method":"ping","id":"\\udc00"}',
        b'{"jsonrpc":"2.0","method":"ping","id":43}{}', message(44, "ping"),
    ]


def local_ops():
    values = [secrets.token_hex(24) for _ in range(4)]
    v = {"vaultName": "app"}
    a = {**v, "key": "A"}
    copy = {"tool": "cf_secrets", "arguments": {**v, "action": "set", "scriptName": "example", "name": "A"}}
    rows = [
        ("vault_status", {}), ("vault_list", {}), ("policy_info", {}),
        ("vault_keys", v), ("vault_meta", v),
        ("vault_add", {**a, "value": values[0]}),
        ("vault_keys", v), ("vault_meta", v),
        ("vault_add", {**a, "value": values[1], "expiresAt": "2025-01-02T03:04:05Z"}),
        ("vault_generate", {**v, "key": "B", "length": 23, "symbols": True}),
        ("vault_add", {**v, "key": "C", "value": values[2], "ttlSeconds": 3600}),
        ("vault_status", {}), ("vault_list", {}), ("vault_meta", v),
        ("policy_info", {}), ("policy_info", {**v, "tool": "vault_rotate"}),
        ("policy_info", {**v, "tool": "cf_secrets"}), ("vault_history", a),
        ("vault_rotate", {**a, "ttlSeconds": 7200}), ("vault_history", a),
        ("vault_rollback", {**a, "version": 0}),
        ("vault_history", a), ("vault_delete", a), ("vault_trash_list", v),
        ("vault_keys", v), ("vault_trash_restore", a), ("vault_keys", v),
        ("vault_import", {**v, "entriesJson": json.dumps({"D": values[3]})}),
        ("vault_keys", v), ("cf_account_label", v), ("cf_account_label", {**v, "label": "test fixture"}),
        ("cf_account_label", v), ("cf_account_label", {**v, "label": ""}),
        ("deploy_targets", {}), ("approval_list", {}), ("approval_request", copy),
        ("approval_request", copy), ("approval_list", {}), ("approval_cancel", {"id": "absent"}),
        ("receipt_list", {}), ("vault_export_encrypted", {**v, "file": "backup.json"}),
        ("receipt_list", {}), ("vault_audit", {"lines": 10, "verify": True}),
        ("vault_lock", {}), ("vault_status", {}), ("vault_unlock", {}),
        ("vault_keys", v), ("vault_audit", {"lines": 5}),
    ]
    return [call(i, name, args) for i, (name, args) in enumerate(rows)], values


def invalid_ops():
    v = {"vaultName": "app", "key": "A"}
    rows = [
        ("vault_add", {}), ("vault_add", v), ("vault_add", {**v, "value": None}),
        ("vault_add", {**v, "value": []}), ("vault_add", {**v, "value": ""}),
        ("vault_generate", {**v, "length": 15}), ("vault_generate", {**v, "length": 17.5}),
        ("vault_generate", {**v, "symbols": "yes"}),
        ("vault_generate", {**v, "expiresAt": "not a date"}),
        ("vault_generate", {**v, "ttlSeconds": 1, "expiresAt": "2026-01-01T00:00:00Z"}),
        ("vault_generate", {**v, "unexpected": 1}), ("vault_generate", {**v, "length": 1025}),
        ("vault_list", {"another": 1}), ("vault_keys", {"vaultName": "bad/path"}),
        ("vault_history", v), ("vault_rotate", v), ("vault_rotate", {**v, "expired": True}),
        ("vault_import", {"vaultName": "app", "entriesJson": "[]"}),
        ("vault_import", {"vaultName": "app", "entriesJson": "{}"}),
        ("vault_import", {"vaultName": "app", "entriesJson": '{"X":2}'}),
        ("vault_rollback", v), ("vault_delete", v), ("vault_trash_restore", v),
        ("vault_import_encrypted", {"file": "../not-a-file"}),
        ("vault_import_encrypted", {"file": "absent"}), ("vault_unlock", {}),
        ("receipt_list", {"state": "invalid"}), ("receipt_list", {"limit": 0}),
        ("deploy_target_adopt", {"vaultName": "app", "configPath": "wrangler.toml"}),
        ("deploy_target_adopt", {"vaultName": "app", "configPath": "netlify.toml", "allowCreate": True}),
        ("approval_request", {"tool": "vault_add", "arguments": v}),
        ("approval_request", {"tool": "cf_secrets", "arguments": {"value": None}}),
        ("policy_info", {"tool": "unknown"}), ("policy_info", {"tool": "vault_generate"}),
        ("policy_info", {"tool": "vault_unlock"}), ("policy_info", {"tool": "deploy_target", "targetId": "absent"}),
    ]
    return [call(i, name, args) for i, (name, args) in enumerate(rows)]


def shared_store(writer, reader):
    """No special migration step. Old and new processes must accept each other's files."""
    with tempfile.TemporaryDirectory(prefix="vaultly-mixed-") as d:
        home = Path(d)
        env = fresh_store(home)
        root = home / "store"
        args = {"vaultName": "shared"}
        item = {**args, "key": "FIRST"}
        more = {**args, "key": "SECOND"}
        values = [secrets.token_hex(25) for _ in range(3)]

        def run(exe, operations):
            rows = [call(i, name, arguments) for i, (name, arguments) in enumerate(operations)]
            responses = exchange(exe, home, env, rows, values)
            if len(responses) != len(rows):
                raise AssertionError("missing responses")
            verify_audit(env)
            result = []
            for i, response in enumerate(responses):
                if response["id"] != i or "structuredContent" not in response.get("result", {}):
                    raise AssertionError(f"failed {operations[i][0]} during mixed-store test")
                result.append(response["result"]["structuredContent"])
            return result

        created = run(writer, [
            ("vault_add", {**item, "value": values[0]}),
            ("vault_add", {**item, "value": values[1]}),
            ("vault_add", {**more, "value": values[2]}),
            ("vault_delete", more),
            ("cf_account_label", {**args, "label": "Synthetic"}),
            ("approval_request", {"tool": "vault_export_encrypted", "arguments": {**args, "file": "app.json"}}),
        ])
        request_id = created[-1]["request"]["id"]
        result = run(reader, [
            ("vault_audit", {"verify": True}), ("vault_history", item),
            ("vault_trash_list", args), ("vault_trash_restore", more),
            ("vault_rollback", {**item, "version": 0}), ("vault_keys", args),
            ("cf_account_label", args), ("approval_list", {}), ("approval_cancel", {"id": request_id}),
        ])
        assert result[0]["chainIntact"]
        assert len(result[1]["versions"]) == 1 and result[2]["items"][0]["key"] == more["key"]
        assert result[3]["restored"] and result[4]["version"] == 0
        assert [k["key"] for k in result[5]["keys"]] == ["FIRST", "SECOND"]
        assert result[6]["label"] == "Synthetic"
        assert result[7]["requests"][0]["id"] == request_id
        assert result[8]["status"] == "cancelled"
        back = run(writer, [
            ("vault_audit", {"verify": True}), ("vault_history", item),
            ("vault_trash_list", args), ("vault_keys", args), ("approval_list", {}),
        ])
        assert back[0]["chainIntact"] and len(back[1]["versions"]) == 2
        assert not back[2]["items"] and back[3] == result[5]
        assert back[4]["requests"][0]["status"] == "cancelled"
        for path in root.rglob("*"):
            if path.is_file():
                assert_private(path.read_bytes(), (*values, env["VAULTLY_MASTER_PASSWORD"]))
    print("MCP mixed-store restart and recovery passed")


def limits():
    return [
        b" " * (16 * 1024 * 1024), b" " * (16 * 1024 * 1024 + 1),
        message(0, "ping"), *[message(i, "bad") for i in range(1, 64)],
        message(64, "ping"), call(65, "vault_list"),
    ]


def project(exe):
    with tempfile.TemporaryDirectory(prefix="vaultly-project-") as d:
        home = Path(d)
        env = fresh_store(home)
        repo = home / "repo"
        app = repo / "app"
        app.mkdir(parents=True)
        (repo / ".git").mkdir()
        (repo / "vaultly.json").write_text(json.dumps({
            "project": "Synthetic project", "required": ["A", "B"],
            "environments": {
                "staging": {"vault": "shared", "required": ["A", "D"], "targets": ["site"]},
                "prod": {"vault": "absent"},
                "test": {"vault": "shared", "required": ["C"]},
            },
        }))
        rows = [
            call(1, "vault_generate", {"vaultName": "shared", "key": "A", "ttlSeconds": 60000}),
            call(2, "vault_generate", {"vaultName": "shared", "key": "B"}),
            call(3, "vault_generate", {"vaultName": "shared", "key": "C", "expiresAt": "2025-01-01T00:00:00Z"}),
            call(4, "project_check"), call(5, "project_check", {"environment": "staging"}),
            call(6, "project_check", {"environment": "prod"}), call(7, "project_check", {"environment": "other"}),
        ]
        result = exchange(exe, app, env, rows)
        data = result[3]["result"]["structuredContent"]
        assert not data["complete"] and data["environments"][0]["access"] == "no_access"
        assert data["environments"][1]["missing"] == ["D"] and data["environments"][1]["expiringSoon"] == ["A"]
        assert data["environments"][2]["expired"] == ["C"]
        assert data["notes"]
        (app / ".git").mkdir()
        result.extend(exchange(exe, app, env, [call(8, "project_check")]))
        assert result[-1]["result"]["code"] == "invalid_request"
        verify_audit(env)
        return normalize(result, str(home / "store"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("blood", type=Path)
    args = parser.parse_args()
    rust, blood = args.rust.resolve(strict=True), args.blood.resolve(strict=True)
    rows = protocol()
    compare(fresh(rust, rows, newline=False), fresh(blood, rows, newline=False), "MCP transports")
    rows, private = local_ops()
    flags = ("--agent", "fixture-agent")
    compare(fresh(rust, rows, private, flags), fresh(blood, rows, private, flags), "MCP local operations")
    rows = invalid_ops()
    compare(fresh(rust, rows), fresh(blood, rows), "MCP validation")
    compare(project(rust), project(blood), "MCP project environments")
    rows = limits()
    compare(fresh(rust, rows), fresh(blood, rows), "MCP frame and rate limits")
    shared_store(rust, blood)
    shared_store(blood, rust)


if __name__ == "__main__":
    main()
