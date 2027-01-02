"""Portable native smoke tests, including Windows, with only disposable state."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from threading import Barrier, Timer
import json
import os
import secrets
import subprocess
import sys
import tempfile

from fixture import fresh_store
from mcp_parity import assert_private, call, compare, encode, exchange, fresh, message, normalize, verify_audit
from parity import invocation, reference_completion


def environment(home):
    env = {key: str(home) for key in ["HOME", "USERPROFILE", "TMPDIR", "TMP", "TEMP", "APPDATA", "LOCALAPPDATA"]}
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    env.update(VAULTLY_DIR=str(home / "unused"), NO_COLOR="1")
    return env


def public(exe, home, *args, usage_error=False):
    proc = subprocess.run([*invocation(exe), *args], env=environment(home), capture_output=True,
                          cwd=home, input=b"", timeout=60)
    if proc.returncode != (2 if usage_error else 0):
        raise AssertionError(f"Offline command {args} exited with {proc.returncode}")
    if usage_error and proc.stdout:
        raise AssertionError(f"Unexpected stdout for {args}")
    output = proc.stderr if usage_error else proc.stdout
    return output.decode().replace("\r\n", "\n")


def check_schemas(blood, home, summary):
    raw = public(blood, home, "capabilities", "--schemas")
    if raw != public(blood, home, "capabilities", "--schemas", "--quiet"):
        raise AssertionError("Unstable offline schemas")
    report = json.loads(raw)
    if report["schemaVersion"] != 1 or any(report[key] != summary[key] for key in ("version", "fingerprint")):
        raise AssertionError("Schema version or fingerprint mismatch")
    if [tool["name"] for tool in report["tools"]] != [tool["tool"] for tool in summary["tools"]]:
        raise AssertionError("Schema names differ from the summary")
    for flags in [("--json", "--schemas"), ("--schemas", "--markdown"), ("--verify", "missing", "--schemas")]:
        if "--schemas" not in public(blood, home, "capabilities", *flags, usage_error=True):
            raise AssertionError("Missing schema conflict diagnostic")
    path = home / "schemas.json"
    path.write_text(raw, encoding="utf-8")
    result = json.loads(public(blood, home, "capabilities", "--verify", path.name, "--json"))
    path.unlink()
    if not result["matches"] or (home / "unused").exists():
        raise AssertionError("Offline schema verification failed or created a store")
    live, = fresh(blood, [message(1, "tools/list")], flags=("mcp",))
    compare(report["tools"], live["result"]["tools"], "Offline and stdio MCP definitions")
    if live["result"]["_meta"]["dev.usevaultly/toolsFingerprint"] != report["fingerprint"]:
        raise AssertionError("MCP fingerprint mismatch")


def check_cli(rust, blood):
    with tempfile.TemporaryDirectory(prefix="vaultly public ") as directory:
        home = Path(directory).resolve()
        for args in [("version",), ("--version",), ("--help",), ("mcp", "--help"),
                     ("help", "help"), ("help", "cf", "dns", "help"), ("cf", "help", "help"),
                     ("help", "receipts", "show"), ("capabilities", "--markdown")]:
            if public(rust, home, *args) != public(blood, home, *args):
                raise AssertionError(f"Different output for {args}")
        if public(rust, home, "completions", "powershell") != reference_completion(
                public(blood, home, "completions", "powershell")):
            raise AssertionError("Different PowerShell completions")
        # Exercise both the static and dynamic usage lines. On Windows the
        # executable name in those lines includes its .exe suffix.
        for args in [("list", "--unknown-option"), ("receipts", "-n", "3", "--summary"),
                     ("help", "list", "-h"), ("cf", "help", "dns", "--help"), ("help", "help", "help"),
                     ("audit", "--caller", "--", "sample"),
                     ("trash", "--quiet"), ("receipts", "--state")]:
            a, b = (public(exe, home, *args, usage_error=True) for exe in (rust, blood))
            if not a or a != b:
                raise AssertionError(f"Different diagnostic for {args}")
        docs = [json.loads(public(exe, home, "capabilities", "--json")) for exe in (rust, blood)]
        compare(*docs, "Desktop capabilities")
        if not docs[0]["tools"]:
            raise AssertionError("Empty catalog")
        check_schemas(blood, home, docs[1])
        if "--practice" not in public(blood, home, "demo", "--help"):
            raise AssertionError("Missing practice help")
        for flags, expected in [
            (("--practice",), "terminal"),
            (("--practice", "--step"), "--step"),
            (("--practice", "project"), "project"),
        ]:
            if expected not in public(blood, home, "demo", *flags, usage_error=True):
                raise AssertionError("Unexpected practice diagnostic")
        script = public(blood, home, "demo")
        if ("for the 10 stored values: none found." not in script or
                script.count("Approved for one use") != 2 or "8. Did a credential leave the vault?" not in script):
            raise AssertionError("Incomplete offline demo")
        if list(home.iterdir()):
            raise AssertionError("Offline demo left files behind")
        return {entry["tool"] for entry in docs[0]["tools"]}


def roundtrip(first, second, expected):
    with tempfile.TemporaryDirectory(prefix="vaultly test é ") as directory:
        home = Path(directory).resolve()
        env = {**environment(home), **fresh_store(home)}
        private = [secrets.token_hex(24)]
        vault = {"vaultName": "disposable"}
        key = {**vault, "key": "SAMPLE"}
        write = [message(0, "initialize", {"protocolVersion": "2025-11-25"}), message(1, "tools/list"),
                 call(2, "vault_add", {**key, "value": private[0]}), call(3, "vault_keys", vault)]
        read = [call(4, "vault_keys", vault), call(5, "vault_rotate", key),
                call(6, "vault_history", key), call(7, "vault_list", {})]
        rows = []
        for exe, messages in [(first, write), (second, read), (first, [call(8, "vault_history", key)])]:
            result = exchange(exe, home, env, messages, private, ["mcp"])
            if len(result) != len(messages) or any("error" in row or row["result"].get("isError") for row in result):
                raise AssertionError("MCP store operation failed")
            rows.extend(result)
            verify_audit(env)
        if {t["name"] for t in rows[1]["result"]["tools"]} != expected:
            raise AssertionError("MCP tools differ from the public catalog")
        if rows[4]["result"]["structuredContent"]["keys"][0]["key"] != key["key"]:
            raise AssertionError("Missing name on reopen")
        for i in (6, 8):
            if len(rows[i]["result"]["structuredContent"]["versions"]) != 1:
                raise AssertionError("History did not survive reopening the store")
        for path in (home / "store").rglob("*"):
            if path.is_file():
                assert_private(path.read_bytes(), (*private, env["VAULTLY_MASTER_PASSWORD"]))
        return normalize(rows, str(home / "store"))


def concurrent_startup(exe):
    """Eight independent MCP sessions must be able to open the same store."""
    size = 8
    with tempfile.TemporaryDirectory(prefix="vaultly startup ") as directory:
        home = Path(directory).resolve()
        env = {**environment(home), **fresh_store(home)}
        ready = Barrier(size, timeout=30)

        def exercise(index):
            ready.wait()
            rows = exchange(exe, home, env, [message(0, "ping"), call(index, "vault_list", {})], flags=["mcp"])
            if ([row.get("id") for row in rows] != [0, index] or
                    any("result" not in row or row["result"].get("isError") for row in rows)):
                raise AssertionError("Concurrent server failed to answer both requests")
            return rows

        with ThreadPoolExecutor(max_workers=size) as pool:
            replies = list(pool.map(exercise, range(1, size + 1)))
        root = home / "store"
        verify_audit(env)
        actions = [json.loads(line)["action"] for line in (root / "audit.log").read_bytes().splitlines()]
        if any(actions.count(action) != size for action in ("UNLOCK", "LIST_VAULTS", "LOCK")):
            raise AssertionError("Missing or repeated startup audit entries")
        if (root / "rate-limit.json").exists():
            raise AssertionError("MCP startup changed the CLI rate window")
        return normalize([row for pair in replies for row in pair], str(root))


def concurrent_writes(rust, blood):
    """Wait for both implementations to unlock before sending the first batch."""
    vault = {"vaultName": "disposable"}
    programs = (rust, blood, rust, blood)
    batches = 4
    with tempfile.TemporaryDirectory(prefix="vaultly mixed ") as directory:
        home = Path(directory).resolve()
        env = {**environment(home), **fresh_store(home)}
        private = [secrets.token_hex(24) for _ in range(batches * len(programs))]
        expected = [f"SAMPLE_{i:02d}" for i in range(len(private))]
        hidden = [*private, env["VAULTLY_MASTER_PASSWORD"]]

        def response(raw, request_id):
            assert_private(raw, hidden)
            if not raw:
                raise AssertionError("Writer closed the MCP stream")
            row = json.loads(raw)
            if (row.get("id") != request_id or "result" not in row or row["result"].get("isError")):
                raise AssertionError(f"Mixed writer request {request_id} failed")

        with ExitStack() as stack:
            processes = []
            for exe in programs:
                proc = stack.enter_context(subprocess.Popen(
                    [*invocation(exe), "mcp"], cwd=home, env=env,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
                stack.callback(proc.kill)
                timer = Timer(90, proc.kill)
                timer.start()
                stack.callback(timer.cancel)
                processes.append(proc)
                proc.stdin.write(encode(message(0, "ping")) + b"\n")
                proc.stdin.flush()
            for proc in processes:
                response(proc.stdout.readline(), 0)
            for batch in range(batches):
                # Issue every request before reading any of the replies.
                for i, proc in enumerate(processes, start=batch * len(processes)):
                    req = call(i + 1, "vault_add", {**vault, "key": expected[i], "value": private[i]})
                    proc.stdin.write(encode(req) + b"\n")
                    proc.stdin.flush()
                for i, proc in enumerate(processes, start=batch * len(processes)):
                    response(proc.stdout.readline(), i + 1)
            for proc in processes:
                proc.stdin.close()
            for proc in processes:
                if proc.wait(timeout=30):
                    raise AssertionError("Mixed writer failed at shutdown")
                assert_private(proc.stderr.read(), hidden)
                if proc.stdout.read():
                    raise AssertionError("Unexpected extra writer replies")

        root = home / "store"
        entries = [json.loads(line) for line in (root / "audit.log").read_bytes().splitlines()]
        added = [row["detail"] for row in entries if row["action"] == "ADD"]
        if sorted(added) != [f"disposable/{key} (value hidden)" for key in expected]:
            raise AssertionError("Missing or duplicate audit entries from simultaneous writers")
        verify_audit(env)
        for exe in (rust, blood):
            rows = exchange(exe, home, env, [call(1, "vault_keys", vault)], private, ["mcp"])
            if len(rows) != 1 or "result" not in rows[0] or rows[0]["result"].get("isError"):
                raise AssertionError("Could not reopen mixed-writer store")
            keys = rows[0]["result"]["structuredContent"]["keys"]
            if sorted(row["key"] for row in keys) != expected:
                raise AssertionError("Simultaneous writes lost data")
        verify_audit(env)
        for path in root.rglob("*"):
            if path.is_file():
                assert_private(path.read_bytes(), hidden)
        print(f"Mixed Rust and Blood writers passed ({len(expected)} writes, both readers and audit chain)")


if __name__ == "__main__":
    rust, blood = (Path(name).resolve(strict=True) for name in sys.argv[1:])
    if rust.samefile(blood):
        raise ValueError("Expected independent reference and candidate programs")
    expected = check_cli(rust, blood)
    compare(roundtrip(rust, blood, expected), roundtrip(blood, rust, expected), "Desktop store interchange")
    compare(concurrent_startup(rust), concurrent_startup(blood), "Concurrent MCP startup")
    concurrent_writes(rust, blood)
