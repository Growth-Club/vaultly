#!/usr/bin/env python3
"""Exercise broker IPC using only disposable stores with no provider credentials."""

import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path

from parity import invocation

HERE = Path(__file__).resolve().parent
FIXTURE = Path(os.environ.get("VAULTLY_BROKER_FIXTURE", HERE / "target/broker-sim"))
HANDOVER = "vaultly-handover"
EXCLUDED = {
    "vault_lock", "vault_unlock", "vault_import", "vault_export_encrypted", "vault_import_encrypted",
    "project_check", "deploy_target_adopt", "deploy_target_exec",
}


def request(method="ping", params=None, ident=1):
    return {"jsonrpc": "2.0", "id": ident, "method": method, "params": params or {}}


def tool(name, args=None, ident=1):
    return request("tools/call", {"name": name, "arguments": args or {}}, ident)


def line(message):
    return json.dumps(message, separators=(",", ":")).encode() + b"\n"


def env(home):
    return {"HOME": str(home), "PATH": "/usr/bin:/bin", "TMPDIR": str(home)}


@contextmanager
def fixture(other=False):
    with tempfile.TemporaryDirectory(prefix="vlb-") as tmp:
        proc = subprocess.Popen(
            invocation(FIXTURE) + (["other"] if other else []), env=env(tmp),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
        )
        try:
            filename = proc.stdout.readline().decode().strip()
            assert filename and Path(filename).name == "relay.sock", "fixture failed to start"
            path = Path(filename)
            for _ in range(200):
                if path.is_socket():
                    break
                assert proc.poll() is None, "fixture exited before binding"
                time.sleep(0.01)
            assert path.is_socket() and stat.S_IMODE(path.stat().st_mode) == 0o666
            yield path, env(tmp)
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
            try:
                status = proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            if sys.exc_info()[0] is None:
                assert status == 0, "fixture did not shut down cleanly"
                assert not path.exists(), "socket removal failed"


def connect(path):
    peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    peer.settimeout(4)
    peer.connect(str(path))
    return peer


def read(file):
    raw = file.readline()
    assert raw, "no reply"
    return json.loads(raw)


def ping(peer):
    peer.sendall(line(request()))
    with peer.makefile("rb") as reply:
        assert read(reply)["result"] == {}


def closed(peer):
    try:
        return peer.recv(1) == b""
    except ConnectionResetError:
        return True


def slow_client(path):
    with closing(connect(path)) as slow, closing(connect(path)) as fast:
        # macOS reports a socket writable only when its peer has 2 KiB free.
        slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        slow.sendall(line(request("tools/list")) * 12)
        ping(fast)
        with slow.makefile("rb") as output:
            for _ in range(12):
                tools = read(output)["result"]["tools"]
                names = {t["name"] for t in tools}
                assert len(names) == 45 - len(EXCLUDED) and not names.intersection(EXCLUDED)


def limits():
    with fixture() as (path, _):
        peers = []
        try:
            for _ in range(8):
                peers.append(connect(path))
                ping(peers[-1])
            with closing(connect(path)) as extra:
                assert closed(extra)
            ping(peers[-1])
        finally:
            for peer in peers:
                peer.close()
    with fixture(other=True) as (path, _), closing(connect(path)) as unknown:
        assert closed(unknown)


def handover(peer, reply):
    call = tool("deploy_target_preflight", {"targetId": "site"})
    peer.sendall(line(request("vaultly/handover", {"message": call}, HANDOVER)))
    ack = read(reply)
    assert ack["id"] == HANDOVER and ack["result"]["target"]["id"] == "site"
    peer.sendall(line({"revision": None}))
    return read(reply)["result"]["send"]


def transfer(path):
    staging = path.parent / "broker-builds"
    with closing(connect(path)) as a, a.makefile("rb") as first:
        assert handover(a, first)
        with closing(connect(path)) as b, b.makefile("rb") as second:
            assert not handover(b, second)
            assert "another build" in json.dumps(read(second))
        a.sendall(line({"file": {"path": "input.txt", "size": 7}}) + b"partial" + line("abort") + line(request()))
        assert read(first)["result"] == {}
        assert not list(staging.iterdir()), "aborted transfer was retained"
        assert handover(a, first)
        a.sendall(line({"file": {"path": "input.txt", "size": 12}}) + b"partial")
    with closing(connect(path)) as b:
        ping(b)
    for _ in range(100):
        if not list(staging.iterdir()):
            break
        time.sleep(.01)
    assert not list(staging.iterdir()), "disconnected transfer was retained"


def relay(binary, path, env):
    requests = [
        request("ping", ident=0), tool("policy_info", ident=1), tool("deploy_targets", ident=2),
        tool("deploy_target_preflight", {"targetId": "site"}, 3),
        tool("deploy_target_preflight", {"targetId": "unknown"}, 4),
        tool("approval_request", {"tool": "deploy_target", "arguments": {"targetId": "worker"}}, 5),
        tool("deploy_target", {"targetId": "site"}, 6), request("ping", ident=7),
    ]
    result = subprocess.run(
        [*invocation(binary), "broker", "connect", "--socket", path], env=env, cwd=path.parent / "site",
        input=b"".join(map(line, requests)), capture_output=True, timeout=15,
    )
    assert result.returncode == 0, "relay exited with an error"
    replies = {r["id"]: r for r in map(json.loads, result.stdout.splitlines())}
    assert sorted(replies) == list(range(8)), "missing or leaked handover messages"
    assert replies[0]["result"] == replies[7]["result"] == {}
    assert "relay-test" in json.dumps(replies[1])
    assert "another build" not in json.dumps(replies[3])
    assert "a Worker" in json.dumps(replies[5])
    return replies


def compatibility(binary):
    """Old brokers reject the private protocol and accept the original call."""
    with tempfile.TemporaryDirectory(prefix="vlb-") as tmp, closing(socket.socket(socket.AF_UNIX)) as listener:
        path = Path(tmp) / "legacy.sock"
        listener.settimeout(4)
        listener.bind(str(path))
        listener.listen(1)
        proc = subprocess.Popen(
            [*invocation(binary), "broker", "connect", "--socket", path], env=env(tmp), cwd=tmp,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            with closing(listener.accept()[0]) as sock, sock.makefile("rb") as incoming:
                sock.settimeout(4)
                call = tool("deploy_target_preflight", {"targetId": "site"}, 12)
                proc.stdin.write(line(call))
                proc.stdin.flush()
                wrapped = read(incoming)
                assert wrapped["method"] == "vaultly/handover"
                assert wrapped["params"]["message"] == call
                sock.sendall(line({"jsonrpc": "2.0", "id": HANDOVER,
                                   "error": {"code": -32601, "message": "Method not found"}}))
                assert read(incoming) == call
                sock.sendall(line({"jsonrpc": "2.0", "id": 12, "result": {}}))
                assert read(proc.stdout)["id"] == 12
                proc.stdin.close()
                assert not incoming.readline()
            assert proc.wait(timeout=5) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    for executable in sys.argv[1:]:
        compatibility(Path(executable).resolve())
    limits()
    with fixture() as (path, settings):
        slow_client(path)
        transfer(path)
        for name in sys.argv[1:]:
            replies = relay(Path(name).resolve(), path, settings)
            assert [replies[n]["result"].get("code", "ok") for n in range(8)] == [
                "ok", "ok", "ok", "preflight_incomplete", "invalid_request", "policy_denied",
                "cf_missing_account_id", "ok"
            ]
            print("Passed all eight relay calls and legacy protocol fallback for", Path(name).name)
    print("Broker socket, peer identity, concurrency, build transfer and shutdown passed.")
