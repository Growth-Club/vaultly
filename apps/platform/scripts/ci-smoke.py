#!/usr/bin/env python3
"""Start the compiled service and verify its documented HTTP endpoints and RBAC."""
import fcntl
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def fetch(path, token=None, method="GET", payload=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    return urlopen(Request(BASE + path, data=data, headers=headers, method=method), timeout=2)


def expect_status(path, token, expected, method="GET", payload=None):
    try:
        with fetch(path, token, method, payload) as response:
            actual = response.status
    except HTTPError as err:
        actual = err.code
    check(actual == expected, f"{path} returned {actual}, expected {expected}")


VIEWER = "smoke-viewer-token"
ADMIN = "smoke-admin-token"
_probe = socket.socket()
_probe.bind(("127.0.0.1", 0))
PORT = str(_probe.getsockname()[1])
_probe.close()
BASE = f"http://127.0.0.1:{PORT}"

target_dir = Path(__file__).resolve().parents[1] / "target/blood"
binary = Path(sys.argv[1]).resolve(strict=True) if len(sys.argv) == 2 else target_dir / "vaultly-platform"
# The event-log lock is a Blood behavior; the pinned reference does not take it.
check_lock = os.environ.get("VAULTLY_CHECK_EVENT_LOCK", "1") != "0"
data_dir = tempfile.mkdtemp(prefix="vaultly-platform-smoke-")
env = {
    "PATH": os.environ["PATH"],
    "HOME": data_dir,
    "PLATFORM_TOKEN": VIEWER,
    "PLATFORM_ADMIN_TOKEN": ADMIN,
    "PLATFORM_BIND": "127.0.0.1",
    "PLATFORM_PORT": PORT,
    "PLATFORM_DATA_DIR": data_dir,
}
service = subprocess.Popen([str(binary)], env=env)
try:
    for _attempt in range(50):
        if service.poll() is not None:
            raise RuntimeError("Service exited before becoming ready")
        try:
            with urlopen(f"{BASE}/health", timeout=1) as response:
                check(response.status == 200, "health status was not 200")
                health = json.load(response)
            check(health.get("status") == "ok", "health status field is not ok")
            check(
                isinstance(health.get("version"), str) and health["version"],
                "health version is missing",
            )
            break
        except URLError:
            time.sleep(0.2)
    else:
        raise RuntimeError("Service did not become ready within ten seconds")

    # Auth: anonymous is rejected, viewer and admin get their roles.
    expect_status("/v1/me", None, 401)
    try:
        with fetch("/v1/me") as response:
            raise AssertionError("anonymous /v1/me unexpectedly succeeded")
    except HTTPError as err:
        check(err.headers.get("Cache-Control") == "no-store", "missing no-store header")
        check(err.headers.get("X-Content-Type-Options") == "nosniff", "missing nosniff")
        check(err.headers.get("WWW-Authenticate") == "Bearer", "missing Bearer challenge")
    with fetch("/v1/me", VIEWER) as response:
        check(response.headers.get("Cache-Control") == "no-store", "viewer response not no-store")
    with fetch("/v1/me", VIEWER) as response:
        check(json.load(response)["role"] == "viewer", "viewer role missing")
    with fetch("/v1/me", ADMIN) as response:
        check(json.load(response)["role"] == "admin", "admin role missing")

    # Authenticated status endpoint.
    expect_status("/v1/status", None, 401)
    with fetch("/v1/status", VIEWER) as response:
        check(response.status == 200, "viewer status failed")

    # Admin-only endpoints: anonymous 401, viewer 403, admin allowed.
    expect_status("/v1/admin/events", None, 401)
    expect_status("/v1/admin/events", VIEWER, 403)
    expect_status("/v1/admin/record", VIEWER, 403, "POST", {"label": "smoke"})
    with fetch("/v1/admin/record", ADMIN, "POST", {"label": "smoke"}) as response:
        check(response.status == 201, "admin record failed")
    with fetch("/v1/admin/events", ADMIN) as response:
        events = json.load(response)
    check(any(e["label"] == "smoke" for e in events), "recorded event not persisted")
    with fetch("/v1/admin/events?limit=1&offset=0", ADMIN) as response:
        page = json.load(response)
    check(len(page) == 1, "audit pagination limit was not applied")

    if check_lock:
        # A busy event log delays the requests that need it, and nothing else.
        late = []
        with open(Path(data_dir) / "events.jsonl", "rb") as log:
            fcntl.flock(log, fcntl.LOCK_EX)
            waiting = [threading.Thread(target=lambda: late.append(fetch("/v1/admin/events", ADMIN).status)) for _ in range(8)]
            for thread in waiting:
                thread.start()
            time.sleep(0.2)
            with fetch("/health") as response:
                check(response.status == 200, "a busy event log blocked other requests")
            check(not late, "the event log was read without its lock")
        for thread in waiting:
            thread.join()
        check(late == [200] * 8, "requests did not finish once the event log was free")

    print("Local /health, auth/RBAC, admin endpoints and persistence smoke checks passed")
finally:
    service.terminate()
    try:
        service.wait(timeout=5)
    except subprocess.TimeoutExpired:
        service.kill()
        service.wait(timeout=5)
    shutil.rmtree(data_dir, ignore_errors=True)
