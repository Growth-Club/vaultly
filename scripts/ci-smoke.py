#!/usr/bin/env python3
"""Start the compiled service and verify its documented HTTP endpoints and RBAC."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def fetch(path, token=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return urlopen(Request(BASE + path, headers=headers), timeout=2)


def expect_status(path, token, expected):
    try:
        with fetch(path, token) as response:
            actual = response.status
    except HTTPError as err:
        actual = err.code
    check(actual == expected, f"{path} returned {actual}, expected {expected}")


VIEWER = "smoke-viewer-token"
ADMIN = "smoke-admin-token"
PORT = os.environ.get("PLATFORM_PORT", "8080")
BASE = f"http://127.0.0.1:{PORT}"

binary = Path(__file__).resolve().parents[1] / "target/debug/vaultly-platform"
data_dir = tempfile.mkdtemp(prefix="vaultly-platform-smoke-")
env = {
    **os.environ,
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
    expect_status("/v1/admin/record?label=smoke", VIEWER, 403)
    with fetch("/v1/admin/record?label=smoke", ADMIN) as response:
        check(response.status == 201, "admin record failed")
    with fetch("/v1/admin/events", ADMIN) as response:
        events = json.load(response)
    check(any(e["label"] == "smoke" for e in events), "recorded event not persisted")

    print("Local /health, auth/RBAC, admin endpoints and persistence smoke checks passed")
finally:
    service.terminate()
    try:
        service.wait(timeout=5)
    except subprocess.TimeoutExpired:
        service.kill()
        service.wait(timeout=5)
