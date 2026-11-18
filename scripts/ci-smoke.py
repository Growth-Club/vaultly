#!/usr/bin/env python3
"""Start the compiled service and verify its documented local HTTP endpoints."""
import json
import os
from pathlib import Path
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def check(condition, message):
    if not condition:
        raise AssertionError(message)


TOKEN = "smoke-test-token"
PORT = os.environ.get("PLATFORM_PORT", "8080")
BASE = f"http://127.0.0.1:{PORT}"

binary = Path(__file__).resolve().parents[1] / "target/debug/vaultly-platform"
env = {
    **os.environ,
    "PLATFORM_TOKEN": TOKEN,
    "PLATFORM_BIND": "127.0.0.1",
    "PLATFORM_PORT": PORT,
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

    # /v1/me is a control-plane endpoint: anonymous callers must be rejected.
    try:
        urlopen(f"{BASE}/v1/me", timeout=2)
    except HTTPError as err:
        check(err.code == 401, f"anonymous /v1/me returned {err.code}, expected 401")
    else:
        raise AssertionError("/v1/me accepted an unauthenticated request")

    # ...and the configured bearer token must be accepted.
    request = Request(f"{BASE}/v1/me", headers={"Authorization": f"Bearer {TOKEN}"})
    with urlopen(request, timeout=2) as response:
        check(response.status == 200, "authenticated /v1/me was not 200")
        check(
            json.load(response) == {"user": "self-hosted", "plan": "community"},
            "unexpected /v1/me payload",
        )

    print("Local /health and authenticated /v1/me smoke checks passed")
finally:
    service.terminate()
    try:
        service.wait(timeout=5)
    except subprocess.TimeoutExpired:
        service.kill()
        service.wait(timeout=5)
