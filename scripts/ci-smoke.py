#!/usr/bin/env python3
"""Start the compiled service and verify its documented local HTTP endpoints."""
import json
from pathlib import Path
import subprocess
import time
from urllib.error import URLError
from urllib.request import urlopen

binary = Path(__file__).resolve().parents[1] / 'target/debug/vaultly-platform'
service = subprocess.Popen([str(binary)])
try:
    for attempt in range(50):
        if service.poll() is not None:
            raise RuntimeError('Service exited before becoming ready')
        try:
            with urlopen('http://127.0.0.1:8080/health', timeout=1) as response:
                assert response.status == 200
                health = json.load(response)
            assert health['status'] == 'ok'
            assert isinstance(health['version'], str) and health['version']
            break
        except URLError:
            time.sleep(0.2)
    else:
        raise RuntimeError('Service did not become ready within ten seconds')
    with urlopen('http://127.0.0.1:8080/v1/me', timeout=2) as response:
        assert response.status == 200
        assert json.load(response) == {'user': 'self-hosted', 'plan': 'community'}
    print('Local /health and /v1/me smoke checks passed')
finally:
    service.terminate()
    try:
        service.wait(timeout=5)
    except subprocess.TimeoutExpired:
        service.kill()
        service.wait(timeout=5)
