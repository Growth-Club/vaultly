"""Generate only disposable, empty v4 stores for the compatibility suite."""
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import subprocess
import tempfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def fresh_store(home: Path, *, approvals=(), pins=(), targets=(), agent="mcp-agent"):
    """An independent writer. Never inspect the developer's home or keyring."""
    if agent not in ("mcp-agent", "cli-agent"):
        raise ValueError("invalid fixture caller")
    root = home / "store"
    root.mkdir(mode=0o700)
    password = secrets.token_hex(32)
    salt = secrets.token_bytes(32)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
    iv = secrets.token_bytes(16)
    ciphertext = AESGCM(key).encrypt(iv, b"vaultly-ok", b"vaultly/v4/verifier")
    signing = hmac.digest(key, b"vaultly/v4/vault-set-seal-key", "sha256")
    mac = hmac.digest(signing, b'{"autoLockMinutes":null,"entries":{}}', "sha256")
    config = {
        "version": 4, "salt": salt.hex(),
        "verifier": {"iv": iv.hex(), "authTag": ciphertext[-16:].hex(), "ciphertext": ciphertext[:-16].hex()},
        "createdAt": "2026-01-01T00:00:00.000Z",
        "vaultSet": {"entries": {}, "mac": mac.hex()},
    }
    path = root / "config.json"
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    # Construct compatibility data only in this newly created, empty store.
    # Never load another store's config or change its grants.
    if targets:
        file = root / "deployment-targets.json"
        file.write_text(json.dumps(targets))
        file.chmod(0o600)
    if approvals:
        from datetime import datetime, timedelta, timezone
        records = []
        at = datetime.now(timezone.utc)
        start = at.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        end = (at + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        signing = hmac.digest(key, b"vaultly/owner-mac/v1/operation-approval", "sha256")
        for scope in approvals:
            identity = {"id": "apr_" + secrets.token_hex(16), "agent": agent, "scope": scope}
            signed = {"v": 1, **identity, "mode": "once", "decided_at": start, "expires_at": end}
            data = json.dumps(signed, separators=(",", ":"), ensure_ascii=False).encode()
            records.append({**identity, "requestedAt": start, "status": "approved", "mode": "once",
                            "decidedAt": start, "expiresAt": end, "mac": hmac.digest(signing, data, "sha256").hex()})
        file = root / "approvals.json"
        file.write_text(json.dumps({"version": 1, "records": records}))
        file.chmod(0o600)
    if pins:
        signing = hmac.digest(key, b"vaultly/owner-mac/v1/executable-pins", "sha256")
        body = json.dumps(pins, separators=(",", ":"), ensure_ascii=False).encode()
        file = root / "executable-pins.json"
        file.write_text(json.dumps({"version": 1, "pins": pins, "mac": hmac.digest(signing, body, "sha256").hex()}))
        file.chmod(0o600)
    return {"HOME": str(home), "VAULTLY_DIR": str(root), "NO_COLOR": "1",
            "VAULTLY_MASTER_PASSWORD": password}


def capture(binary: Path):
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory)
        env = fresh_store(home)
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        proc = subprocess.run([binary.resolve(strict=True)], cwd=home, env=env, timeout=30,
                              input=json.dumps(request) + "\n", text=True, capture_output=True, check=True)
        return json.loads(proc.stdout)["result"]["tools"]
